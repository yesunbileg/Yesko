//! Linux-only file mutation core. Wire adapters and durable backup store are
//! supplied by the integration owner. No child processes or copy/delete moves.
use sha2::{Digest, Sha256};
use std::{
    ffi::{CString, OsString},
    fs::{self, File, Metadata, OpenOptions},
    io::{self, Read, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        io::AsRawFd,
    },
    path::{Component, Path, PathBuf},
    time::Duration,
};

pub const MAX_BYTES: u64 = 64 * 1024 * 1024;
pub const EDIT_BLOCK_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultCode {
    InvalidParams,
    Conflict,
    StaleRevision,
    NotFound,
    EditTooLarge,
    Unsupported,
    Cancelled,
    VerificationFailed,
    Io,
}

#[derive(Debug)]
pub struct Fault {
    pub code: FaultCode,
    pub message: String,
    pub mutation_completed: bool,
    pub inspect_path: Option<PathBuf>,
    pub retained_path: Option<PathBuf>,
    pub removed: bool,
    pub backup: Option<String>,
}

impl Fault {
    fn new(code: FaultCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            mutation_completed: false,
            inspect_path: None,
            retained_path: None,
            removed: false,
            backup: None,
        }
    }

    fn published(path: &Path, backup: Option<String>, message: impl Into<String>) -> Self {
        Self {
            code: FaultCode::VerificationFailed,
            message: message.into(),
            mutation_completed: true,
            inspect_path: Some(path.to_owned()),
            retained_path: None,
            removed: false,
            backup,
        }
    }
    fn retained(path: &Path, message: impl Into<String>) -> Self {
        let mut fault = Self::published(path, None, message);
        if fs::symlink_metadata(path).is_ok() {
            fault.retained_path = Some(path.to_owned());
        }
        fault
    }
    fn removed(path: &Path, message: impl Into<String>) -> Self {
        let mut fault = Self::published(path, None, message);
        fault.removed = true;
        fault
    }
}

impl From<io::Error> for Fault {
    fn from(error: io::Error) -> Self {
        let code = match error.raw_os_error() {
            Some(libc::ELOOP) => FaultCode::InvalidParams,
            Some(libc::ENOENT) => FaultCode::NotFound,
            Some(libc::EEXIST) | Some(libc::ENOTEMPTY) => FaultCode::Conflict,
            Some(libc::EXDEV)
            | Some(libc::ENOSYS)
            | Some(libc::EOPNOTSUPP)
            | Some(libc::EINVAL) => FaultCode::Unsupported,
            _ => FaultCode::Io,
        };
        Self::new(code, error.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Fault>;

pub fn revision(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

#[derive(Debug, Clone)]
pub struct Backup {
    pub path: PathBuf,
    pub bytes: Vec<u8>,
    pub revision: String,
    pub mode: u32,
}

/// `save` must durably store the manifest and bytes, reread/verify both, and
/// return an opaque backup ID. A failed callback aborts before publication.
pub type SaveBackup<'a> = dyn FnMut(&Backup) -> Result<String> + 'a;

#[derive(Debug)]
pub struct WriteReceipt {
    pub path: PathBuf,
    pub revision: String,
    pub previous_revision: String,
    pub backup: Option<String>,
    pub preview: bool,
    pub verified: bool,
    pub diff: String,
    pub removed_revision: Option<String>,
}

#[derive(Debug)]
pub struct MoveReceipt {
    pub source: PathBuf,
    pub destination: PathBuf,
    pub revision: String,
    pub mode: u32,
    pub verified: bool,
}

#[derive(Debug)]
pub struct UnversionedMoveReceipt {
    pub source: PathBuf,
    pub destination: PathBuf,
    pub moved: bool,
}

enum RevisionCheck<'a> {
    Exact(&'a str),
    CreateOnly,
    Any,
}

struct EditOptions<'a> {
    expected: RevisionCheck<'a>,
    preview: bool,
    mode: Option<u32>,
    include_diff: bool,
    limit: u64,
    strip_special_mode_bits: bool,
}

impl<'a> EditOptions<'a> {
    fn versioned(expected: &'a str, preview: bool) -> Self {
        Self {
            expected: RevisionCheck::Exact(expected),
            preview,
            mode: None,
            include_diff: true,
            limit: MAX_BYTES,
            strip_special_mode_bits: false,
        }
    }

    fn web(expected: RevisionCheck<'a>) -> Self {
        Self {
            expected,
            preview: false,
            mode: None,
            include_diff: false,
            limit: MAX_BYTES,
            strip_special_mode_bits: false,
        }
    }
}

struct Parent {
    dir: File,
    named: PathBuf,
    proc_path: PathBuf,
    leaf: OsString,
}

impl Parent {
    fn path(&self) -> PathBuf {
        self.named.join(&self.leaf)
    }
    fn pinned(&self) -> PathBuf {
        self.proc_path.join(&self.leaf)
    }

    fn verify(&self) -> Result<()> {
        verify_directory(&self.dir, &self.named, &self.proc_path)
    }
}

fn fd_path(dir: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()))
}

fn verify_directory(dir: &File, path: &Path, proc_path: &Path) -> Result<()> {
    let actual = fs::read_link(proc_path)?;
    let named = fs::symlink_metadata(path)?;
    let opened = dir.metadata()?;
    if actual != path || !named.is_dir() || !same_inode(&named, &opened) {
        return Err(Fault::new(FaultCode::StaleRevision, "directory changed"));
    }
    Ok(())
}

struct Snapshot {
    bytes: Vec<u8>,
    rev: String,
    metadata: Option<Metadata>,
    file: Option<File>,
}

fn same_inode(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}

fn same_version(a: &Metadata, b: &Metadata) -> bool {
    same_after_rename(a, b) && a.ctime() == b.ctime() && a.ctime_nsec() == b.ctime_nsec()
}

fn same_after_rename(a: &Metadata, b: &Metadata) -> bool {
    same_inode(a, b)
        && a.len() == b.len()
        && a.mtime() == b.mtime()
        && a.mtime_nsec() == b.mtime_nsec()
}

fn current(parent: &Parent) -> Result<Snapshot> {
    snapshot(parent, Some(MAX_BYTES))
}

fn snapshot(parent: &Parent, limit: Option<u64>) -> Result<Snapshot> {
    let pinned = parent.pinned();
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&pinned)
    {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(Snapshot {
                bytes: Vec::new(),
                rev: "missing".into(),
                metadata: None,
                file: None,
            })
        }
        Err(e) => return Err(e.into()),
    };
    let before = file.metadata()?;
    if !before.is_file() {
        return Err(Fault::new(
            FaultCode::Unsupported,
            "only regular files are supported",
        ));
    }
    if limit.is_some_and(|limit| before.len() > limit) {
        return Err(Fault::new(
            FaultCode::EditTooLarge,
            "file exceeds candidate size limit",
        ));
    }
    let mut bytes = Vec::new();
    let (rev, length) = if let Some(limit) = limit {
        (&mut file).take(limit + 1).read_to_end(&mut bytes)?;
        (revision(&bytes), bytes.len() as u64)
    } else {
        let mut hash = Sha256::new();
        let mut length = 0u64;
        let mut buf = [0u8; 65536];
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hash.update(&buf[..n]);
            length += n as u64;
        }
        (format!("{:x}", hash.finalize()), length)
    };
    let after = file.metadata()?;
    let named = fs::symlink_metadata(pinned)?;
    if limit.is_some_and(|limit| length > limit)
        || !same_version(&before, &after)
        || !same_version(&after, &named)
        || length != after.len()
    {
        return Err(Fault::new(
            FaultCode::StaleRevision,
            "file changed while reading",
        ));
    }
    Ok(Snapshot {
        rev,
        bytes,
        metadata: Some(after),
        file: Some(file),
    })
}

fn identity_snapshot(parent: &Parent) -> Result<Snapshot> {
    let pinned = parent.pinned();
    // O_PATH requires no permission to read the file contents. It pins the
    // inode and, with O_NOFOLLOW, never opens the target of a symlink.
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open(&pinned)
    {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(Snapshot {
                bytes: Vec::new(),
                rev: "missing".into(),
                metadata: None,
                file: None,
            })
        }
        Err(e) => return Err(e.into()),
    };
    let meta = file.metadata()?;
    if meta.file_type().is_symlink() {
        return Err(Fault::new(
            FaultCode::InvalidParams,
            "select the symlink target explicitly",
        ));
    }
    if !meta.is_file() {
        return Err(Fault::new(
            FaultCode::Unsupported,
            "only regular files are supported",
        ));
    }
    if !same_version(&meta, &fs::symlink_metadata(pinned)?) {
        return Err(Fault::new(
            FaultCode::StaleRevision,
            "source changed during identity check",
        ));
    }
    Ok(Snapshot {
        bytes: Vec::new(),
        rev: String::new(),
        metadata: Some(meta),
        file: Some(file),
    })
}

fn unchanged(old: &Snapshot, new: &Snapshot) -> bool {
    old.rev == new.rev
        && match (&old.metadata, &new.metadata) {
            (Some(a), Some(b)) => same_version(a, b),
            (None, None) => true,
            _ => false,
        }
}

fn check_cancel(cancelled: &dyn Fn() -> bool) -> Result<()> {
    if cancelled() {
        Err(Fault::new(
            FaultCode::Cancelled,
            "cancelled before publication",
        ))
    } else {
        Ok(())
    }
}

#[cfg(test)]
std::thread_local! { static FAIL_SYNC: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) }; }

fn sync_directory(dir: &File, _stage: &'static str) -> io::Result<()> {
    #[cfg(test)]
    if FAIL_SYNC.with(|f| f.get() == Some(_stage)) {
        return Err(io::Error::other("fixture directory sync failed"));
    }
    dir.sync_all()
}

fn c_name(name: &std::ffi::OsStr) -> Result<CString> {
    CString::new(name.as_bytes()).map_err(|_| Fault::new(FaultCode::InvalidParams, "NUL in path"))
}

fn rename(
    from: &Parent,
    source: &std::ffi::OsStr,
    to: &Parent,
    destination: &std::ffi::OsStr,
    no_replace: bool,
) -> Result<()> {
    let src = c_name(source)?;
    let dst = c_name(destination)?;
    // SAFETY: live directory FDs, valid NUL-terminated leaf strings. Linux
    // renameat2 is a single kernel operation; no fallback on unsupported FS.
    let rc = unsafe {
        libc::renameat2(
            from.dir.as_raw_fd(),
            src.as_ptr(),
            to.dir.as_raw_fd(),
            dst.as_ptr(),
            if no_replace {
                libc::RENAME_NOREPLACE
            } else {
                0
            },
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error().into())
    }
}

fn preserve_metadata(old: &Snapshot, new: &File, mode: Option<u32>) -> Result<()> {
    let Some(meta) = &old.metadata else {
        // SAFETY: new is a live file descriptor.
        if unsafe { libc::fchmod(new.as_raw_fd(), mode.unwrap_or(0o600)) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        return Ok(());
    };
    let original = old
        .file
        .as_ref()
        .ok_or_else(|| Fault::new(FaultCode::VerificationFailed, "missing source descriptor"))?;
    let fd = new.as_raw_fd();
    let old_fd = original.as_raw_fd();
    let now = new.metadata()?;
    // SAFETY: FDs remain owned by live File values.
    if (now.uid(), now.gid()) != (meta.uid(), meta.gid())
        && unsafe { libc::fchown(fd, meta.uid(), meta.gid()) } != 0
    {
        return Err(io::Error::last_os_error().into());
    }
    if unsafe { libc::fchmod(fd, mode.unwrap_or(meta.mode() & 0o7777)) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    // Preserve xattrs, including ACLs; fail closed if enumeration/copy fails.
    let n = unsafe { libc::flistxattr(old_fd, std::ptr::null_mut(), 0) };
    if n < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let mut keys = vec![0u8; n as usize];
    if n > 0 {
        let read = unsafe { libc::flistxattr(old_fd, keys.as_mut_ptr().cast(), keys.len()) };
        if read < 0 {
            return Err(io::Error::last_os_error().into());
        }
        keys.truncate(read as usize);
        for key in keys.split(|&b| b == 0).filter(|s| !s.is_empty()) {
            let name = CString::new(key)
                .map_err(|_| Fault::new(FaultCode::VerificationFailed, "invalid xattr name"))?;
            let len = unsafe { libc::fgetxattr(old_fd, name.as_ptr(), std::ptr::null_mut(), 0) };
            if len < 0 {
                return Err(io::Error::last_os_error().into());
            }
            let mut value = vec![0u8; len as usize];
            let actual = unsafe {
                libc::fgetxattr(
                    old_fd,
                    name.as_ptr(),
                    value.as_mut_ptr().cast(),
                    value.len(),
                )
            };
            if actual < 0 {
                return Err(io::Error::last_os_error().into());
            }
            if actual != len {
                return Err(Fault::new(FaultCode::StaleRevision, "xattr changed"));
            }
            let mut existing = vec![0u8; value.len()];
            let same = unsafe {
                libc::fgetxattr(
                    fd,
                    name.as_ptr(),
                    existing.as_mut_ptr().cast(),
                    existing.len(),
                )
            } == len
                && existing == value;
            if !same
                && unsafe {
                    libc::fsetxattr(fd, name.as_ptr(), value.as_ptr().cast(), value.len(), 0)
                } != 0
            {
                return Err(io::Error::last_os_error().into());
            }
        }
    }
    // A restore's manifest mode takes precedence over a copied current ACL.
    if let Some(mode) = mode {
        if unsafe { libc::fchmod(fd, mode) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
    }
    let actual = new.metadata()?;
    if (actual.uid(), actual.gid(), actual.mode() & 0o7777)
        != (meta.uid(), meta.gid(), mode.unwrap_or(meta.mode() & 0o7777))
    {
        return Err(Fault::new(
            FaultCode::VerificationFailed,
            "metadata preservation failed",
        ));
    }
    Ok(())
}

// A bounded one-hunk unified preview; preserve original line endings and
// label unterminated lines. Host adapters may substitute a finer-grained diff.
fn unified_diff(path: &Path, old: &[u8], new: &[u8]) -> String {
    if old == new {
        return String::new();
    }
    let old = String::from_utf8_lossy(old);
    let new = String::from_utf8_lossy(new);
    if old == new {
        return String::new();
    }
    let a = || old.split_inclusive('\n');
    let b = || new.split_inclusive('\n');
    let alen = a().count();
    let blen = b().count();
    let prefix = a().zip(b()).take_while(|(a, b)| a == b).count();
    let suffix = a()
        .rev()
        .take(alen - prefix)
        .zip(b().rev().take(blen - prefix))
        .take_while(|(a, b)| a == b)
        .count();
    let start = prefix.saturating_sub(3);
    let tail = suffix.min(3);
    let ae = alen - suffix;
    let be = blen - suffix;
    let ac = ae + tail - start;
    let bc = be + tail - start;
    let range = |n: usize| {
        if n == 0 {
            format!("{start},0")
        } else if n == 1 {
            format!("{}", start + 1)
        } else {
            format!("{},{}", start + 1, n)
        }
    };
    let mut diff = format!(
        "--- {}\n+++ {}\n@@ -{} +{} @@\n",
        path.display(),
        path.display(),
        range(ac),
        range(bc)
    );
    let mut emit = |mark, line: &str| {
        diff.push(mark);
        diff.push_str(line);
        if !line.ends_with('\n') {
            diff.push_str("\n\\ No newline at end of file\n");
        }
    };
    for line in a().skip(start).take(prefix - start) {
        emit(' ', line);
    }
    for line in a().skip(prefix).take(ae - prefix) {
        emit('-', line);
    }
    for line in b().skip(prefix).take(be - prefix) {
        emit('+', line);
    }
    for line in a().skip(ae).take(tail) {
        emit(' ', line);
    }
    diff
}

pub struct FileOps {
    root: PathBuf,
    root_meta: Metadata,
}

impl FileOps {
    pub fn new(root: &Path) -> Result<Self> {
        let root = fs::canonicalize(root)?;
        if !root.is_dir() {
            return Err(Fault::new(
                FaultCode::InvalidParams,
                "root is not a directory",
            ));
        }
        let root_meta = fs::metadata(&root)?;
        Ok(Self { root, root_meta })
    }

    fn verify_root(&self) -> Result<()> {
        let named = fs::symlink_metadata(&self.root)?;
        if !named.is_dir() || !same_inode(&named, &self.root_meta) {
            return Err(Fault::new(
                FaultCode::StaleRevision,
                "configured root changed",
            ));
        }
        Ok(())
    }

    // Separate open file descriptions serialize cooperating processes using
    // the same canonical root. No lock files in the user's directory.
    fn lock(&self, cancelled: &dyn Fn() -> bool) -> Result<File> {
        self.verify_root()?;
        let fd = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(&self.root)?;
        if !same_inode(&fd.metadata()?, &self.root_meta) {
            return Err(Fault::new(
                FaultCode::StaleRevision,
                "configured root changed",
            ));
        }
        loop {
            check_cancel(cancelled)?;
            if unsafe { libc::flock(fd.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                break;
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() != io::ErrorKind::WouldBlock {
                return Err(err.into());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        self.verify_root()?;
        Ok(fd)
    }

    /// Normalize relative separators and check lexical confinement. Filesystem
    /// identity is checked separately when the operation opens the path.
    pub fn target_path(&self, input: &Path) -> Result<PathBuf> {
        let raw = input.as_os_str().as_bytes();
        if raw.is_empty() || raw.contains(&0) || raw.windows(3).any(|w| w == b"://") {
            return Err(Fault::new(FaultCode::InvalidParams, "expected local path"));
        }
        // Absolute Linux paths retain literal backslashes.
        let relative;
        let input = if input.is_absolute() {
            input
        } else {
            relative = PathBuf::from(
                input
                    .to_str()
                    .ok_or_else(|| Fault::new(FaultCode::InvalidParams, "expected UTF-8 path"))?
                    .replace('\\', "/"),
            );
            if relative.is_absolute() {
                return Err(Fault::new(
                    FaultCode::InvalidParams,
                    "invalid relative path",
                ));
            }
            &relative
        };
        let absolute: PathBuf = self.root.join(input).components().collect();
        if !absolute.starts_with(&self.root)
            || absolute.components().any(|p| p == Component::ParentDir)
        {
            return Err(Fault::new(
                FaultCode::InvalidParams,
                "outside configured root",
            ));
        }
        Ok(absolute)
    }

    fn parent(&self, input: &Path) -> Result<Parent> {
        self.verify_root()?;
        let raw = input.as_os_str().as_bytes();
        if raw == b"."
            || raw.ends_with(b"/")
            || raw.ends_with(b"/.")
            || (!input.is_absolute() && (raw.ends_with(b"\\") || raw.ends_with(b"\\.")))
        {
            return Err(Fault::new(
                FaultCode::InvalidParams,
                "expected exact local file path",
            ));
        }
        let absolute = self.target_path(input)?;
        let leaf = absolute
            .file_name()
            .ok_or_else(|| Fault::new(FaultCode::InvalidParams, "missing file name"))?
            .to_owned();
        let named = absolute
            .parent()
            .ok_or_else(|| Fault::new(FaultCode::InvalidParams, "missing parent"))?
            .to_owned();
        if !named.starts_with(&self.root) || fs::canonicalize(&named)? != named {
            return Err(Fault::new(
                FaultCode::InvalidParams,
                "outside configured root or symlink parent",
            ));
        }
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(&named)?;
        let proc_path = fd_path(&dir);
        let parent = Parent {
            dir,
            named,
            proc_path,
            leaf,
        };
        parent.verify()?;
        Ok(parent)
    }

    pub fn create_directory(&self, input: &Path, cancelled: &dyn Fn() -> bool) -> Result<bool> {
        let path = self.target_path(input)?;
        let relative = path.strip_prefix(&self.root).expect("confined path");
        // Replacing the traversal descriptor must not release the root flock.
        let root_lock = self.lock(cancelled)?;
        let mut dir = root_lock.try_clone()?;
        let mut named = self.root.clone();
        let mut created = false;
        let result = (|| {
            let mut parts = relative.components();
            while let Some(part) = parts.next() {
                let name = part.as_os_str();
                let pinned_parent = fd_path(&dir);
                verify_directory(&dir, &named, &pinned_parent)?;
                check_cancel(cancelled)?;
                let pinned_child = pinned_parent.join(name);
                let open = || {
                    OpenOptions::new()
                        .read(true)
                        .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW)
                        .open(&pinned_child)
                };
                let child = match open() {
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        if !created && parts.clone().count() >= 64 {
                            return Err(Fault::new(
                                FaultCode::InvalidParams,
                                "Create at most 64 missing directories per call.",
                            ));
                        }
                        let name = c_name(name)?;
                        verify_directory(&dir, &named, &pinned_parent)?;
                        check_cancel(cancelled)?;
                        if unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), 0o700) } == 0 {
                            created = true;
                        } else {
                            let error = io::Error::last_os_error();
                            if error.kind() != io::ErrorKind::AlreadyExists {
                                return Err(error.into());
                            }
                        }
                        open()?
                    }
                    result => result?,
                };
                named.push(name);
                verify_directory(&child, &named, &fd_path(&child))?;
                dir = child;
            }
            Ok(created)
        })();
        result.map_err(|mut fault: Fault| {
            if created {
                fault.mutation_completed = true;
                fault.inspect_path = Some(path);
                fault
                    .message
                    .push_str(" Some directories were already created.");
            }
            fault
        })
    }

    pub fn write(
        &self,
        path: &Path,
        text: &str,
        expected_revision: &str,
        preview: bool,
        save: &mut SaveBackup<'_>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<WriteReceipt> {
        self.edit(
            path,
            EditOptions::versioned(expected_revision, preview),
            save,
            cancelled,
            |_| Ok(text.as_bytes().to_vec()),
        )
    }

    pub fn write_file(
        &self,
        path: &Path,
        text: &str,
        overwrite: bool,
        save: &mut SaveBackup<'_>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<WriteReceipt> {
        if text.len() > crate::platform::file_identity::TEXT_BYTES {
            return Err(Fault::new(
                FaultCode::InvalidParams,
                "content exceeds 262144 bytes",
            ));
        }
        let mut options = EditOptions::web(if overwrite {
            RevisionCheck::Any
        } else {
            RevisionCheck::CreateOnly
        });
        options.strip_special_mode_bits = true;
        self.edit(path, options, save, cancelled, |_| {
            Ok(text.as_bytes().to_vec())
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn patch(
        &self,
        path: &Path,
        before: &str,
        after: &str,
        expected_revision: &str,
        count: usize,
        preview: bool,
        save: &mut SaveBackup<'_>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<WriteReceipt> {
        self.patch_with(
            path,
            before,
            after,
            count,
            EditOptions::versioned(expected_revision, preview),
            save,
            cancelled,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn edit_block(
        &self,
        path: &Path,
        before: &str,
        after: &str,
        expected_sha256: Option<&str>,
        count: usize,
        save: &mut SaveBackup<'_>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<WriteReceipt> {
        let expected = expected_sha256.map_or(RevisionCheck::Any, RevisionCheck::Exact);
        self.patch_with(
            path,
            before,
            after,
            count,
            EditOptions {
                limit: EDIT_BLOCK_BYTES as u64,
                ..EditOptions::web(expected)
            },
            save,
            cancelled,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn patch_with(
        &self,
        path: &Path,
        before: &str,
        after: &str,
        count: usize,
        options: EditOptions<'_>,
        save: &mut SaveBackup<'_>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<WriteReceipt> {
        if before.is_empty() || count == 0 {
            return Err(Fault::new(
                FaultCode::InvalidParams,
                "before must be nonempty and count positive",
            ));
        }
        let limit = options.limit as usize;
        self.edit(path, options, save, cancelled, |old| {
            if old.metadata.is_none() {
                return Err(Fault::new(FaultCode::StaleRevision, "file missing"));
            }
            let text = std::str::from_utf8(&old.bytes)
                .map_err(|_| Fault::new(FaultCode::Unsupported, "invalid UTF-8"))?;
            if old.bytes.contains(&0) {
                return Err(Fault::new(FaultCode::Unsupported, "binary file"));
            }
            if text.matches(before).count() != count {
                return Err(Fault::new(
                    FaultCode::Conflict,
                    "unexpected literal match count",
                ));
            }
            let removed = count
                .checked_mul(before.len())
                .and_then(|n| text.len().checked_sub(n));
            let output = count
                .checked_mul(after.len())
                .and_then(|n| removed.and_then(|r| r.checked_add(n)));
            if !output.is_some_and(|n| n <= limit) {
                return Err(Fault::new(
                    FaultCode::EditTooLarge,
                    "output exceeds edit limit",
                ));
            }
            Ok(text.replace(before, after).into_bytes())
        })
    }

    fn edit(
        &self,
        path: &Path,
        options: EditOptions<'_>,
        save: &mut SaveBackup<'_>,
        cancelled: &dyn Fn() -> bool,
        transform: impl FnOnce(&Snapshot) -> Result<Vec<u8>>,
    ) -> Result<WriteReceipt> {
        let _lock = self.lock(cancelled)?;
        check_cancel(cancelled)?;
        let parent = self.parent(path)?;
        if matches!(options.expected, RevisionCheck::CreateOnly)
            && identity_snapshot(&parent)?.metadata.is_some()
        {
            return Err(Fault::new(FaultCode::Conflict, "file already exists"));
        }
        let old = snapshot(&parent, Some(options.limit))?;
        match options.expected {
            RevisionCheck::Exact(expected) if old.rev != expected => {
                return Err(Fault::new(
                    FaultCode::StaleRevision,
                    "revision differs; reread",
                ));
            }
            RevisionCheck::CreateOnly if old.metadata.is_some() => {
                return Err(Fault::new(FaultCode::Conflict, "file already exists"));
            }
            _ => {}
        }
        let bytes = transform(&old)?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err(Fault::new(FaultCode::Unsupported, "output too large"));
        }
        let new_revision = revision(&bytes);
        let diff = if options.include_diff {
            unified_diff(&parent.path(), &old.bytes, &bytes)
        } else {
            String::new()
        };
        if options.preview {
            return Ok(WriteReceipt {
                path: parent.path(),
                revision: old.rev.clone(),
                previous_revision: old.rev,
                backup: None,
                preview: true,
                verified: false,
                diff,
                removed_revision: None,
            });
        }
        let backup = save(&Backup {
            path: parent.path(),
            bytes: old.bytes.clone(),
            revision: old.rev.clone(),
            mode: old.metadata.as_ref().map_or(0o600, |m| m.mode() & 0o7777),
        })?;
        if backup.is_empty() {
            return Err(Fault::new(FaultCode::VerificationFailed, "empty backup ID"));
        }
        let mut temp = tempfile::NamedTempFile::new_in(&parent.proc_path)?;
        temp.write_all(&bytes)?;
        let mode = if options.strip_special_mode_bits {
            old.metadata.as_ref().map(|m| m.mode() & 0o777)
        } else {
            options.mode
        };
        preserve_metadata(&old, temp.as_file(), mode)?;
        temp.as_file().sync_all()?;
        let temp_meta = temp.as_file().metadata()?;
        parent.verify()?;
        let actual = if old.metadata.is_none() {
            identity_snapshot(&parent)?
        } else {
            snapshot(&parent, Some(options.limit))?
        };
        if !unchanged(&old, &actual) {
            if matches!(options.expected, RevisionCheck::CreateOnly) && actual.metadata.is_some() {
                return Err(Fault::new(FaultCode::Conflict, "file already exists"));
            }
            return Err(Fault::new(
                FaultCode::StaleRevision,
                "changed before publication",
            ));
        }
        check_cancel(cancelled)?;
        // Disarm tempfile cleanup before rename so a successful rename never
        // triggers an unlink of a name that could have been reused.
        let (_temp_file, temp_path) = temp.keep().map_err(|e| Fault::from(e.error))?;
        let temp_name = temp_path
            .file_name()
            .ok_or_else(|| Fault::new(FaultCode::VerificationFailed, "missing temporary leaf"))?;
        if let Err(error) = rename(
            &parent,
            temp_name,
            &parent,
            &parent.leaf,
            old.metadata.is_none(),
        ) {
            // Only clean up our own temporary inode. The final name is never
            // unlinked here. A hostile non-cooperating writer can still race
            // a check/unlink; the host must control access to the directory.
            if fs::symlink_metadata(&temp_path).is_ok_and(|m| same_inode(&m, &temp_meta)) {
                let _ = fs::remove_file(&temp_path);
            }
            return Err(error);
        }
        let failure = |message| Fault::published(&parent.path(), Some(backup.clone()), message);
        sync_directory(&parent.dir, "write-published")
            .map_err(|_| failure("published but directory sync failed"))?;
        parent
            .verify()
            .map_err(|_| failure("published but parent changed"))?;
        let actual = snapshot(&parent, Some(options.limit))
            .map_err(|_| failure("published but verification read failed"))?;
        if actual.rev != new_revision
            || !actual
                .metadata
                .as_ref()
                .is_some_and(|m| same_inode(m, &temp_meta))
        {
            return Err(failure("published file differs"));
        }
        Ok(WriteReceipt {
            path: parent.path(),
            revision: new_revision,
            previous_revision: old.rev,
            backup: Some(backup),
            preview: false,
            verified: true,
            diff,
            removed_revision: None,
        })
    }

    /// Restore a manifest resolved by the caller's trusted backup store.
    /// Check its path, checksum and mode before any replacement.
    pub fn restore(
        &self,
        path: &Path,
        backup: &Backup,
        expected_revision: &str,
        save: &mut SaveBackup<'_>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<WriteReceipt> {
        if self.parent(path)?.path() != backup.path || backup.mode > 0o7777 {
            return Err(Fault::new(
                FaultCode::InvalidParams,
                "backup belongs to another path or invalid mode",
            ));
        }
        if backup.revision == "missing" {
            if !backup.bytes.is_empty() {
                return Err(Fault::new(
                    FaultCode::VerificationFailed,
                    "invalid creation backup",
                ));
            }
            return self.undo_creation(path, expected_revision, cancelled);
        }
        if backup.bytes.len() as u64 > MAX_BYTES {
            return Err(Fault::new(
                FaultCode::Unsupported,
                "backup exceeds write size limit",
            ));
        }
        if revision(&backup.bytes) != backup.revision {
            return Err(Fault::new(
                FaultCode::VerificationFailed,
                "backup checksum mismatch",
            ));
        }
        self.edit(
            path,
            EditOptions {
                mode: Some(backup.mode),
                ..EditOptions::versioned(expected_revision, false)
            },
            save,
            cancelled,
            |_| Ok(backup.bytes.clone()),
        )
    }

    fn undo_creation(
        &self,
        path: &Path,
        expected: &str,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<WriteReceipt> {
        let _lock = self.lock(cancelled)?;
        let parent = self.parent(path)?;
        let old = current(&parent)?;
        if old.rev != expected {
            return Err(Fault::new(FaultCode::StaleRevision, "created file changed"));
        }
        Self::remove_verified(&parent, &old, current, cancelled)?;
        Ok(WriteReceipt {
            path: parent.path(),
            revision: "missing".into(),
            previous_revision: old.rev.clone(),
            backup: None,
            preview: false,
            verified: true,
            diff: String::new(),
            removed_revision: Some(old.rev),
        })
    }

    /// Unlink a single regular file without requiring read access to its bytes.
    pub fn delete_file(&self, path: &Path, cancelled: &dyn Fn() -> bool) -> Result<PathBuf> {
        let _lock = self.lock(cancelled)?;
        let parent = self.parent(path)?;
        let old = identity_snapshot(&parent)?;
        Self::remove_verified(&parent, &old, identity_snapshot, cancelled)?;
        Ok(parent.path())
    }

    fn remove_verified(
        parent: &Parent,
        old: &Snapshot,
        inspect: fn(&Parent) -> Result<Snapshot>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<()> {
        let meta = old
            .metadata
            .as_ref()
            .ok_or_else(|| Fault::new(FaultCode::NotFound, "file missing"))?;
        // Private random quarantine avoids deleting an unchecked source name.
        let temp = tempfile::Builder::new()
            .prefix(".yesko-quarantine-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(&parent.proc_path)?;
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(temp.path())?;
        let quarantine = Parent {
            named: parent
                .named
                .join(temp.path().file_name().expect("temporary directory name")),
            proc_path: fd_path(&dir),
            dir,
            leaf: "retained".into(),
        };
        parent.verify()?;
        quarantine.verify()?;
        if !unchanged(old, &inspect(parent)?) {
            return Err(Fault::new(
                FaultCode::StaleRevision,
                "file changed before removal",
            ));
        }
        check_cancel(cancelled)?;
        rename(parent, &parent.leaf, &quarantine, &quarantine.leaf, true)?;
        // Never let a TempDir destructor remove an unverified moved file.
        let temp_path = temp.keep();
        let retained = |message| Fault::retained(&quarantine.path(), message);
        sync_directory(&parent.dir, "undo-moved-parent")
            .map_err(|_| retained("quarantine move completed but parent sync failed"))?;
        sync_directory(&quarantine.dir, "undo-moved-quarantine")
            .map_err(|_| retained("quarantine move completed but quarantine sync failed"))?;
        let moved =
            inspect(&quarantine).map_err(|_| retained("quarantined file could not be verified"))?;
        if moved.rev != old.rev
            || !moved
                .metadata
                .as_ref()
                .is_some_and(|m| same_after_rename(m, meta))
        {
            if parent.verify().is_ok()
                && quarantine.verify().is_ok()
                && rename(&quarantine, &quarantine.leaf, parent, &parent.leaf, true).is_ok()
            {
                parent
                    .dir
                    .sync_all()
                    .map_err(|_| Fault::published(&parent.path(), None, "rollback sync failed"))?;
                quarantine.dir.sync_all().map_err(|_| {
                    Fault::published(&parent.path(), None, "rollback quarantine sync failed")
                })?;
                let _ = fs::remove_dir(&temp_path);
                return Err(Fault::new(
                    FaultCode::StaleRevision,
                    "file changed during removal; returned to source",
                ));
            }
            return Err(retained(
                "file changed during removal; retained for recovery",
            ));
        }
        quarantine
            .verify()
            .map_err(|_| retained("quarantine path changed"))?;
        if !unchanged(
            &moved,
            &inspect(&quarantine).map_err(|_| retained("quarantine recheck failed"))?,
        ) {
            return Err(retained("quarantine changed before unlink"));
        }
        fs::remove_file(quarantine.pinned())
            .map_err(|_| retained("verified quarantine removal failed"))?;
        let removed = |message| Fault::removed(&parent.path(), message);
        let quarantine_sync = sync_directory(&quarantine.dir, "undo-removed-quarantine");
        fs::remove_dir(&temp_path)
            .map_err(|_| removed("file removed but quarantine directory cleanup failed"))?;
        let parent_sync = sync_directory(&parent.dir, "undo-removed-parent");
        quarantine_sync.map_err(|_| removed("file removed but quarantine sync failed"))?;
        parent_sync.map_err(|_| removed("file removed but parent sync failed"))?;
        parent
            .verify()
            .map_err(|_| removed("file removed but parent changed"))?;
        match fs::symlink_metadata(parent.pinned()) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            _ => return Err(removed("original path reappeared or absence unverified")),
        }
        Ok(())
    }

    pub fn move_file(
        &self,
        source: &Path,
        destination: &Path,
        expected_revision: Option<&str>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<MoveReceipt> {
        self.move_core(source, destination, expected_revision, true, cancelled)
    }

    /// Move without a file-content read; kernel atomic
    /// no-replace rename, inode identity and directory sync verification.
    pub fn move_file_unversioned(
        &self,
        source: &Path,
        destination: &Path,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<UnversionedMoveReceipt> {
        self.move_core(source, destination, None, false, cancelled)?;
        Ok(UnversionedMoveReceipt {
            source: source.to_owned(),
            destination: destination.to_owned(),
            moved: true,
        })
    }

    fn move_core(
        &self,
        source: &Path,
        destination: &Path,
        expected_revision: Option<&str>,
        hash_contents: bool,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<MoveReceipt> {
        let _lock = self.lock(cancelled)?;
        let inspect = |parent: &Parent| {
            if hash_contents {
                snapshot(parent, None)
            } else {
                identity_snapshot(parent)
            }
        };
        check_cancel(cancelled)?;
        let from = self.parent(source)?;
        let to = self.parent(destination)?;
        if from.path() == to.path() {
            return Err(Fault::new(
                if hash_contents {
                    FaultCode::InvalidParams
                } else {
                    FaultCode::Conflict
                },
                "same source and destination",
            ));
        }
        let old = inspect(&from)?;
        let meta = old
            .metadata
            .as_ref()
            .ok_or_else(|| Fault::new(FaultCode::NotFound, "source missing"))?;
        if expected_revision.is_some_and(|expected| expected != old.rev) {
            return Err(Fault::new(
                FaultCode::StaleRevision,
                "source revision differs",
            ));
        }
        from.verify()?;
        to.verify()?;
        if !unchanged(&old, &inspect(&from)?) {
            return Err(Fault::new(
                FaultCode::StaleRevision,
                "source changed before move",
            ));
        }
        check_cancel(cancelled)?;
        rename(&from, &from.leaf, &to, &to.leaf, true)?;
        let failure = |message| Fault::retained(&to.path(), message);
        sync_directory(&from.dir, "move-source")
            .map_err(|_| failure("move completed but source directory sync failed"))?;
        sync_directory(&to.dir, "move-destination")
            .map_err(|_| failure("move completed but destination directory sync failed"))?;
        from.verify()
            .map_err(|_| failure("source parent changed after move"))?;
        to.verify()
            .map_err(|_| failure("destination parent changed after move"))?;
        let actual = inspect(&to)
            .map_err(|_| failure("move completed but destination verification failed"))?;
        if actual.rev != old.rev
            || !actual
                .metadata
                .as_ref()
                .is_some_and(|m| same_after_rename(m, meta))
        {
            // Roll back only the destination object just observed, and never
            // overwrite a source name recreated by an independent writer.
            if actual.metadata.is_some()
                && inspect(&to).is_ok_and(|now| unchanged(&actual, &now))
                && from.verify().is_ok()
                && to.verify().is_ok()
                && rename(&to, &to.leaf, &from, &from.leaf, true).is_ok()
            {
                let rollback = |message| Fault::published(&from.path(), None, message);
                from.dir
                    .sync_all()
                    .map_err(|_| rollback("rollback source sync failed"))?;
                to.dir
                    .sync_all()
                    .map_err(|_| rollback("rollback destination sync failed"))?;
                return Err(Fault::new(
                    FaultCode::StaleRevision,
                    "source changed during move; destination returned to source",
                ));
            }
            return Err(failure("destination differs; inspect both paths"));
        }
        match fs::symlink_metadata(from.pinned()) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            _ => return Err(failure("source path reappeared or could not be checked")),
        }
        Ok(MoveReceipt {
            source: from.path(),
            destination: to.path(),
            revision: old.rev,
            mode: meta.mode() & 0o7777,
            verified: true,
        })
    }
}

#[cfg(test)]
mod sync_fault_tests {
    use super::*;
    #[test]
    fn move_post_rename_sync_failure_retains_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let ops = FileOps::new(dir.path()).unwrap();
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        fs::write(&a, b"fixture").unwrap();
        FAIL_SYNC.with(|f| f.set(Some("move-source")));
        let err = ops
            .move_file(&a, &b, Some(&revision(b"fixture")), &|| false)
            .unwrap_err();
        assert_eq!(err.code, FaultCode::VerificationFailed);
        assert!(err.mutation_completed);
        assert_eq!(err.retained_path.as_ref(), Some(&b));
        assert_eq!(fs::read(&b).unwrap(), b"fixture");
        assert!(!a.exists());
    }
    #[test]
    fn creation_undo_post_rename_and_post_unlink_sync_faults() {
        for stage in [
            "undo-moved-parent",
            "undo-removed-quarantine",
            "undo-removed-parent",
        ] {
            FAIL_SYNC.with(|f| f.set(None));
            let dir = tempfile::tempdir().unwrap();
            let ops = FileOps::new(dir.path()).unwrap();
            let a = dir.path().join("a");
            let mut saved = None;
            let written = ops
                .write(
                    &a,
                    "fixture",
                    "missing",
                    false,
                    &mut |b: &Backup| {
                        saved = Some(b.clone());
                        Ok("creation".into())
                    },
                    &|| false,
                )
                .unwrap();
            FAIL_SYNC.with(|f| f.set(Some(stage)));
            let err = ops
                .restore(
                    &a,
                    &saved.unwrap(),
                    &written.revision,
                    &mut |_| unreachable!(),
                    &|| false,
                )
                .unwrap_err();
            assert_eq!(err.code, FaultCode::VerificationFailed);
            assert!(err.mutation_completed);
            assert!(!a.exists());
            if stage == "undo-moved-parent" {
                assert!(!err.removed);
                assert_eq!(fs::read(err.retained_path.unwrap()).unwrap(), b"fixture");
            } else {
                assert!(err.removed);
                assert!(err.retained_path.is_none());
                assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
            }
        }
    }
    #[test]
    fn write_post_publish_sync_fault_reports_backup_and_actual_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let ops = FileOps::new(dir.path()).unwrap();
        let a = dir.path().join("a");
        fs::write(&a, b"old").unwrap();
        FAIL_SYNC.with(|f| f.set(Some("write-published")));
        let err = ops
            .write(
                &a,
                "new",
                &revision(b"old"),
                false,
                &mut |_| Ok("backup".into()),
                &|| false,
            )
            .unwrap_err();
        assert_eq!(err.code, FaultCode::VerificationFailed);
        assert!(err.mutation_completed);
        assert_eq!(err.backup.as_deref(), Some("backup"));
        assert_eq!(fs::read(&a).unwrap(), b"new");
    }
}
