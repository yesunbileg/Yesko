//! Linux-only verified local file reads. The caller supplies a fail-closed
//! policy and canonical absolute paths with the final leaf preserved.
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

pub const TEXT_BYTES: usize = 256 * 1024;
const JS_MAX_SAFE: u64 = 9_007_199_254_740_991;

#[derive(Debug)]
pub enum FileError {
    InvalidParams,
    Symlink,
    Unsupported,
    NotFound,
    Denied,
    StaleRevision,
    TooLarge { limit: usize },
    InvalidText,
    VerificationFailed(io::Error),
}

impl FileError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidParams | Self::Symlink | Self::InvalidText => "invalid_params",
            Self::Unsupported => "unsupported",
            Self::NotFound => "not_found",
            Self::Denied => "permission_denied",
            Self::StaleRevision => "stale_revision",
            Self::TooLarge { .. } => "EFBIG",
            Self::VerificationFailed(_) => "verification_failed",
        }
    }
}

impl fmt::Display for FileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { limit } => {
                write!(f, "File exceeds {limit} bytes. Use a smaller copy.")
            }
            Self::InvalidParams => f.write_str("Invalid path or read range."),
            Self::Symlink => f.write_str("Select the symlink target explicitly."),
            Self::Unsupported => f.write_str("Unsupported filesystem object."),
            Self::NotFound => f.write_str("File not found."),
            Self::Denied => f.write_str("Permission denied."),
            Self::StaleRevision => f.write_str("File changed during access. Retry the request."),
            Self::InvalidText => f.write_str("Expected UTF-8 text without NUL bytes."),
            Self::VerificationFailed(_) => f.write_str("File verification failed."),
        }
    }
}
impl std::error::Error for FileError {}

pub type Result<T> = std::result::Result<T, FileError>;

fn io_error(error: io::Error, initial: bool) -> FileError {
    match error.raw_os_error() {
        Some(libc::ELOOP) => FileError::Symlink,
        Some(libc::ENXIO | libc::ENODEV) => FileError::Unsupported,
        Some(libc::ENOENT | libc::ENOTDIR) if initial => FileError::NotFound,
        Some(libc::ENOENT | libc::ENOTDIR | libc::ESTALE) => FileError::StaleRevision,
        Some(libc::EACCES | libc::EPERM) => FileError::Denied,
        _ => FileError::VerificationFailed(error),
    }
}

fn same_object(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}
fn same_snapshot(a: &Metadata, b: &Metadata) -> bool {
    same_object(a, b)
        && a.len() == b.len()
        && a.mtime() == b.mtime()
        && a.mtime_nsec() == b.mtime_nsec()
        && a.ctime() == b.ctime()
        && a.ctime_nsec() == b.ctime_nsec()
        && a.mode() == b.mode()
}
fn check_type(st: &Metadata, metadata: bool) -> Result<()> {
    if st.file_type().is_symlink() {
        Err(FileError::Symlink)
    } else if st.is_file() || (metadata && st.is_dir()) {
        Ok(())
    } else {
        Err(FileError::Unsupported)
    }
}
fn fd_path(file: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

#[derive(Debug, PartialEq, Eq)]
pub struct FileInfo {
    pub kind: &'static str,
    pub size_bytes: Option<u64>,
    pub modified_at: SystemTime,
}
/// A read-only, bounded snapshot for revision-checked mutation callers.
/// The metadata and digest describe the same verified descriptor as `bytes`.
#[derive(Debug)]
pub struct CurrentFile {
    pub bytes: Vec<u8>,
    pub revision: String,
    pub metadata: Option<Metadata>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct RevisionPage {
    pub status: &'static str,
    pub path: PathBuf,
    pub revision: String,
    pub size: u64,
    pub mode: String,
    pub offset: u64,
    pub text: String,
    pub next: Option<u64>,
}
#[derive(Debug, PartialEq, Eq)]
pub struct LinePage {
    pub path: PathBuf,
    pub offset: usize,
    pub length: usize,
    pub total_lines: usize,
    pub text: String,
    pub next_offset: Option<usize>,
    pub truncated: bool,
}
#[derive(Debug)]
pub struct BatchItem {
    pub path: PathBuf,
    pub result: Result<String>,
}
#[derive(Debug)]
pub struct BatchRead {
    pub results: Vec<BatchItem>,
    pub total_bytes: usize,
}

/// `check_resolved` must enforce the host's allowed-root policy, not simply
/// return the input. It is called before lookup and again on the pinned path.
/// This is a race-detecting read API, not an OS sandbox or an immutable snapshot.
pub struct VerifiedFiles<P> {
    check_resolved: P,
}
impl<P> VerifiedFiles<P>
where
    P: Fn(&Path) -> Result<PathBuf>,
{
    pub fn new(check_resolved: P) -> Self {
        Self { check_resolved }
    }

    fn verify_name(&self, file: &File, path: &Path, expected: &Metadata) -> Result<()> {
        let actual = fs::read_link(fd_path(file)).map_err(|e| io_error(e, false))?;
        if actual != path {
            return Err(FileError::StaleRevision);
        }
        let approved = (self.check_resolved)(&actual).map_err(|error| match error {
            FileError::NotFound => FileError::StaleRevision,
            other => other,
        })?;
        if approved != actual {
            return Err(FileError::StaleRevision);
        }
        let named = fs::symlink_metadata(path).map_err(|e| io_error(e, false))?;
        if !same_object(expected, &named) || named.file_type().is_symlink() {
            return Err(FileError::StaleRevision);
        }
        Ok(())
    }

    fn pin(&self, path: &Path, metadata: bool) -> Result<(File, Metadata)> {
        self.pin_with(path, metadata, || {})
    }

    // Private injection point for deterministic stat-to-open regression tests.
    // Production callers always use the no-op hook in `pin`.
    fn pin_with(
        &self,
        path: &Path,
        metadata: bool,
        before_open: impl FnOnce(),
    ) -> Result<(File, Metadata)> {
        if !path.is_absolute() || (self.check_resolved)(path)? != path {
            return Err(FileError::Denied);
        }
        let named = fs::symlink_metadata(path).map_err(|e| io_error(e, true))?;
        check_type(&named, metadata)?;
        before_open();
        // O_PATH never opens a FIFO/device for I/O, even if swapped in.
        let pin = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|e| io_error(e, false))?;
        let opened = pin.metadata().map_err(|e| io_error(e, false))?;
        check_type(&opened, metadata)?;
        if !same_object(&named, &opened) {
            return Err(FileError::StaleRevision);
        }
        self.verify_name(&pin, path, &opened)?;
        Ok((pin, opened))
    }

    fn open_read(&self, path: &Path) -> Result<(File, Metadata)> {
        let (pin, pinned) = self.pin(path, false)?;
        // Reopen only the pinned regular inode, never the original filename.
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(fd_path(&pin))
            .map_err(|e| io_error(e, false))?;
        let opened = file.metadata().map_err(|e| io_error(e, false))?;
        check_type(&opened, false)?;
        if !same_snapshot(&pinned, &opened) {
            return Err(FileError::StaleRevision);
        }
        self.verify_name(&file, path, &opened)?;
        Ok((file, opened))
    }

    fn finish_read(&self, file: &File, path: &Path, before: &Metadata) -> Result<()> {
        self.verify_name(file, path, before)?;
        let after = file.metadata().map_err(|e| io_error(e, false))?;
        if !same_snapshot(before, &after) {
            return Err(FileError::StaleRevision);
        }
        Ok(())
    }

    pub fn get_info(&self, path: &Path) -> Result<FileInfo> {
        let (pin, st) = self.pin(path, true)?;
        if st.is_file() && st.len() > JS_MAX_SAFE {
            return Err(FileError::InvalidParams);
        }
        self.finish_read(&pin, path, &st)?;
        Ok(FileInfo {
            kind: if st.is_file() { "file" } else { "directory" },
            size_bytes: st.is_file().then_some(st.len()),
            modified_at: st.modified().map_err(|e| io_error(e, false))?,
        })
    }

    pub fn read_bounded_file(&self, path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
        self.read_bounded_snapshot(path, max_bytes)
            .map(|(data, _)| data)
    }

    /// Legacy no-range text response; the range/batch APIs instead require
    /// valid UTF-8 without NUL bytes. Host supplies its per-file byte limit.
    pub fn read_text(&self, path: &Path, max_bytes: usize) -> Result<String> {
        let data = self.read_bounded_file(path, max_bytes)?;
        Ok(String::from_utf8_lossy(&data).into_owned())
    }

    /// OMNI `current` equivalent with an explicit memory budget. The caller
    /// must authorize missing leaves in its resolver if creation is permitted,
    /// and must never return NotFound for denied paths. Only initial NotFound
    /// becomes `missing`; races remain StaleRevision.
    /// No writes, locks or mutation operations are performed here.
    pub fn current(&self, path: &Path, max_bytes: usize) -> Result<CurrentFile> {
        match self.read_bounded_snapshot(path, max_bytes) {
            Ok((bytes, metadata)) => Ok(CurrentFile {
                revision: format!("{:x}", Sha256::digest(&bytes)),
                bytes,
                metadata: Some(metadata),
            }),
            Err(FileError::NotFound) => Ok(CurrentFile {
                bytes: Vec::new(),
                revision: "missing".to_owned(),
                metadata: None,
            }),
            Err(error) => Err(error),
        }
    }

    fn read_bounded_snapshot(&self, path: &Path, max_bytes: usize) -> Result<(Vec<u8>, Metadata)> {
        let (file, st) = self.open_read(path)?;
        let too_large = || FileError::TooLarge { limit: max_bytes };
        let size = usize::try_from(st.len()).map_err(|_| too_large())?;
        if size > max_bytes {
            return Err(too_large());
        }
        let probe = size.checked_add(1).ok_or_else(too_large)?;
        let mut data = Vec::new();
        data.try_reserve_exact(probe).map_err(|_| too_large())?;
        let mut limited = (&file).take(probe as u64);
        limited
            .read_to_end(&mut data)
            .map_err(|e| io_error(e, false))?;
        let end = file.metadata().map_err(|e| io_error(e, false))?;
        if data.len() > max_bytes || end.len() > max_bytes as u64 {
            return Err(too_large());
        }
        if data.len() != size {
            return Err(FileError::StaleRevision);
        }
        self.finish_read(&file, path, &st)?;
        Ok((data, st))
    }

    /// OMNI file.read: hash the entire file while retaining only the requested
    /// byte range. Hashing and the page use the same descriptor and pass.
    pub fn read_revision_page(
        &self,
        path: &Path,
        offset: u64,
        length: usize,
    ) -> Result<RevisionPage> {
        if !(1..=TEXT_BYTES).contains(&length) {
            return Err(FileError::InvalidParams);
        }
        let (mut file, st) = self.open_read(path)?;
        let end = offset.saturating_add(length as u64);
        let mut hash = Sha256::new();
        let mut page = Vec::with_capacity(length);
        let mut pos = 0_u64;
        let mut buf = [0_u8; 64 * 1024];
        loop {
            let n = match file.read(&mut buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                other => other.map_err(|e| io_error(e, false))?,
            };
            if n == 0 {
                break;
            }
            let next = pos.checked_add(n as u64).ok_or(FileError::StaleRevision)?;
            if next > st.len() {
                return Err(FileError::StaleRevision);
            }
            hash.update(&buf[..n]);
            let from = offset.max(pos);
            let to = end.min(next);
            if from < to {
                page.extend_from_slice(&buf[(from - pos) as usize..(to - pos) as usize]);
            }
            pos = next;
        }
        if pos != st.len() {
            return Err(FileError::StaleRevision);
        }
        self.finish_read(&file, path, &st)?;
        let continuation = offset.saturating_add(page.len() as u64);
        Ok(RevisionPage {
            status: "ok",
            path: path.to_path_buf(),
            revision: format!("{:x}", hash.finalize()),
            size: st.len(),
            mode: format!("0o{:o}", st.mode() & 0o7777),
            offset,
            text: String::from_utf8_lossy(&page).into_owned(),
            next: (continuation < st.len()).then_some(continuation),
        })
    }

    pub fn read_text_range(
        &self,
        path: &Path,
        offset: i64,
        length: usize,
        max_bytes: usize,
    ) -> Result<LinePage> {
        if offset.unsigned_abs() > JS_MAX_SAFE || !(1..=1000).contains(&length) {
            return Err(FileError::InvalidParams);
        }
        let text = verified_text(self.read_bounded_file(path, max_bytes)?)?;
        let total_lines = text.bytes().filter(|b| *b == b'\n').count()
            + if !text.is_empty() && !text.ends_with('\n') {
                1
            } else {
                0
            };
        let start = if offset < 0 {
            total_lines.saturating_sub(usize::try_from(offset.unsigned_abs()).unwrap_or(usize::MAX))
        } else {
            total_lines.min(usize::try_from(offset).unwrap_or(usize::MAX))
        };
        let count = length.min(total_lines - start);
        let boundary = |n: usize| {
            if n == 0 {
                0
            } else {
                text.match_indices('\n')
                    .nth(n - 1)
                    .map_or(text.len(), |(i, _)| i + 1)
            }
        };
        let next_offset = (start + count < total_lines).then_some(start + count);
        Ok(LinePage {
            path: path.to_path_buf(),
            offset: start,
            length: count,
            total_lines,
            text: text[boundary(start)..boundary(start + count)].to_owned(),
            next_offset,
            truncated: next_offset.is_some(),
        })
    }

    pub fn read_multiple_files(&self, paths: &[PathBuf], max_bytes: usize) -> Result<BatchRead> {
        if !(1..=10).contains(&paths.len()) {
            return Err(FileError::InvalidParams);
        }
        let mut total_bytes = 0;
        let mut results = Vec::with_capacity(paths.len());
        for path in paths {
            let result = self
                .read_bounded_file(path, max_bytes - total_bytes)
                .and_then(verified_text);
            if let Ok(text) = &result {
                total_bytes += text.len();
            }
            results.push(BatchItem {
                path: path.clone(),
                result,
            });
        }
        Ok(BatchRead {
            results,
            total_bytes,
        })
    }
}

fn verified_text(bytes: Vec<u8>) -> Result<String> {
    if bytes.contains(&0) {
        return Err(FileError::InvalidText);
    }
    String::from_utf8(bytes).map_err(|_| FileError::InvalidText)
}

#[cfg(test)]
mod pre_open_tests {
    use super::*;
    use std::os::unix::{fs::symlink, net::UnixListener};
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "ud-file-pre-open-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&root).unwrap();
            Self(fs::canonicalize(root).unwrap())
        }

        fn policy(&self, path: &Path) -> Result<PathBuf> {
            if path.starts_with(&self.0) {
                Ok(path.to_path_buf())
            } else {
                Err(FileError::Denied)
            }
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn rejects_symlink_swapped_after_initial_stat() {
        let f = Fixture::new();
        let path = f.0.join("file");
        let target = f.0.join("target");
        fs::write(&path, b"original").unwrap();
        fs::write(&target, b"synthetic target").unwrap();
        let reader = VerifiedFiles::new(|p| f.policy(p));
        let error = reader
            .pin_with(&path, false, || {
                fs::remove_file(&path).unwrap();
                symlink(&target, &path).unwrap();
            })
            .unwrap_err();
        assert_eq!(error.code(), "invalid_params");
    }

    #[test]
    fn rejects_socket_swapped_after_initial_stat() {
        let f = Fixture::new();
        let path = f.0.join("file");
        fs::write(&path, b"original").unwrap();
        let reader = VerifiedFiles::new(|p| f.policy(p));
        let mut endpoint = None;
        let error = reader
            .pin_with(&path, false, || {
                fs::remove_file(&path).unwrap();
                endpoint = Some(UnixListener::bind(&path).unwrap());
            })
            .unwrap_err();
        assert_eq!(error.code(), "unsupported");
        assert!(endpoint.is_some());
    }

    #[test]
    fn disappearance_after_initial_stat_is_stale() {
        let f = Fixture::new();
        let path = f.0.join("file");
        fs::write(&path, b"original").unwrap();
        let reader = VerifiedFiles::new(|p| f.policy(p));
        let error = reader
            .pin_with(&path, false, || {
                fs::remove_file(&path).unwrap();
            })
            .unwrap_err();
        assert_eq!(error.code(), "stale_revision");
    }
}
