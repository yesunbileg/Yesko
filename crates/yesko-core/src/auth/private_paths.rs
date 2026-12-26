//! Descriptor-relative Linux operations; never follow symlinks in trusted paths.
use std::{
    ffi::{CString, OsStr},
    fs::File,
    io::{self, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::ffi::OsStrExt,
    },
    path::{Component, Path, PathBuf},
};
const DIR: libc::c_int = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
fn deny() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "Untrusted private path")
}
fn uid() -> u32 {
    unsafe { libc::getuid() }
}
fn c(s: &OsStr) -> io::Result<CString> {
    CString::new(s.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))
}
fn cvt(rc: libc::c_int) -> io::Result<()> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
fn owned(fd: libc::c_int) -> io::Result<File> {
    cvt(fd)?;
    Ok(unsafe { File::from_raw_fd(fd) })
}
fn open_at(parent: &File, name: &CString, flags: libc::c_int, mode: u32) -> io::Result<File> {
    owned(unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            flags,
            mode as libc::mode_t,
        )
    })
}
fn stat(file: &File) -> io::Result<libc::stat> {
    let mut s = std::mem::MaybeUninit::uninit();
    cvt(unsafe { libc::fstat(file.as_raw_fd(), s.as_mut_ptr()) })?;
    Ok(unsafe { s.assume_init() })
}
fn abs(path: &Path) -> io::Result<PathBuf> {
    let path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut out = PathBuf::from("/");
    for part in path.components() {
        match part {
            Component::Normal(x) => out.push(x),
            Component::ParentDir => {
                out.pop();
            }
            _ => {}
        }
    }
    if out == Path::new("/") {
        return Err(deny());
    }
    Ok(out)
}
fn verify_ancestor(file: &File, path: &Path) -> io::Result<()> {
    let s = stat(file)?;
    let sticky_tmp = path == Path::new("/tmp") && s.st_uid == 0 && s.st_mode & libc::S_ISVTX != 0;
    if s.st_mode & libc::S_IFMT != libc::S_IFDIR
        || (s.st_uid != 0 && s.st_uid != uid())
        || (s.st_mode & 0o022 != 0 && !sticky_tmp)
    {
        return Err(deny());
    }
    Ok(())
}
fn mkdir_at(parent: &File, name: &CString) -> io::Result<()> {
    match cvt(unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) }) {
        Ok(()) => parent.sync_all(),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        r => r,
    }
}
fn parent(path: &Path, create_ancestors: bool) -> io::Result<(File, CString)> {
    let path = abs(path)?;
    let mut fd = owned(unsafe { libc::open(c"/".as_ptr(), DIR) })?;
    let root = stat(&fd)?;
    if root.st_uid != 0 || root.st_mode & 0o022 != 0 {
        return Err(deny());
    }
    let mut traversed = PathBuf::from("/");
    for part in path.parent().ok_or_else(deny)?.components() {
        if let Component::Normal(name) = part {
            traversed.push(name);
            let name = c(name)?;
            if create_ancestors {
                mkdir_at(&fd, &name)?;
            }
            let child = open_at(&fd, &name, DIR, 0)?;
            verify_ancestor(&child, &traversed)?;
            fd = child;
        }
    }
    Ok((fd, c(path.file_name().ok_or_else(deny)?)?))
}
fn check_dir(fd: &File) -> io::Result<()> {
    let s = stat(fd)?;
    if s.st_mode & libc::S_IFMT != libc::S_IFDIR || s.st_uid != uid() || s.st_mode & 0o077 != 0 {
        return Err(deny());
    }
    Ok(())
}
fn ensure_dir(path: &Path, recursive: bool) -> io::Result<PathBuf> {
    let path = abs(path)?;
    let (p, leaf) = parent(&path, recursive)?;
    mkdir_at(&p, &leaf)?;
    let fd = open_at(&p, &leaf, DIR, 0)?;
    let s = stat(&fd)?;
    if s.st_uid != uid() || s.st_mode & libc::S_IFMT != libc::S_IFDIR {
        return Err(deny());
    }
    if s.st_mode & 0o077 != 0 {
        cvt(unsafe { libc::fchmod(fd.as_raw_fd(), 0o700) })?;
    }
    check_dir(&fd)?;
    Ok(path)
}
pub fn private_dir(path: &Path) -> io::Result<PathBuf> {
    ensure_dir(path, false)
}
pub fn private_dir_recursive(path: &Path) -> io::Result<PathBuf> {
    ensure_dir(path, true)
}
pub fn fallback_dir() -> io::Result<PathBuf> {
    private_dir(&PathBuf::from(format!("/tmp/yesko-{}", uid())))
}
pub fn runtime_dir(configured: Option<&Path>) -> io::Result<PathBuf> {
    if let Some(base) = configured {
        let target = base.join("yesko");
        if let Ok((p, _)) = parent(&target, false) {
            if check_dir(&p).is_ok() {
                if let Ok(path) = private_dir(&target) {
                    return Ok(path);
                }
            }
        }
    }
    fallback_dir()
}
/// Read-only validation for a leaf whose containing directory must be
/// owner-private. Ancestors are traversed without following symlinks.
pub fn verify_private_parent(path: &Path) -> io::Result<()> {
    if !path.is_absolute()
        || path.file_name().is_none()
        || path.components().any(|part| part == Component::ParentDir)
    {
        return Err(deny());
    }
    let (dir, _) = parent(path, false)?;
    check_dir(&dir)
}

pub fn open_private_file(path: &Path, flags: libc::c_int, mode: u32) -> io::Result<File> {
    let (p, leaf) = parent(path, false)?;
    let truncate = flags & libc::O_TRUNC != 0;
    let fd = open_at(
        &p,
        &leaf,
        (flags & !libc::O_TRUNC) | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        mode,
    )?;
    let s = stat(&fd)?;
    if s.st_mode & libc::S_IFMT != libc::S_IFREG || s.st_uid != uid() || s.st_mode & 0o077 != 0 {
        return Err(deny());
    }
    if truncate {
        cvt(unsafe { libc::ftruncate(fd.as_raw_fd(), 0) })?;
    }
    Ok(fd)
}
fn write_private(path: &Path, bytes: &[u8], replace: bool) -> io::Result<bool> {
    let (p, leaf) = parent(path, false)?;
    let mut random = [0u8; 16];
    getrandom::getrandom(&mut random).map_err(|_| io::Error::other("OS randomness unavailable"))?;
    let temp = CString::new(format!(".yesko-{:032x}.tmp", u128::from_ne_bytes(random)))
        .map_err(|_| deny())?;
    let mut file = open_at(
        &p,
        &temp,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0o600,
    )?;
    let result: io::Result<bool> = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        let pfd = p.as_raw_fd();
        if replace {
            cvt(unsafe { libc::renameat(pfd, temp.as_ptr(), pfd, leaf.as_ptr()) })?;
        } else {
            match cvt(unsafe { libc::linkat(pfd, temp.as_ptr(), pfd, leaf.as_ptr(), 0) }) {
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Ok(false),
                r => r?,
            }
        }
        Ok(true)
    })();
    let cleanup = cvt(unsafe { libc::unlinkat(p.as_raw_fd(), temp.as_ptr(), 0) });
    let published = result?;
    if let Err(e) = cleanup {
        if e.kind() != io::ErrorKind::NotFound {
            return Err(e);
        }
    }
    p.sync_all()?;
    Ok(published)
}
pub fn atomic_write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_private(path, bytes, true).map(|_| ())
}
pub fn publish_private(path: &Path, bytes: &[u8]) -> io::Result<bool> {
    write_private(path, bytes, false)
}
