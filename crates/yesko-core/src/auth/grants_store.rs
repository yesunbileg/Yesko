use crate::auth::grants::{random_hex, Error, Result};
use serde::{de::DeserializeOwned, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    path::Path,
};

fn safe(m: &fs::Metadata, directory: bool) -> Result<()> {
    // SAFETY: geteuid has no arguments and does not access Rust memory.
    let uid = unsafe { libc::geteuid() };
    if m.uid() != uid || m.mode() & 0o077 != 0 || if directory { !m.is_dir() } else { !m.is_file() }
    {
        return Err(Error::Storage);
    }
    Ok(())
}
fn parent(p: &Path) -> Result<&Path> {
    p.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or(Error::Storage)
}
fn dir(p: &Path) -> Result<File> {
    let p = parent(p)?;
    let d = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(p)
        .map_err(|_| Error::Storage)?;
    safe(&d.metadata().map_err(|_| Error::Storage)?, true)?;
    Ok(d)
}
pub fn prepare(p: &Path) -> Result<()> {
    let d = parent(p)?;
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder.create(d).map_err(|_| Error::Storage)?;
    dir(p)?;
    Ok(())
}
pub fn load<T: DeserializeOwned>(p: &Path, limit: usize) -> Result<Option<T>> {
    let _dir = dir(p)?;
    let f = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)
    {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(Error::Storage),
    };
    let m = f.metadata().map_err(|_| Error::Storage)?;
    safe(&m, false)?;
    if m.len() > limit as u64 {
        return Err(Error::Storage);
    }
    let mut b = Vec::new();
    f.take(limit as u64 + 1)
        .read_to_end(&mut b)
        .map_err(|_| Error::Storage)?;
    if b.len() > limit {
        return Err(Error::Storage);
    }
    serde_json::from_slice(&b)
        .map(Some)
        .map_err(|_| Error::Storage)
}
pub fn save<T: Serialize>(p: &Path, data: &T, limit: usize) -> Result<()> {
    let d = dir(p)?;
    let bytes = serde_json::to_vec(data).map_err(|_| Error::Storage)?;
    if bytes.len() > limit {
        return Err(Error::Storage);
    }
    let mut name = p.as_os_str().to_os_string();
    name.push(format!(".{}", random_hex::<8>()?));
    let tmp = std::path::PathBuf::from(name);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)
        .map_err(|_| Error::Storage)?;
    let result = (|| {
        f.write_all(&bytes).map_err(|_| Error::Storage)?;
        f.sync_all().map_err(|_| Error::Storage)?;
        drop(f);
        fs::rename(&tmp, p).map_err(|_| Error::Storage)?;
        d.sync_all().map_err(|_| Error::Storage)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}
pub fn lock(p: &Path) -> Result<File> {
    let _d = dir(p)?;
    let mut name = p.as_os_str().to_os_string();
    name.push(".lock");
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(name)
        .map_err(|_| Error::Storage)?;
    safe(&f.metadata().map_err(|_| Error::Storage)?, false)?;
    // SAFETY: the file descriptor remains owned by f until the lock is released on close.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(Error::Storage);
    }
    Ok(f)
}
pub fn remove(p: &Path) -> Result<()> {
    let d = dir(p)?;
    match fs::remove_file(p) {
        Ok(()) => d.sync_all().map_err(|_| Error::Storage),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(_) => Err(Error::Storage),
    }
}
