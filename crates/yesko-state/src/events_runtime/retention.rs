//! Offline artifact-byte retention. SQLite metadata is never deleted here.
use crate::events_runtime::{artifact_id, now, Fault, Result};
use rusqlite::{Connection, OpenFlags};
use serde_json::{json, Value};
use std::{
    fs::{self, File, Metadata, OpenOptions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};

pub const DEFAULT_DAYS: f64 = 30.0;
pub const DEFAULT_BYTES: u64 = 1024 * 1024 * 1024;
fn denied() -> Fault {
    Fault::new(
        "permission_required",
        "Retention requires trusted private state paths and policy",
    )
}
fn owner(m: &Metadata) -> bool {
    m.uid() == unsafe { libc::getuid() } && m.mode() & 0o077 == 0
}
pub(crate) fn private_file(m: &Metadata) -> Result<()> {
    if m.is_file() && owner(m) && m.nlink() == 1 {
        Ok(())
    } else {
        Err(denied())
    }
}
pub(crate) fn private_dir(path: &Path) -> Result<()> {
    let m = fs::symlink_metadata(path).map_err(|_| denied())?;
    if m.is_dir() && owner(&m) {
        Ok(())
    } else {
        Err(denied())
    }
}
pub(crate) fn trusted_root(root: &Path) -> Result<PathBuf> {
    let absolute = if root.is_absolute() {
        root.to_path_buf()
    } else {
        std::env::current_dir()?.join(root)
    };
    let canonical = fs::canonicalize(&absolute).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            Fault::new("not_found", "Worker state does not exist")
        } else {
            denied()
        }
    })?;
    if absolute != canonical {
        return Err(denied());
    }
    private_dir(&canonical)?;
    Ok(canonical)
}
fn open_private(path: &Path) -> Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| denied())?;
    private_file(&f.metadata().map_err(|_| denied())?)?;
    Ok(f)
}
fn anchored(dir: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()))
}
fn open_dir(root: &Path) -> Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(root)
        .map_err(|_| denied())?;
    let m = f.metadata().map_err(|_| denied())?;
    if !m.is_dir() || !owner(&m) {
        return Err(denied());
    }
    Ok(f)
}
pub fn record_policy(root: &Path, readonly: bool, dry_run: bool) -> Result<()> {
    let root = trusted_root(root)?;
    let dir = open_dir(&root)?;
    let root = anchored(&dir);
    let temp = root.join(format!(".retention-{}", uuid::Uuid::new_v4()));
    let result = (|| -> Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        f.write_all(&serde_json::to_vec(
            &json!({"readonly":readonly,"dry_run":dry_run}),
        )?)?;
        f.sync_all()?;
        fs::rename(&temp, root.join("retention-policy.json"))?;
        dir.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}
fn allow_delete(root: &Path) -> Result<()> {
    let f = open_private(&root.join("retention-policy.json"))?;
    let mut raw = Vec::new();
    f.take(1025).read_to_end(&mut raw).map_err(|_| denied())?;
    if raw.len() > 1024 {
        return Err(denied());
    }
    let v: Value = serde_json::from_slice(&raw).map_err(|_| denied())?;
    if v.as_object().map(|m| m.len()) != Some(2)
        || v.get("readonly").and_then(Value::as_bool) != Some(false)
        || v.get("dry_run").and_then(Value::as_bool) != Some(false)
    {
        return Err(denied());
    }
    Ok(())
}
fn same(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev()
        && a.ino() == b.ino()
        && a.len() == b.len()
        && a.mtime() == b.mtime()
        && a.mtime_nsec() == b.mtime_nsec()
}
pub fn prune_artifacts(
    root: &Path,
    older_than_days: f64,
    max_bytes: u64,
    apply: bool,
) -> Result<Value> {
    if !older_than_days.is_finite() || older_than_days < 0.0 {
        return Err(Fault::new(
            "invalid_params",
            "Retention limits must be finite and nonnegative",
        ));
    }
    let root = trusted_root(root)?;
    let root_dir = open_dir(&root)?;
    let anchor = anchored(&root_dir);
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(anchor.join("worker.lock"))
        .map_err(|_| denied())?;
    private_file(&lock.metadata().map_err(|_| denied())?)?;
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock {
                Fault::new("busy", "Stop the worker before retention")
            } else {
                denied()
            },
        );
    }
    let _db_file = open_private(&anchor.join("state.sqlite3"))?;
    for suffix in ["-wal", "-shm", "-journal"] {
        let path = anchor.join(format!("state.sqlite3{suffix}"));
        match fs::symlink_metadata(&path) {
            Ok(m) => private_file(&m)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(_) => return Err(denied()),
        }
    }
    let db = Connection::open_with_flags(
        anchor.join("state.sqlite3"),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    let busy: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM processes) OR EXISTS(SELECT 1 FROM jobs WHERE status IN ('queued','running') OR pid IS NOT NULL OR pgid IS NOT NULL OR create_time IS NOT NULL)", [], |r| r.get(0))?;
    if busy {
        return Err(Fault::new("busy", "Unresolved jobs/processes remain"));
    }
    let dir = open_dir(&anchor.join("artifacts"))?;
    let dir_path = anchored(&dir);
    if apply {
        allow_delete(&anchor)?;
    }
    let mut stmt = db.prepare("SELECT id,path,created FROM artifacts")?;
    let mut rows = stmt.query([])?;
    let mut files = Vec::new();
    let mut skipped = 0u64;
    while let Some(row) = rows.next()? {
        let (Ok(id), Ok(path), Ok(created)) = (
            row.get::<_, String>(0),
            row.get::<_, String>(1),
            row.get::<_, f64>(2),
        ) else {
            skipped += 1;
            continue;
        };
        if !artifact_id(&id)
            || Path::new(&path) != root.join("artifacts").join(&id)
            || !created.is_finite()
        {
            skipped += 1;
            continue;
        }
        let info = match fs::symlink_metadata(dir_path.join(&id)) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Err(denied()),
        };
        if private_file(&info).is_err() {
            skipped += 1;
            continue;
        }
        let modified = created.max(info.mtime() as f64 + info.mtime_nsec() as f64 / 1e9);
        files.push((modified, id, info));
    }
    files.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let total = files
        .iter()
        .try_fold(0u64, |n, (_, _, m)| n.checked_add(m.len()))
        .ok_or_else(|| Fault::new("backend_error", "Artifact size overflow"))?;
    let mut remaining = total;
    let mut selected = Vec::new();
    let cutoff = now() - older_than_days * 86400.0;
    for (modified, id, info) in files {
        if modified < cutoff || remaining > max_bytes {
            remaining -= info.len();
            selected.push((id, info));
        }
    }
    let mut removed = 0u64;
    let mut freed = 0u64;
    if apply {
        for (id, before) in &selected {
            let path = dir_path.join(id);
            let after = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    skipped += 1;
                    continue;
                }
                Err(_) => return Err(denied()),
            };
            if !same(before, &after) || private_file(&after).is_err() {
                skipped += 1;
                continue;
            }
            match fs::remove_file(path) {
                Ok(()) => {
                    removed += 1;
                    freed += before.len();
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => skipped += 1,
                Err(_) => return Err(denied()),
            }
        }
    }
    Ok(
        json!({"status":"ok","dry_run":!apply,"selected":selected.len(),"would_free_bytes":total-remaining,"removed":removed,"freed_bytes":freed,"remaining_bytes":total-freed,"planned_remaining_bytes":remaining,"skipped":skipped}),
    )
}
