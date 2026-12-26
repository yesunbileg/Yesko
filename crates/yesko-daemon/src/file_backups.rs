//! Durable, bounded backups in private state, separate from search state.
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::{self, Read},
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::{Component, Path, PathBuf},
};
use yesko_core::auth::private_paths::{open_private_file, private_dir_recursive, publish_private};
use yesko_core::platform::file_ops::{revision, Backup, MAX_BYTES};

const MAX_HEADER: usize = 16 * 1024;
const MAX_RECORDS: usize = 64;
const MAX_STORAGE: u64 = 256 * 1024 * 1024;
const SUFFIX: &str = ".backup";

#[derive(Serialize, Deserialize, PartialEq, Eq)]
struct Manifest {
    path: PathBuf,
    revision: String,
    mode: u32,
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Invalid private file backup")
}

fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn overlaps(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

pub(crate) struct BackupStore {
    dir: PathBuf,
    workspace: PathBuf,
    search_state: PathBuf,
}

impl BackupStore {
    pub(crate) fn new(dir: PathBuf, workspace: PathBuf, search_state: PathBuf) -> Self {
        Self {
            dir,
            workspace,
            search_state,
        }
    }

    fn lock(&self) -> io::Result<(File, File)> {
        if !self.dir.is_absolute()
            || self.dir.components().any(|c| c == Component::ParentDir)
            || (overlaps(&self.dir, &self.workspace)
                && !yesko_core::exec::workspace_policy::state_can_be_inside_root(
                    &self.workspace,
                    &self.dir,
                ))
            || (!self.search_state.as_os_str().is_empty()
                && overlaps(&self.dir, &self.search_state))
            || self
                .search_state
                .canonicalize()
                .is_ok_and(|path| overlaps(&self.dir, &path))
        {
            return Err(invalid());
        }
        private_dir_recursive(&self.dir)?;
        let directory = File::open(&self.dir)?;
        if directory.metadata()?.mode() & 0o777 != 0o700 {
            return Err(invalid());
        }
        let lock = open_private_file(&self.dir.join(".lock"), libc::O_CREAT | libc::O_RDWR, 0o600)?;
        let meta = lock.metadata()?;
        if meta.nlink() != 1 || meta.mode() & 0o777 != 0o600 {
            return Err(invalid());
        }
        loop {
            if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } == 0 {
                return Ok((lock, directory));
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }

    pub(crate) fn save(&self, backup: &Backup) -> io::Result<String> {
        let (_lock, dir) = self.lock()?;
        let manifest = Manifest {
            path: backup.path.clone(),
            revision: backup.revision.clone(),
            mode: backup.mode,
        };
        if !self.valid_manifest(&manifest, &backup.bytes) {
            return Err(invalid());
        }
        let header = serde_json::to_vec(&manifest)?;
        if header.len() > MAX_HEADER {
            return Err(invalid());
        }
        let mut record = Vec::with_capacity(4 + header.len() + backup.bytes.len());
        record.extend_from_slice(&(header.len() as u32).to_le_bytes());
        record.extend_from_slice(&header);
        record.extend_from_slice(&backup.bytes);
        let mut random = [0u8; 16];
        getrandom::getrandom(&mut random)
            .map_err(|_| io::Error::other("OS randomness unavailable"))?;
        let id = format!("{:032x}", u128::from_ne_bytes(random));
        let path = self.dir.join(format!("{id}{SUFFIX}"));
        if !publish_private(&path, &record)? {
            return Err(invalid());
        }
        drop(record);
        let written = self.load(&id)?;
        if written.path != backup.path
            || written.revision != backup.revision
            || written.mode != backup.mode
            || written.bytes != backup.bytes
        {
            return Err(invalid());
        }
        self.prune(&dir, &path)?;
        Ok(id)
    }

    pub(crate) fn load(&self, id: &str) -> io::Result<Backup> {
        if !valid_id(id) {
            return Err(invalid());
        }
        let path = self.dir.join(format!("{id}{SUFFIX}"));
        let mut file = open_private_file(&path, libc::O_RDONLY, 0o600)?;
        let meta = file.metadata()?;
        if meta.nlink() != 1 || meta.mode() & 0o777 != 0o600 {
            return Err(invalid());
        }
        let mut length = [0; 4];
        file.read_exact(&mut length)?;
        let length = u32::from_le_bytes(length) as usize;
        if length > MAX_HEADER {
            return Err(invalid());
        }
        let mut header = vec![0; length];
        file.read_exact(&mut header)?;
        let manifest: Manifest = serde_json::from_slice(&header)?;
        let mut bytes = Vec::new();
        file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
        if !self.valid_manifest(&manifest, &bytes) {
            return Err(invalid());
        }
        Ok(Backup {
            path: manifest.path,
            bytes,
            revision: manifest.revision,
            mode: manifest.mode,
        })
    }

    fn valid_manifest(&self, manifest: &Manifest, bytes: &[u8]) -> bool {
        manifest.path.starts_with(&self.workspace)
            && manifest.mode <= 0o7777
            && bytes.len() as u64 <= MAX_BYTES
            && if manifest.revision == "missing" {
                bytes.is_empty() && manifest.mode == 0o600
            } else {
                manifest.revision == revision(bytes)
            }
    }

    fn prune(&self, dir: &File, newest: &Path) -> io::Result<()> {
        let mut older = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let name = entry.file_name();
            if name
                .to_str()
                .and_then(|s| s.strip_suffix(SUFFIX))
                .is_some_and(valid_id)
                && entry.path() != newest
            {
                let meta = fs::symlink_metadata(entry.path())?;
                if meta.is_file() {
                    older.push((meta.modified()?, entry.path(), meta.len()));
                }
            }
        }
        older.sort_unstable_by(|a, b| b.cmp(a));
        let mut used = fs::metadata(newest)?.len();
        let mut count = 1;
        for (_, path, size) in older {
            if count == MAX_RECORDS || size > MAX_STORAGE.saturating_sub(used) {
                fs::remove_file(path)?;
            } else {
                used += size;
                count += 1;
            }
        }
        dir.sync_all()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use yesko_core::platform::file_ops::{Fault, FileOps};

    #[test]
    fn private_backups_survive_reopen_and_restore_both_revisions() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().join("workspace");
        fs::create_dir(&root).unwrap();
        let dir = fixture.path().join("state/backups");
        let search = fixture.path().join("state/search");
        let store = BackupStore::new(dir.clone(), root.clone(), search.clone());
        let ops = FileOps::new(&root).unwrap();
        let path = Path::new("target");
        let mut save = |backup: &Backup| store.save(backup).map_err(Fault::from);
        let created = ops
            .write_file(path, "before", false, &mut save, &|| false)
            .unwrap();
        fs::set_permissions(root.join(path), fs::Permissions::from_mode(0o640)).unwrap();
        let changed = ops
            .write_file(path, "after", true, &mut save, &|| false)
            .unwrap();

        let reopened = BackupStore::new(dir.clone(), root.clone(), search.clone());
        let changed_id = changed.backup.unwrap();
        let restored = ops
            .restore(
                path,
                &reopened.load(&changed_id).unwrap(),
                &changed.revision,
                &mut save,
                &|| false,
            )
            .unwrap();
        assert_eq!(fs::read(root.join(path)).unwrap(), b"before");
        assert_eq!(fs::metadata(root.join(path)).unwrap().mode() & 0o777, 0o640);
        ops.restore(
            path,
            &reopened.load(&created.backup.unwrap()).unwrap(),
            &restored.revision,
            &mut save,
            &|| false,
        )
        .unwrap();
        assert!(!root.join(path).exists());
        assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o777, 0o700);
        let file = dir.join(format!("{changed_id}{SUFFIX}"));
        assert_eq!(fs::metadata(&file).unwrap().mode() & 0o777, 0o600);
        fs::write(&file, b"damaged").unwrap();
        assert!(reopened.load(&changed_id).is_err());
        fs::remove_file(&file).unwrap();
        symlink(root.join(path), file).unwrap();
        assert!(reopened.load(&changed_id).is_err());
        assert!(!search.exists());
    }

    #[test]
    fn retention_and_disjoint_state() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().join("workspace");
        let dir = fixture.path().join("backups");
        let search = fixture.path().join("search");
        let store = BackupStore::new(dir.clone(), root.clone(), search.clone());
        let backup = Backup {
            path: root.join("target"),
            revision: "missing".into(),
            bytes: vec![],
            mode: 0o600,
        };
        let mut ids = Vec::new();
        for _ in 0..=MAX_RECORDS {
            ids.push(store.save(&backup).unwrap());
        }
        assert_eq!(
            ids.iter().filter(|id| store.load(id).is_ok()).count(),
            MAX_RECORDS
        );
        assert!(store.load(ids.last().unwrap()).is_ok());
        for bad_dir in [root.join("backups"), search.join("backups")] {
            let store = BackupStore::new(bad_dir.clone(), root.clone(), search.clone());
            assert!(store.save(&backup).is_err());
            assert!(!bad_dir.exists());
        }
    }
}
