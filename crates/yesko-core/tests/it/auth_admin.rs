use std::collections::BTreeMap;
use yesko_core::auth::privileged::{admin::*, AdminRequest, Update};
const PATH: &str = "/etc/example.conf";
// Deterministic fixture digest only, intentionally not a cryptographic implementation.
fn digest(data: &[u8]) -> String {
    format!(
        "{:064x}",
        data.iter()
            .fold(0u64, |a, b| a.wrapping_mul(257).wrapping_add(u64::from(*b)))
    )
}
struct Fixture {
    current: Snapshot,
    backups: BTreeMap<(u32, String), Backup>,
    writes: usize,
    bad_backup: bool,
    stale: bool,
}
impl Fixture {
    fn new() -> Self {
        let bytes = b"original".to_vec();
        Self {
            current: Snapshot {
                revision: digest(&bytes),
                bytes,
                metadata: Metadata {
                    uid: 0,
                    mode: 0o644,
                    kind: EntryKind::Regular,
                },
                identity: (1, 1),
            },
            backups: BTreeMap::new(),
            writes: 0,
            bad_backup: false,
            stale: false,
        }
    }
}
impl Backend for Fixture {
    fn policy(&mut self) -> Result<Vec<String>, AdminError> {
        Ok(vec![PATH.into()])
    }
    fn snapshot(&mut self, _: &str) -> Result<Snapshot, AdminError> {
        Ok(self.current.clone())
    }
    fn sha256(&self, b: &[u8]) -> String {
        digest(b)
    }
    fn save_backup(&mut self, uid: u32, path: &str, s: &Snapshot) -> Result<String, AdminError> {
        let token = format!("{:032x}", self.backups.len() + 1);
        let mut b = Backup {
            token: token.clone(),
            path: path.into(),
            invoking_uid: uid,
            revision: s.revision.clone(),
            bytes: s.bytes.clone(),
        };
        if self.bad_backup {
            b.bytes.push(0);
        }
        self.backups.insert((uid, token.clone()), b);
        Ok(token)
    }
    fn read_backup(&mut self, uid: u32, token: &str) -> Result<Backup, AdminError> {
        self.backups
            .get(&(uid, token.into()))
            .cloned()
            .ok_or(AdminError::BackupMismatch)
    }
    fn replace_if_current(
        &mut self,
        _: &str,
        s: &Snapshot,
        bytes: &[u8],
    ) -> Result<Snapshot, AdminError> {
        if self.stale || self.current != *s {
            return Err(AdminError::StaleRevision(self.current.revision.clone()));
        }
        self.writes += 1;
        self.current.bytes = bytes.to_vec();
        self.current.revision = digest(bytes);
        self.current.identity.1 += 1;
        Ok(self.current.clone())
    }
}
#[test]
fn update_and_uid_scoped_restore() {
    let mut f = Fixture::new();
    let r = f.current.revision.clone();
    let request = AdminRequest {
        path: PATH,
        expected_revision: &r,
        update: Update::Text("new".into()),
    };
    let receipt = apply(&mut f, &request, 100, 0, 1000).unwrap();
    assert_eq!(f.current.bytes, b"new");
    let restore = AdminRequest {
        path: PATH,
        expected_revision: &receipt.revision,
        update: Update::Restore(receipt.backup),
    };
    assert_eq!(
        apply(&mut f, &restore, 100, 0, 1001),
        Err(AdminError::BackupMismatch)
    );
    assert_eq!(f.writes, 1);
    assert!(apply(&mut f, &restore, 100, 0, 1000).unwrap().verified);
    assert_eq!(f.current.bytes, b"original");
}
#[test]
fn corrupt_backup_stale_and_unsafe_target_never_write() {
    let mut f = Fixture::new();
    let r = f.current.revision.clone();
    let request = AdminRequest {
        path: PATH,
        expected_revision: &r,
        update: Update::Text("new".into()),
    };
    f.bad_backup = true;
    assert_eq!(
        apply(&mut f, &request, 100, 0, 1000),
        Err(AdminError::BackupMismatch)
    );
    f.bad_backup = false;
    f.stale = true;
    assert!(matches!(
        apply(&mut f, &request, 100, 0, 1000),
        Err(AdminError::StaleRevision(_))
    ));
    f.current.metadata.mode = 0o666;
    assert_eq!(
        apply(&mut f, &request, 100, 0, 1000),
        Err(AdminError::UnsafeEntry)
    );
    assert_eq!(f.writes, 0);
}
