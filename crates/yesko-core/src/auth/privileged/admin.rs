//! Admin transaction protocol, not a privileged filesystem implementation.
//! The backend must be an independently audited, descriptor-based authority.
use crate::auth::privileged::{
    lowercase_hex, validate_admin_request, AdminRequest, Denial, Update, MAX_REQUEST,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    Directory,
    Regular,
    Other,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Metadata {
    pub uid: u32,
    pub mode: u32,
    pub kind: EntryKind,
}
impl Metadata {
    pub fn trusted(self, uid: u32, kind: EntryKind) -> bool {
        self.uid == uid && self.kind == kind && self.mode & 0o022 == 0
    }
    pub fn private_request(self, uid: u32, length: usize) -> bool {
        self.trusted(uid, EntryKind::Regular) && self.mode & 0o077 == 0 && length <= MAX_REQUEST
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub bytes: Vec<u8>,
    pub revision: String,
    pub metadata: Metadata,
    pub identity: (u64, u64),
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Backup {
    pub token: String,
    pub path: String,
    pub invoking_uid: u32,
    pub revision: String,
    pub bytes: Vec<u8>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminError {
    Denied(Denial),
    UnsafeEntry,
    InvalidDigest,
    BackupMismatch,
    Backend,
    StaleRevision(String),
    VerificationFailed,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    pub revision: String,
    pub backup: String,
    pub verified: bool,
}
/// A concrete privileged backend must obtain root-controlled policy via no-follow
/// descriptors, namespace backups by invoking UID, verify metadata and xattrs,
/// use cryptographically random exclusive backup tokens, fsync backups, and
/// implement an atomic guarded replacement with readback. No path-based fallback.
pub trait Backend {
    fn policy(&mut self) -> Result<Vec<String>, AdminError>;
    fn snapshot(&mut self, path: &str) -> Result<Snapshot, AdminError>;
    fn sha256(&self, bytes: &[u8]) -> String;
    fn save_backup(
        &mut self,
        uid: u32,
        path: &str,
        snapshot: &Snapshot,
    ) -> Result<String, AdminError>;
    fn read_backup(&mut self, uid: u32, token: &str) -> Result<Backup, AdminError>;
    /// Must independently verify expected identity, metadata and revision immediately
    /// before replacement, preserve metadata/xattrs, fsync and return actual readback.
    fn replace_if_current(
        &mut self,
        path: &str,
        expected: &Snapshot,
        bytes: &[u8],
    ) -> Result<Snapshot, AdminError>;
}
fn verify_snapshot<B: Backend>(backend: &B, s: &Snapshot, uid: u32) -> Result<(), AdminError> {
    if !s.metadata.trusted(uid, EntryKind::Regular) {
        return Err(AdminError::UnsafeEntry);
    }
    if !lowercase_hex(&s.revision, 64) || backend.sha256(&s.bytes) != s.revision {
        return Err(AdminError::InvalidDigest);
    }
    Ok(())
}
fn verify_backup<B: Backend>(
    backend: &B,
    b: &Backup,
    uid: u32,
    path: &str,
    token: &str,
) -> Result<(), AdminError> {
    if b.invoking_uid != uid
        || b.path != path
        || b.token != token
        || !lowercase_hex(&b.revision, 64)
        || backend.sha256(&b.bytes) != b.revision
    {
        return Err(AdminError::BackupMismatch);
    }
    Ok(())
}
/// `trusted_uid` and `invoking_uid` are authenticated runtime inputs, not MCP
/// request fields. Production helper should fix trusted_uid=0 and derive the
/// invoking UID from its authorized launcher. No launcher is provided here.
pub fn apply<B: Backend>(
    backend: &mut B,
    request: &AdminRequest<'_>,
    wire_size: usize,
    trusted_uid: u32,
    invoking_uid: u32,
) -> Result<Receipt, AdminError> {
    let policy = backend.policy()?;
    let paths: Vec<&str> = policy.iter().map(String::as_str).collect();
    validate_admin_request(request, &paths, wire_size).map_err(AdminError::Denied)?;
    let original = backend.snapshot(request.path)?;
    verify_snapshot(backend, &original, trusted_uid)?;
    if original.revision != request.expected_revision {
        return Err(AdminError::StaleRevision(original.revision));
    }
    let updated = match &request.update {
        Update::Text(text) => text.as_bytes().to_vec(),
        Update::Restore(token) => {
            let b = backend.read_backup(invoking_uid, token)?;
            verify_backup(backend, &b, invoking_uid, request.path, token)?;
            b.bytes
        }
    };
    let token = backend.save_backup(invoking_uid, request.path, &original)?;
    if !lowercase_hex(&token, 32) {
        return Err(AdminError::BackupMismatch);
    }
    let backup = backend.read_backup(invoking_uid, &token)?;
    verify_backup(backend, &backup, invoking_uid, request.path, &token)?;
    if backup.bytes != original.bytes || backup.revision != original.revision {
        return Err(AdminError::BackupMismatch);
    }
    let actual = backend.replace_if_current(request.path, &original, &updated)?;
    verify_snapshot(backend, &actual, trusted_uid)?;
    if actual.bytes != updated || actual.metadata != original.metadata {
        return Err(AdminError::VerificationFailed);
    }
    Ok(Receipt {
        revision: actual.revision,
        backup: token,
        verified: true,
    })
}
