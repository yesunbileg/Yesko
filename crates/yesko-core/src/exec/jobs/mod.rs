//! Linux durable-job ledger and single-owner supervisor. The command runner
//! owns spawning, process-identity verification, signalling and output capture.
//! A runner MUST keep a new child gated until `mark_running` is durable.
#[path = "native_pty.rs"]
pub mod native_pty;
#[path = "native_runtime.rs"]
pub mod native_runtime;
#[path = "native_worker.rs"]
pub mod native_worker;

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

pub const MAX_ACTIVE: usize = 8;
const MAX_RECORD: u64 = 4096;
const LOCK_EX: i32 = 2;
const LOCK_NB: i32 = 4;
// Linux flock and effective user ID; lock descriptor is held for the supervisor lifetime.
extern "C" {
    fn flock(fd: i32, operation: i32) -> i32;
    fn geteuid() -> u32;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    Queued,
    Running,
    Succeeded,
    Failed,
    Cancelled,
    Interrupted,
}
impl Status {
    fn active(self) -> bool {
        matches!(self, Self::Queued | Self::Running)
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Interrupted => "interrupted",
        }
    }
    fn parse(value: &str) -> io::Result<Self> {
        match value {
            "queued" => Ok(Self::Queued),
            "running" => Ok(Self::Running),
            "succeeded" => Ok(Self::Succeeded),
            "failed" => Ok(Self::Failed),
            "cancelled" => Ok(Self::Cancelled),
            "interrupted" => Ok(Self::Interrupted),
            _ => Err(invalid("invalid job state")),
        }
    }
}

/// Linux /proc/<pid>/stat starttime (clock ticks since boot), paired with
/// the kernel boot ID. The runner must verify all fields before signalling.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Identity {
    pub pid: u32,
    pub pgid: u32,
    pub start_ticks: u64,
    pub boot_id: [u8; 16],
}
impl Identity {
    fn valid(self) -> bool {
        self.pid > 1
            && self.pid <= i32::MAX as u32
            && self.pid == self.pgid
            && self.start_ticks > 0
            && self.boot_id != [0; 16]
    }
}

/// Long commands retain the original v1 record encoding. Interactive jobs use
/// the additive v2 format and deliberately do not participate in deduplication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JobKind {
    LongCommand,
    Interactive,
}
impl JobKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LongCommand => "long_command",
            Self::Interactive => "process",
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Job {
    pub kind: JobKind,
    pub id: String,
    pub status: Status,
    pub fingerprint: String,
    pub request_id: Option<String>,
    pub identity: Option<Identity>,
    pub exit_code: Option<i32>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Reservation {
    pub job: Job,
    pub reused: bool,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Recovery {
    Stopped,
    Missing,
    PidReused,
    Retry,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryEvent {
    pub job_id: String,
    pub identity: Identity,
    pub outcome: Recovery,
}

pub struct Supervisor {
    root: PathBuf,
    _owner: File,
    jobs: BTreeMap<String, Job>,
    poisoned: bool,
    recovery_required: bool,
}
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn valid_id(s: &str) -> bool {
    s.strip_prefix("yesko-p-")
        .or_else(|| s.strip_prefix("ud-p-"))
        .is_some_and(|v| hex(v, 16))
}
fn valid_request(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}
fn random_hex() -> io::Result<String> {
    let mut bytes = [0_u8; 8];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}
fn private_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}
fn validate_private(meta: &fs::Metadata, directory: bool) -> io::Result<()> {
    // SAFETY: geteuid has no arguments and no memory side effects.
    let uid = unsafe { geteuid() };
    if meta.uid() != uid
        || meta.mode() & 0o077 != 0
        || (directory && !meta.is_dir())
        || (!directory && !meta.is_file())
    {
        return Err(invalid("state path is not private and owned"));
    }
    Ok(())
}

impl Job {
    fn encode(&self) -> String {
        let process = self
            .identity
            .map(|i| {
                format!(
                    "{} {} {} {}",
                    i.pid,
                    i.pgid,
                    i.start_ticks,
                    i.boot_id
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<String>()
                )
            })
            .unwrap_or_default();
        let exit = self.exit_code.map(|c| c.to_string()).unwrap_or_default();
        let mut record = format!(
            "{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
            if self.kind == JobKind::LongCommand {
                "yesko-job-v1"
            } else {
                "yesko-job-v2"
            },
            self.id,
            self.status.as_str(),
            self.fingerprint,
            self.request_id.as_deref().unwrap_or(""),
            process,
            exit
        );
        if self.kind == JobKind::Interactive {
            record.push_str("process\n");
        }
        record
    }
    fn decode(s: &str) -> io::Result<Self> {
        let fields: Vec<_> = s.split_terminator('\n').collect();
        let kind = match fields.as_slice() {
            ["yesko-job-v1" | "ud-job-v1", _, _, _, _, _, _] => JobKind::LongCommand,
            ["yesko-job-v2" | "ud-job-v2", _, _, _, "", _, _, "process"] => JobKind::Interactive,
            _ => return Err(invalid("invalid job record version or kind")),
        };
        if !valid_id(fields[1])
            || !hex(fields[3], 64)
            || (!fields[4].is_empty() && !valid_request(fields[4]))
            || (kind == JobKind::Interactive && fields[3].bytes().any(|b| b != b'0'))
        {
            return Err(invalid("invalid job record"));
        }
        let identity = if fields[5].is_empty() {
            None
        } else {
            let parts: Vec<_> = fields[5].split(' ').collect();
            if parts.len() != 4 || !hex(parts[3], 32) {
                return Err(invalid("invalid process identity"));
            }
            let mut boot_id = [0; 16];
            for (index, byte) in boot_id.iter_mut().enumerate() {
                *byte = u8::from_str_radix(&parts[3][index * 2..index * 2 + 2], 16)
                    .map_err(|_| invalid("invalid boot ID"))?;
            }
            let i = Identity {
                pid: parts[0].parse().map_err(|_| invalid("invalid PID"))?,
                pgid: parts[1].parse().map_err(|_| invalid("invalid PGID"))?,
                start_ticks: parts[2]
                    .parse()
                    .map_err(|_| invalid("invalid birth ticks"))?,
                boot_id,
            };
            if !i.valid() {
                return Err(invalid("unsafe identity"));
            }
            Some(i)
        };
        let status = Status::parse(fields[2])?;
        let exit_code = if fields[6].is_empty() {
            None
        } else {
            Some(
                fields[6]
                    .parse()
                    .map_err(|_| invalid("invalid exit code"))?,
            )
        };
        if (status == Status::Running && identity.is_none())
            || (status == Status::Queued && identity.is_some())
            || (status.active() && exit_code.is_some())
            || (status == Status::Succeeded && exit_code != Some(0))
        {
            return Err(invalid("inconsistent job record"));
        }
        Ok(Self {
            kind,
            id: fields[1].into(),
            status,
            fingerprint: fields[3].into(),
            request_id: (!fields[4].is_empty()).then(|| fields[4].into()),
            identity,
            exit_code,
        })
    }
}

impl Supervisor {
    /// Open a dedicated ledger directory, not an existing Python state directory.
    /// Caller must supply a trusted parent directory; no shared workspace writes.
    pub fn open(root: &Path) -> io::Result<Self> {
        match fs::DirBuilder::new().mode(0o700).create(root) {
            Ok(()) => {
                if let Some(parent) = root.parent().filter(|p| !p.as_os_str().is_empty()) {
                    File::open(parent)?.sync_all()?;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(e),
        }
        validate_private(&fs::symlink_metadata(root)?, true)?;
        let lock_path = root.join("supervisor.lock");
        let owner = match private_file(&lock_path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                validate_private(&fs::symlink_metadata(&lock_path)?, false)?;
                OpenOptions::new().write(true).open(&lock_path)?
            }
            Err(e) => return Err(e),
        };
        validate_private(&owner.metadata()?, false)?;
        // SAFETY: descriptor is live; flock does not retain a Rust reference.
        if unsafe { flock(owner.as_raw_fd(), LOCK_EX | LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut jobs = BTreeMap::new();
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|v| v.to_str()) != Some("job") {
                continue;
            }
            let meta = fs::symlink_metadata(&path)?;
            validate_private(&meta, false)?;
            if meta.len() > MAX_RECORD {
                return Err(invalid("oversized job record"));
            }
            let mut data = String::new();
            File::open(&path)?
                .take(MAX_RECORD + 1)
                .read_to_string(&mut data)?;
            if data.len() as u64 > MAX_RECORD {
                return Err(invalid("oversized job record"));
            }
            let job = Job::decode(&data)?;
            if path.file_stem().and_then(|v| v.to_str()) != Some(job.id.as_str()) {
                return Err(invalid("record identity mismatch"));
            }
            if job.request_id.is_some()
                && jobs.values().any(|j: &Job| j.request_id == job.request_id)
            {
                return Err(invalid("duplicate request identity"));
            }
            jobs.insert(job.id.clone(), job);
        }
        let recovery_required = jobs
            .values()
            .any(|j| j.status.active() || j.identity.is_some());
        Ok(Self {
            root: root.to_path_buf(),
            _owner: owner,
            jobs,
            poisoned: false,
            recovery_required,
        })
    }
    fn check(&self) -> io::Result<()> {
        if self.poisoned {
            Err(invalid("ledger write failed; reopen and recover"))
        } else {
            Ok(())
        }
    }
    fn commit(&mut self, job: Job) -> io::Result<()> {
        self.check()?;
        let tmp = self.root.join(format!(".{}.tmp", random_hex()?));
        let result = (|| {
            let mut file = private_file(&tmp)?;
            file.write_all(job.encode().as_bytes())?;
            file.sync_all()?;
            fs::rename(&tmp, self.root.join(format!("{}.job", job.id)))?;
            File::open(&self.root)?.sync_all()
        })();
        if let Err(error) = result {
            let _ = fs::remove_file(&tmp);
            self.poisoned = true; // Rename may have succeeded; do not act on stale memory.
            return Err(error);
        }
        self.jobs.insert(job.id.clone(), job);
        Ok(())
    }
    pub fn job(&self, id: &str) -> Option<&Job> {
        self.jobs.get(id)
    }
    pub fn jobs(&self) -> impl Iterator<Item = &Job> {
        self.jobs.values()
    }
    /// Fingerprint is the caller's lowercase SHA-256 of validated command/argv/cwd.
    /// No raw arguments, environment variables or output are stored here.
    pub fn reserve(
        &mut self,
        fingerprint: &str,
        request_id: Option<&str>,
    ) -> io::Result<Reservation> {
        self.reserve_kind(JobKind::LongCommand, fingerprint, request_id)
    }
    /// Interactive process_start always creates a new session; no requestId or
    /// fingerprint deduplication applies. Zero fingerprint is a kind-local sentinel.
    pub fn reserve_interactive(&mut self) -> io::Result<Reservation> {
        self.reserve_kind(JobKind::Interactive, &"0".repeat(64), None)
    }
    fn reserve_kind(
        &mut self,
        kind: JobKind,
        fingerprint: &str,
        request_id: Option<&str>,
    ) -> io::Result<Reservation> {
        self.check()?;
        if self.recovery_required {
            return Err(invalid("startup recovery required"));
        }
        if !hex(fingerprint, 64) || request_id.is_some_and(|s| !valid_request(s)) {
            return Err(invalid("invalid request identity"));
        }
        for job in self.jobs.values() {
            if kind != JobKind::LongCommand || job.kind != JobKind::LongCommand {
                continue;
            }
            let same = job.fingerprint == fingerprint;
            if request_id.is_some() && job.request_id.as_deref() == request_id {
                if !same {
                    return Err(invalid("requestId already used with different command"));
                }
                return Ok(Reservation {
                    job: job.clone(),
                    reused: true,
                });
            }
            if request_id.is_none() && same && job.status.active() {
                return Ok(Reservation {
                    job: job.clone(),
                    reused: true,
                });
            }
        }
        if self
            .jobs
            .values()
            .filter(|j| j.status.active() || j.identity.is_some())
            .count()
            >= MAX_ACTIVE
        {
            return Err(invalid("active job limit reached"));
        }
        let id = loop {
            let id = format!("yesko-p-{}", random_hex()?);
            if !self.jobs.contains_key(&id) {
                break id;
            }
        };
        let job = Job {
            kind,
            id,
            status: Status::Queued,
            fingerprint: fingerprint.into(),
            request_id: request_id.map(str::to_owned),
            identity: None,
            exit_code: None,
        };
        self.commit(job.clone())?;
        Ok(Reservation { job, reused: false })
    }
    pub fn mark_running(&mut self, id: &str, identity: Identity) -> io::Result<()> {
        let mut job = self
            .job(id)
            .cloned()
            .ok_or_else(|| invalid("unknown job"))?;
        if self.recovery_required
            || self.jobs.values().any(|j| j.identity == Some(identity))
            || job.status != Status::Queued
            || !identity.valid()
        {
            return Err(invalid("invalid launch transition"));
        }
        job.status = Status::Running;
        job.identity = Some(identity);
        self.commit(job)
    }
    /// Terminal state retains process identity until the runner confirms cleanup.
    pub fn finish(&mut self, id: &str, status: Status, exit_code: Option<i32>) -> io::Result<()> {
        let mut job = self
            .job(id)
            .cloned()
            .ok_or_else(|| invalid("unknown job"))?;
        if !job.status.active()
            || status.active()
            || (status == Status::Succeeded
                && (job.status != Status::Running || exit_code != Some(0)))
        {
            return Err(invalid("invalid terminal transition"));
        }
        job.status = status;
        job.exit_code = exit_code;
        self.commit(job)
    }
    /// Call only after an identity-aware runner has verified group cleanup.
    pub fn confirm_cleanup(&mut self, id: &str, identity: Identity) -> io::Result<()> {
        let mut job = self
            .job(id)
            .cloned()
            .ok_or_else(|| invalid("unknown job"))?;
        if job.status.active() || job.identity != Some(identity) {
            return Err(invalid("invalid cleanup confirmation"));
        }
        job.identity = None;
        self.commit(job)
    }
    /// Expire terminal jobs and their sidecars after 24 hours. Never remove
    /// an active job or a terminal record with unconfirmed process cleanup.
    /// Request IDs remain idempotent until their retained job is expired.
    pub fn prune_expired(&mut self, now: std::time::SystemTime) -> io::Result<Vec<String>> {
        self.check()?;
        if self.recovery_required {
            return Err(invalid("startup recovery required"));
        }
        let mut removed = Vec::new();
        let ids: Vec<_> = self
            .jobs
            .values()
            .filter(|j| !j.status.active() && j.identity.is_none())
            .map(|j| j.id.clone())
            .collect();
        for id in ids {
            let record = self.root.join(format!("{id}.job"));
            let modified = fs::symlink_metadata(&record)?.modified()?;
            if !now
                .duration_since(modified)
                .is_ok_and(|age| age >= std::time::Duration::from_secs(86400))
            {
                continue;
            }
            for ext in ["log", "activity", "exit", "exit.tmp"] {
                match fs::remove_file(self.root.join(format!("{id}.{ext}"))) {
                    Ok(()) => (),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                    Err(e) => return Err(e),
                }
            }
            fs::remove_file(&record)?;
            if let Err(e) = File::open(&self.root).and_then(|f| f.sync_all()) {
                self.poisoned = true;
                return Err(e);
            }
            self.jobs.remove(&id);
            removed.push(id);
        }
        Ok(removed)
    }
    /// Retry at most one terminal identity without interrupting running jobs.
    /// `after` is a round-robin cursor; wrap around when reaching the end.
    pub fn retry_terminal_cleanup(
        &mut self,
        after: Option<&str>,
        mut stop: impl FnMut(Identity) -> Recovery,
    ) -> io::Result<Option<RecoveryEvent>> {
        self.check()?;
        if self.recovery_required {
            return Err(invalid("startup recovery required"));
        }
        let eligible = |j: &&Job| !j.status.active() && j.identity.is_some();
        let next = self
            .jobs
            .values()
            .filter(eligible)
            .find(|j| after.is_none_or(|cursor| j.id.as_str() > cursor))
            .or_else(|| self.jobs.values().find(eligible));
        let Some(job) = next.cloned() else {
            return Ok(None);
        };
        let identity = job
            .identity
            .ok_or_else(|| invalid("missing cleanup identity"))?;
        let outcome = stop(identity);
        if outcome != Recovery::Retry {
            self.confirm_cleanup(&job.id, identity)?;
        }
        Ok(Some(RecoveryEvent {
            job_id: job.id,
            identity,
            outcome,
        }))
    }
    /// Startup/shutdown recovery, never a periodic poll on a running supervisor.
    /// Backend must verify boot identity, PID birth and PGID before signalling;
    /// Retry must be returned for ambiguous or denied termination. Never replay.
    pub fn recover(
        &mut self,
        mut stop: impl FnMut(Identity) -> Recovery,
    ) -> io::Result<Vec<RecoveryEvent>> {
        self.check()?;
        let ids: Vec<_> = self.jobs.keys().cloned().collect();
        let mut events = Vec::new();
        for id in ids {
            let mut job = self.jobs[&id].clone();
            if job.status.active() {
                job.status = Status::Interrupted;
                self.commit(job.clone())?;
            }
            if let Some(identity) = job.identity {
                let outcome = stop(identity);
                if outcome != Recovery::Retry {
                    self.confirm_cleanup(&id, identity)?;
                }
                events.push(RecoveryEvent {
                    job_id: id,
                    identity,
                    outcome,
                });
            }
        }
        self.recovery_required = false;
        Ok(events)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Temp(std::path::PathBuf);
    impl Temp {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("yesko-jobs-{}", random_hex().unwrap()));
            Self(path)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn fingerprint() -> String {
        "a".repeat(64)
    }

    fn identity() -> Identity {
        Identity {
            pid: 1234,
            pgid: 1234,
            start_ticks: 50,
            boot_id: [1; 16],
        }
    }

    #[test]
    fn retry_terminal_cleanup_does_not_interrupt_active_jobs() {
        let root = Temp::new();
        let mut s = Supervisor::open(&root.0).unwrap();
        let active = s.reserve(&fingerprint(), Some("active")).unwrap().job.id;
        let terminal = s.reserve(&fingerprint(), Some("terminal")).unwrap().job.id;
        let i = identity();
        let mut other = i;
        other.pid += 1;
        other.pgid += 1;
        s.mark_running(&active, i).unwrap();
        s.mark_running(&terminal, other).unwrap();
        s.finish(&terminal, Status::Failed, None).unwrap();
        let first = s
            .retry_terminal_cleanup(None, |seen| {
                assert_eq!(seen, other);
                Recovery::Retry
            })
            .unwrap()
            .unwrap();
        assert_eq!(first.job_id, terminal);
        assert_eq!(s.job(&active).unwrap().status, Status::Running);
        assert_eq!(s.job(&terminal).unwrap().identity, Some(other));
        let second = s
            .retry_terminal_cleanup(Some(&first.job_id), |_| Recovery::Stopped)
            .unwrap()
            .unwrap();
        assert_eq!(second.job_id, terminal);
        assert_eq!(s.job(&terminal).unwrap().identity, None);
        assert_eq!(s.job(&active).unwrap().identity, Some(i));
        assert_eq!(
            s.retry_terminal_cleanup(None, |_| panic!("active identity signalled"))
                .unwrap(),
            None
        );
    }
    #[test]
    fn request_is_idempotent_across_restart_and_conflicts_are_rejected() {
        let root = Temp::new();
        let id = {
            let mut s = Supervisor::open(&root.0).unwrap();
            let first = s.reserve(&fingerprint(), Some("req-1")).unwrap();
            assert!(!first.reused);
            assert!(s.reserve(&fingerprint(), None).unwrap().reused);
            first.job.id
        };
        let mut s = Supervisor::open(&root.0).unwrap();
        s.recover(|_| panic!("queued job has no process")).unwrap();
        let again = s.reserve(&fingerprint(), Some("req-1")).unwrap();
        assert!(again.reused);
        assert_eq!(again.job.id, id);
        assert_eq!(again.job.status, Status::Interrupted);
        assert!(s.reserve(&"b".repeat(64), Some("req-1")).is_err());
        assert!(!s.reserve(&fingerprint(), None).unwrap().reused);
    }

    #[test]
    fn recovery_retries_terminal_identity_without_replaying_job() {
        let root = Temp::new();
        let id = {
            let mut s = Supervisor::open(&root.0).unwrap();
            let id = s.reserve(&fingerprint(), None).unwrap().job.id;
            s.mark_running(&id, identity()).unwrap();
            s.finish(&id, Status::Failed, None).unwrap();
            id
        };
        let mut s = Supervisor::open(&root.0).unwrap();
        let result = s
            .recover(|saved| {
                assert_eq!(saved, identity());
                Recovery::Retry
            })
            .unwrap();
        assert_eq!(result[0].outcome, Recovery::Retry);
        assert_eq!(s.job(&id).unwrap().identity, Some(identity()));
        s.recover(|_| Recovery::Stopped).unwrap();
        assert_eq!(s.job(&id).unwrap().identity, None);
        assert_eq!(s.job(&id).unwrap().status, Status::Failed);
    }

    #[test]
    fn stale_identity_is_cleared_and_active_job_is_interrupted() {
        let root = Temp::new();
        let mut s = Supervisor::open(&root.0).unwrap();
        let id = s.reserve(&fingerprint(), None).unwrap().job.id;
        s.mark_running(&id, identity()).unwrap();
        let events = s.recover(|_| Recovery::PidReused).unwrap();
        assert_eq!(events[0].outcome, Recovery::PidReused);
        assert_eq!(s.job(&id).unwrap().status, Status::Interrupted);
        assert_eq!(s.job(&id).unwrap().identity, None);
    }

    #[test]
    fn rejects_concurrent_owner_and_invalid_transitions() {
        let root = Temp::new();
        let mut s = Supervisor::open(&root.0).unwrap();
        assert!(Supervisor::open(&root.0).is_err());
        let id = s.reserve(&fingerprint(), None).unwrap().job.id;
        assert!(s
            .mark_running(
                &id,
                Identity {
                    pid: 1,
                    ..identity()
                }
            )
            .is_err());
        s.mark_running(&id, identity()).unwrap();
        assert!(s.mark_running(&id, identity()).is_err());
        s.finish(&id, Status::Succeeded, Some(0)).unwrap();
        assert!(s.finish(&id, Status::Failed, Some(1)).is_err());
        assert!(s.reserve("bad", None).is_err());
    }

    #[test]
    fn active_capacity_counts_unresolved_terminal_processes() {
        let root = Temp::new();
        let mut s = Supervisor::open(&root.0).unwrap();
        for n in 0..MAX_ACTIVE {
            let id = s.reserve(&format!("{n:064x}"), None).unwrap().job.id;
            s.mark_running(
                &id,
                Identity {
                    pid: 1234 + n as u32,
                    pgid: 1234 + n as u32,
                    ..identity()
                },
            )
            .unwrap();
            s.finish(&id, Status::Failed, None).unwrap();
        }
        assert!(s.reserve(&fingerprint(), None).is_err());
        s.recover(|_| Recovery::Stopped).unwrap();
        assert!(s.reserve(&fingerprint(), None).is_ok());
    }
}
