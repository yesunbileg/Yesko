//! Workspace task domain logic. This is an in-memory candidate, not a durable store.
//! The integration layer must supply redacted inputs, authorized paths, actual
//! evidence inspections and owner-liveness checks, and atomic persistence.
use std::collections::{BTreeMap, BTreeSet};

pub const WORKSPACE_TOOL: &str = "workspace";
pub const RESUME_BYTES: usize = 3600;
pub const SPEC_LIMIT: usize = 64000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    InvalidId,
    InvalidRoot,
    InvalidPlan,
    InvalidSpec,
    ImmutableRequirements,
    MissingRequirements,
    StaleRevision,
    Complete,
    RevisionOverflow,
    PendingEvent,
    UnknownEvent,
    OwnerAlive,
    InvalidJob,
    UnresolvedJob,
    IncompletePlan,
    UnverifiedEvidence,
    PageBudget,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepState {
    Pending,
    Active,
    Done,
    Blocked,
    Skipped,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub id: String,
    pub title: String,
    pub state: StepState,
    pub note: Option<String>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceStatus {
    Verified,
    Missing,
    Changed,
    Unverified,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    pub path: String,
    pub status: EvidenceStatus,
    pub sha256: Option<String>,
}
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Checkpoint {
    pub summary: String,
    pub next: String,
    pub evidence: Vec<String>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub revision: u64,
    pub kind: &'static str,
    pub checkpoint: Checkpoint,
    pub plan: Vec<Step>,
    pub evidence: Vec<Evidence>,
    pub complete: bool,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobKind {
    LongCommand,
    Process,
    Search,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobState {
    Running,
    Unknown,
    ExitedUnknown,
    Completed,
    Failed,
    Cancelled,
    Stopped,
    ReviewedUnknown,
}
impl JobState {
    fn unresolved(self) -> bool {
        matches!(self, Self::Running | Self::Unknown | Self::ExitedUnknown)
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    pub kind: JobKind,
    pub state: JobState,
    pub exit_code: Option<i32>,
    pub observed: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EventState {
    Pending,
    Finished,
    Reviewed,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    pub text: String,
    pub next_offset: Option<usize>,
    pub length: usize,
}

pub fn clip(value: &str, n: usize) -> String {
    value.chars().take(n).collect()
}
fn escaped_bytes(c: char) -> usize {
    match c {
        '"' | '\\' | '\n' | '\r' | '\t' | '\u{8}' | '\u{c}' => 2,
        '\0'..='\u{1f}' => 6,
        _ => c.len_utf8(),
    }
}
pub fn json_string_bytes(value: &str) -> usize {
    2 + value.chars().map(escaped_bytes).sum::<usize>()
}
pub fn page_text(value: &str, offset: usize, limit: usize, budget: usize) -> Result<Page, Error> {
    let length = value.chars().count();
    let offset = offset.min(length);
    let mut used = 2;
    let mut text = String::new();
    let mut end = offset;
    if budget < 2 {
        return Err(Error::PageBudget);
    }
    for c in value.chars().skip(offset).take(limit) {
        if used + escaped_bytes(c) > budget {
            break;
        }
        used += escaped_bytes(c);
        text.push(c);
        end += 1;
    }
    if end == offset && end < length {
        return Err(Error::PageBudget);
    }
    Ok(Page {
        text,
        next_offset: (end < length).then_some(end),
        length,
    })
}
fn lower_hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn task_id_valid(s: &str) -> bool {
    s.strip_prefix("ud-task-").is_some_and(|x| lower_hex(x, 32))
}
fn job_id_valid(s: &str) -> bool {
    s.strip_prefix("ud-p-")
        .or_else(|| s.strip_prefix("ud-s-"))
        .is_some_and(|x| lower_hex(x, 16))
}
pub fn normalize_plan(mut steps: Vec<Step>) -> Result<Vec<Step>, Error> {
    if steps.len() > 30 {
        return Err(Error::InvalidPlan);
    }
    let mut seen = BTreeSet::new();
    for s in &mut steps {
        if s.id.is_empty()
            || s.id.len() > 40
            || !s
                .id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
            || !seen.insert(s.id.clone())
            || s.title.is_empty()
            || (matches!(s.state, StepState::Blocked | StepState::Skipped)
                && s.note.as_deref().unwrap_or("").trim().is_empty())
        {
            return Err(Error::InvalidPlan);
        }
        s.title = clip(&s.title, 240);
        s.note = s
            .note
            .take()
            .filter(|n| !n.is_empty())
            .map(|n| clip(&n, 400));
    }
    Ok(steps)
}
fn validate_spec(body: &str) -> Result<(), Error> {
    if body.is_empty() || body.len() > SPEC_LIMIT {
        Err(Error::InvalidSpec)
    } else {
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct Task {
    pub id: String,
    pub goal: String,
    pub root: String,
    revision: u64,
    complete: bool,
    requirements: Option<String>,
    provenance: Option<String>,
    checkpoint: Checkpoint,
    plan: Vec<Step>,
    evidence: Vec<Evidence>,
    history: Vec<Snapshot>,
    jobs: BTreeMap<String, Job>,
    events: BTreeMap<String, EventState>,
}
impl Task {
    fn base(id: &str, goal: &str, root: &str, revision: u64) -> Result<Self, Error> {
        if !task_id_valid(id) {
            return Err(Error::InvalidId);
        }
        if root.is_empty() || root.encode_utf16().count() > 2048 || root.contains('\0') {
            return Err(Error::InvalidRoot);
        }
        Ok(Self {
            id: id.into(),
            goal: clip(goal, 4000),
            root: root.into(),
            revision,
            complete: false,
            requirements: None,
            provenance: None,
            checkpoint: Checkpoint::default(),
            plan: vec![],
            evidence: vec![],
            history: vec![],
            jobs: BTreeMap::new(),
            events: BTreeMap::new(),
        })
    }
    pub fn start(
        id: &str,
        goal: &str,
        root: &str,
        body: &str,
        steps: Vec<Step>,
    ) -> Result<Self, Error> {
        validate_spec(body)?;
        let mut t = Self::base(id, goal, root, 0)?;
        t.plan = normalize_plan(steps)?;
        t.requirements = Some(body.into());
        t.provenance = Some("original_start".into());
        t.record("start");
        Ok(t)
    }
    pub fn legacy(
        id: &str,
        goal: &str,
        root: &str,
        revision: u64,
        checkpoint: Checkpoint,
    ) -> Result<Self, Error> {
        let mut t = Self::base(id, goal, root, revision)?;
        t.evidence = checkpoint
            .evidence
            .iter()
            .map(|path| Evidence {
                path: path.clone(),
                status: EvidenceStatus::Unverified,
                sha256: None,
            })
            .collect();
        t.checkpoint = checkpoint;
        t.record("legacy_checkpoint");
        Ok(t)
    }
    pub fn revision(&self) -> u64 {
        self.revision
    }
    pub fn spec(&self) -> Option<&str> {
        self.requirements.as_deref()
    }
    pub fn provenance(&self) -> Option<&str> {
        self.provenance.as_deref()
    }
    pub fn history(&self) -> &[Snapshot] {
        &self.history
    }
    pub fn jobs(&self) -> &BTreeMap<String, Job> {
        &self.jobs
    }
    fn active(&self) -> Result<(), Error> {
        if self.complete {
            Err(Error::Complete)
        } else {
            Ok(())
        }
    }
    fn next_revision(&self, revision: u64) -> Result<u64, Error> {
        self.active()?;
        if revision != self.revision {
            return Err(Error::StaleRevision);
        }
        revision.checked_add(1).ok_or(Error::RevisionOverflow)
    }
    fn record(&mut self, kind: &'static str) {
        self.history.push(Snapshot {
            revision: self.revision,
            kind,
            checkpoint: self.checkpoint.clone(),
            plan: self.plan.clone(),
            evidence: self.evidence.clone(),
            complete: self.complete,
        });
    }
    pub fn recover_requirements(
        &mut self,
        revision: u64,
        body: &str,
        provenance: &str,
    ) -> Result<u64, Error> {
        let next = self.next_revision(revision)?;
        if self.requirements.is_some() {
            return Err(Error::ImmutableRequirements);
        }
        validate_spec(body)?;
        if provenance.trim().is_empty() {
            return Err(Error::InvalidSpec);
        }
        self.requirements = Some(body.into());
        self.provenance = Some(clip(provenance, 240));
        self.revision = next;
        self.record("set_requirements");
        Ok(next)
    }
    pub fn checkpoint(
        &mut self,
        revision: u64,
        summary: &str,
        next: Option<&str>,
        steps: Option<Vec<Step>>,
        evidence: Option<Vec<Evidence>>,
    ) -> Result<u64, Error> {
        let r = self.next_revision(revision)?;
        let plan = match steps {
            Some(s) => normalize_plan(s)?,
            None => self.plan.clone(),
        };
        self.plan = plan;
        if let Some(e) = evidence {
            self.evidence = e;
        }
        self.checkpoint = Checkpoint {
            summary: clip(summary, 6000),
            next: next
                .map(|n| clip(n, 3000))
                .unwrap_or_else(|| self.checkpoint.next.clone()),
            evidence: self.evidence.iter().map(|e| e.path.clone()).collect(),
        };
        self.revision = r;
        self.record("checkpoint");
        Ok(r)
    }
    pub fn begin_event(&mut self, id: &str) -> Result<(), Error> {
        self.active()?;
        if id.is_empty() || self.events.contains_key(id) {
            return Err(Error::InvalidId);
        }
        self.events.insert(id.into(), EventState::Pending);
        Ok(())
    }
    pub fn finish_event(&mut self, id: &str) -> Result<(), Error> {
        if self.events.get(id) != Some(&EventState::Pending) {
            return Err(Error::UnknownEvent);
        }
        self.events.insert(id.into(), EventState::Finished);
        Ok(())
    }
    pub fn review_event(
        &mut self,
        revision: u64,
        id: &str,
        owner_alive: bool,
    ) -> Result<u64, Error> {
        let r = self.next_revision(revision)?;
        if self.events.get(id) != Some(&EventState::Pending) {
            return Err(Error::UnknownEvent);
        }
        if owner_alive {
            return Err(Error::OwnerAlive);
        }
        self.events.insert(id.into(), EventState::Reviewed);
        self.revision = r;
        self.record("resolve_interrupted");
        Ok(r)
    }
    pub fn observe_job(
        &mut self,
        id: &str,
        kind: Option<JobKind>,
        state: JobState,
        exit_code: Option<i32>,
        observed: u64,
    ) -> Result<(), Error> {
        self.active()?;
        if !job_id_valid(id) {
            return Err(Error::InvalidJob);
        }
        let kind = if let Some(old) = self.jobs.get(id) {
            if old.observed > observed || (!old.state.unresolved() && state.unresolved()) {
                return Ok(());
            }
            old.kind
        } else if let Some(k) = kind {
            k
        } else {
            return Ok(());
        };
        self.jobs.insert(
            id.into(),
            Job {
                kind,
                state,
                exit_code,
                observed,
            },
        );
        Ok(())
    }
    pub fn resolve_job(&mut self, revision: u64, id: &str, observed: u64) -> Result<u64, Error> {
        let r = self.next_revision(revision)?;
        let j = self.jobs.get_mut(id).ok_or(Error::InvalidJob)?;
        if !matches!(j.state, JobState::Unknown | JobState::ExitedUnknown) || observed < j.observed
        {
            return Err(Error::InvalidJob);
        }
        j.state = JobState::ReviewedUnknown;
        j.observed = observed;
        self.revision = r;
        self.record("resolve_job");
        Ok(r)
    }
    pub fn complete(
        &mut self,
        revision: u64,
        summary: &str,
        inspected: Option<Vec<Evidence>>,
    ) -> Result<u64, Error> {
        let r = self.next_revision(revision)?;
        if self.events.values().any(|s| *s == EventState::Pending) {
            return Err(Error::PendingEvent);
        }
        if self.jobs.values().any(|j| j.state.unresolved()) {
            return Err(Error::UnresolvedJob);
        }
        if self.requirements.is_none() {
            return Err(Error::MissingRequirements);
        }
        if self
            .plan
            .iter()
            .any(|s| !matches!(s.state, StepState::Done | StepState::Skipped))
        {
            return Err(Error::IncompletePlan);
        }
        let current = inspected.unwrap_or_default();
        // Fail closed: completion cannot silently remove previously recorded evidence.
        if current.len() != self.evidence.len()
            || current.iter().zip(&self.evidence).any(|(new, old)| {
                new.path != old.path
                    || new.status != EvidenceStatus::Verified
                    || !new.sha256.as_deref().is_some_and(|h| lower_hex(h, 64))
                    || old
                        .sha256
                        .as_ref()
                        .is_some_and(|h| new.sha256.as_ref() != Some(h))
            })
        {
            return Err(Error::UnverifiedEvidence);
        }
        self.evidence = current;
        self.checkpoint.summary = clip(summary, 6000);
        self.checkpoint.evidence = self.evidence.iter().map(|e| e.path.clone()).collect();
        self.revision = r;
        self.complete = true;
        self.record("complete");
        Ok(r)
    }
}

/// Map observed job outcomes using the reference's kind-specific exit semantics.
pub fn job_outcome(
    kind: JobKind,
    running: Option<bool>,
    stopped: bool,
    state: Option<&str>,
    exit: Option<i32>,
) -> JobState {
    if running == Some(true) {
        return JobState::Running;
    }
    if running == Some(false) {
        if state == Some("cancelled") {
            return JobState::Cancelled;
        }
        if state == Some("failed") {
            return JobState::Failed;
        }
        match (kind, exit) {
            (JobKind::Search, Some(0 | 1)) | (JobKind::LongCommand, Some(0)) => {
                return JobState::Completed
            }
            (JobKind::Search | JobKind::LongCommand, Some(_)) => return JobState::Failed,
            (JobKind::Process, _) if !stopped => return JobState::ExitedUnknown,
            _ => {}
        }
    }
    if stopped {
        JobState::Stopped
    } else {
        JobState::Unknown
    }
}

/// Inspect only explicitly requested paths through the authorized host callback.
/// A redacted path is not a verifiable evidence reference.
pub fn reinspect_evidence(
    inputs: &[String],
    previous: &[Evidence],
    mut inspect: impl FnMut(&str) -> Result<Evidence, Error>,
    mut scrub: impl FnMut(&str) -> String,
) -> Vec<Evidence> {
    inputs
        .iter()
        .map(|input| {
            let mut r = inspect(input).unwrap_or_else(|_| Evidence {
                path: input.clone(),
                status: EvidenceStatus::Unverified,
                sha256: None,
            });
            let masked = scrub(&r.path);
            if masked != r.path {
                return Evidence {
                    path: masked,
                    status: EvidenceStatus::Unverified,
                    sha256: None,
                };
            }
            if r.status == EvidenceStatus::Verified
                && !r.sha256.as_deref().is_some_and(|h| lower_hex(h, 64))
            {
                r.status = EvidenceStatus::Unverified;
                r.sha256 = None;
            }
            if let Some(old) = previous
                .iter()
                .find(|x| x.path == r.path || x.path == *input)
            {
                if let (Some(a), Some(b)) = (&old.sha256, &r.sha256) {
                    if a != b || old.path != r.path {
                        r.status = EvidenceStatus::Changed;
                    }
                }
            }
            r
        })
        .collect()
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecFile {
    pub path: String,
    pub sha256: String,
    pub text: String,
}
/// Construct the immutable original spec from explicit inputs; never scan the workspace.
pub fn build_spec(
    goal: &str,
    requirements: Option<&str>,
    files: &[String],
    mut snapshot: impl FnMut(&str) -> Result<SpecFile, Error>,
    mut scrub: impl FnMut(&str) -> String,
) -> Result<String, Error> {
    let mut parts = vec![scrub(goal)];
    if let Some(r) = requirements {
        parts.push(scrub(r));
    }
    for input in files {
        let f = snapshot(input)?;
        if !lower_hex(&f.sha256, 64) {
            return Err(Error::InvalidSpec);
        }
        parts.push(format!(
            "SOURCE: {} SHA256 (original bytes): {}\n{}",
            scrub(&f.path),
            f.sha256,
            scrub(&f.text)
        ));
    }
    let body = parts
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("\n\n");
    validate_spec(&body)?;
    Ok(body)
}
/// Budget includes the caller's precomputed response envelope and array punctuation.
/// Rows must already be serialized JSON. Reject a page that cannot advance.
pub fn bounded_rows(
    rows: &[String],
    limit: usize,
    envelope_bytes: usize,
    budget: usize,
) -> Result<usize, Error> {
    let mut used = envelope_bytes.checked_add(2).ok_or(Error::PageBudget)?;
    if used > budget {
        return Err(Error::PageBudget);
    }
    let mut n = 0;
    for row in rows.iter().take(limit) {
        let next = used
            .checked_add(row.len())
            .and_then(|v| v.checked_add(usize::from(n > 0)))
            .ok_or(Error::PageBudget)?;
        if next > budget {
            break;
        }
        used = next;
        n += 1;
    }
    if n == 0 && !rows.is_empty() {
        return Err(Error::PageBudget);
    }
    Ok(n)
}

/// Linux process identity: boot ID plus start ticks prevents PID reuse from
/// being mistaken for the original owner. Unreadable identity fails closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerIdentity {
    pub pid: u32,
    pub boot: String,
    pub start: String,
    pub state: char,
}
fn boot_id() -> std::io::Result<String> {
    Ok(std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .to_owned())
}
pub fn process_identity(pid: u32) -> std::io::Result<OwnerIdentity> {
    use std::io::{Error, ErrorKind};
    if pid == 0 {
        return Err(Error::new(ErrorKind::InvalidInput, "invalid PID"));
    }
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let fields = stat
        .rsplit_once(") ")
        .ok_or_else(|| Error::new(ErrorKind::InvalidData, "invalid process stat"))?
        .1
        .split_whitespace()
        .collect::<Vec<_>>();
    let state = fields
        .first()
        .and_then(|s| s.chars().next())
        .ok_or_else(|| Error::new(ErrorKind::InvalidData, "missing process state"))?;
    let start = fields
        .get(19)
        .ok_or_else(|| Error::new(ErrorKind::InvalidData, "missing process start"))?
        .to_string();
    Ok(OwnerIdentity {
        pid,
        boot: boot_id()?,
        start,
        state,
    })
}
pub fn owner_alive(owner: Option<&OwnerIdentity>) -> std::io::Result<bool> {
    let Some(owner) = owner.filter(|o| o.pid > 0 && !o.boot.is_empty() && !o.start.is_empty())
    else {
        return Ok(true);
    };
    if owner.boot != boot_id()? {
        return Ok(false);
    }
    match process_identity(owner.pid) {
        Ok(current) => Ok(current.boot == owner.boot
            && current.start == owner.start
            && !matches!(current.state, 'Z' | 'X')),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}
