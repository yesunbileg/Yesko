//! Local lifecycle policy only. The caller must persist transitions atomically,
//! validate report receipts, and hold exclusive dispatch ownership before I/O.
//! No provider calls, credentials, prompts, or filesystem access occur here.
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Queued,
    Running,
    Completed,
    Unknown,
    Blocked,
    Failed,
    NeedsLogin,
    Cancelled,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportStatus {
    Ok,
    Error,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskStatus {
    Unverified,
    ReportedOkUnverified,
    ReportedError,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteStop {
    NotSent,
    Unconfirmed,
    NotRequested,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Transient,
    ConversationBusy,
    AuthenticationRequired,
    Other,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    NotFound,
    AgentClosed,
    AgentBusy,
    RequestConflict,
    QueueFull,
    DuplicateId,
    InvalidTransition,
    InvalidInput,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Admission {
    New(String),
    Reused(String),
    Resumed(String),
}

#[derive(Clone, Debug)]
pub struct Job {
    scope: String,
    agent: String,
    request: String,
    fingerprint: String,
    id: String,
    state: State,
    attempted: bool,
    stream_done: bool,
    report: Option<ReportStatus>,
    retries: u8,
    next_attempt: u64,
    deadline: u64,
}
impl Job {
    pub fn state(&self) -> State {
        self.state
    }
    pub fn attempted(&self) -> bool {
        self.attempted
    }
    pub fn stream_confirmed(&self) -> bool {
        self.stream_done
    }
    pub fn task_status(&self) -> TaskStatus {
        match self.report {
            Some(ReportStatus::Ok) => TaskStatus::ReportedOkUnverified,
            Some(ReportStatus::Error) => TaskStatus::ReportedError,
            None => TaskStatus::Unverified,
        }
    }
    fn pending(&self) -> bool {
        matches!(self.state, State::Queued | State::Running)
    }
    fn blocks(&self) -> bool {
        self.pending()
            || matches!(
                self.state,
                State::Unknown | State::Blocked | State::Failed | State::NeedsLogin
            )
            || (self.state == State::Cancelled && self.attempted && !self.stream_done)
    }
    fn settle(&mut self) {
        if self.state != State::Cancelled && self.stream_done && self.report.is_some() {
            self.state = State::Completed;
        }
    }
}

/// In-memory reference policy; not a durable store. All times are integer seconds
/// supplied by the caller. A production adapter must restore rows before recover().
#[derive(Clone, Debug, Default)]
pub struct Lifecycle {
    agents: BTreeMap<(String, String), bool>,
    jobs: Vec<Job>,
}
impl Lifecycle {
    pub fn spawn(&mut self, scope: &str, agent: &str) -> Result<(), Error> {
        if scope.is_empty() || agent.is_empty() {
            return Err(Error::InvalidInput);
        }
        let key = (scope.to_owned(), agent.to_owned());
        if self.agents.contains_key(&key) {
            return Err(Error::DuplicateId);
        }
        self.agents.insert(key, false);
        Ok(())
    }
    fn closed(&self, scope: &str, agent: &str) -> Result<bool, Error> {
        self.agents
            .get(&(scope.into(), agent.into()))
            .copied()
            .ok_or(Error::NotFound)
    }
    pub fn close(&mut self, scope: &str, agent: &str) -> Result<(), Error> {
        self.closed(scope, agent)?;
        if self
            .jobs
            .iter()
            .any(|j| j.scope == scope && j.agent == agent && j.pending())
        {
            return Err(Error::AgentBusy);
        }
        self.agents.insert((scope.into(), agent.into()), true);
        Ok(())
    }
    pub fn resume(&mut self, scope: &str, agent: &str) -> Result<(), Error> {
        self.closed(scope, agent)?;
        self.agents.insert((scope.into(), agent.into()), false);
        Ok(())
    }
    pub fn submit(
        &mut self,
        scope: &str,
        agent: &str,
        request: &str,
        fingerprint: &str,
        id: String,
    ) -> Result<Admission, Error> {
        if request.is_empty() || fingerprint.is_empty() || id.is_empty() {
            return Err(Error::InvalidInput);
        }
        let closed = self.closed(scope, agent)?;
        if let Some(j) = self
            .jobs
            .iter_mut()
            .find(|j| j.scope == scope && j.request == request)
        {
            if j.agent != agent || j.fingerprint != fingerprint {
                return Err(Error::RequestConflict);
            }
            if !j.attempted && matches!(j.state, State::Failed | State::Blocked | State::NeedsLogin)
            {
                if closed {
                    return Err(Error::AgentClosed);
                }
                j.state = State::Queued;
                j.retries = 0;
                j.next_attempt = 0;
                return Ok(Admission::Resumed(j.id.clone()));
            }
            return Ok(Admission::Reused(j.id.clone()));
        }
        if closed {
            return Err(Error::AgentClosed);
        }
        if self.jobs.iter().any(|j| j.id == id) {
            return Err(Error::DuplicateId);
        }
        if self
            .jobs
            .iter()
            .filter(|j| j.scope == scope && j.pending())
            .count()
            >= 256
        {
            return Err(Error::QueueFull);
        }
        self.jobs.push(Job {
            scope: scope.into(),
            agent: agent.into(),
            request: request.into(),
            fingerprint: fingerprint.into(),
            id: id.clone(),
            state: State::Queued,
            attempted: false,
            stream_done: false,
            report: None,
            retries: 0,
            next_attempt: 0,
            deadline: 0,
        });
        Ok(Admission::New(id))
    }
    pub fn job(&self, scope: &str, id: &str) -> Result<&Job, Error> {
        self.jobs
            .iter()
            .find(|j| j.scope == scope && j.id == id)
            .ok_or(Error::NotFound)
    }
    fn job_mut(&mut self, scope: &str, id: &str) -> Result<&mut Job, Error> {
        self.jobs
            .iter_mut()
            .find(|j| j.scope == scope && j.id == id)
            .ok_or(Error::NotFound)
    }
    pub fn ready(&self, scope: &str, now: u64) -> Vec<String> {
        self.jobs
            .iter()
            .enumerate()
            .filter(|(i, j)| {
                j.scope == scope
                    && j.state == State::Queued
                    && !j.attempted
                    && j.next_attempt <= now
                    && !self.jobs[..*i].iter().any(|older| {
                        older.scope == scope && older.agent == j.agent && older.blocks()
                    })
            })
            .map(|(_, j)| j.id.clone())
            .collect()
    }
    pub fn start(&mut self, scope: &str, id: &str, now: u64, timeout: u64) -> Result<(), Error> {
        self.job(scope, id)?;
        if !(1..=3600).contains(&timeout) {
            return Err(Error::InvalidInput);
        }
        if !self.ready(scope, now).iter().any(|x| x == id) {
            return Err(Error::InvalidTransition);
        }
        let deadline = now.checked_add(timeout).ok_or(Error::InvalidInput)?;
        let j = self.job_mut(scope, id)?;
        j.state = State::Running;
        j.deadline = deadline;
        Ok(())
    }
    /// Must be durably committed BEFORE dispatch, not after acknowledgement.
    pub fn mark_attempted(&mut self, scope: &str, id: &str) -> Result<(), Error> {
        let j = self.job_mut(scope, id)?;
        if j.state != State::Running || j.attempted {
            return Err(Error::InvalidTransition);
        }
        j.attempted = true;
        Ok(())
    }
    pub fn stream_done(&mut self, scope: &str, id: &str) -> Result<(), Error> {
        let j = self.job_mut(scope, id)?;
        if !j.attempted || !matches!(j.state, State::Running | State::Unknown | State::Completed) {
            return Err(Error::InvalidTransition);
        }
        j.stream_done = true;
        j.settle();
        Ok(())
    }
    /// Caller must independently validate nonce, length, digest, UTF-8 and ownership.
    pub fn record_report(
        &mut self,
        scope: &str,
        id: &str,
        status: ReportStatus,
    ) -> Result<(), Error> {
        let j = self.job_mut(scope, id)?;
        if !j.attempted || !matches!(j.state, State::Running | State::Unknown | State::Completed) {
            return Err(Error::InvalidTransition);
        }
        if j.report.is_some() && j.report != Some(status) {
            return Err(Error::InvalidTransition);
        }
        j.report = Some(status);
        j.settle();
        Ok(())
    }
    pub fn fail(&mut self, scope: &str, id: &str, failure: Failure, now: u64) -> Result<(), Error> {
        let j = self.job_mut(scope, id)?;
        if j.state != State::Running {
            return Err(Error::InvalidTransition);
        }
        if j.attempted {
            j.state = State::Unknown;
        } else if failure == Failure::Transient && j.retries < 3 {
            j.next_attempt = now.saturating_add(1u64 << j.retries);
            j.retries += 1;
            j.state = State::Queued;
        } else {
            j.state = match failure {
                Failure::ConversationBusy => State::Blocked,
                Failure::AuthenticationRequired => State::NeedsLogin,
                _ => State::Failed,
            };
        }
        Ok(())
    }
    pub fn cancel(&mut self, scope: &str, id: &str) -> Result<RemoteStop, Error> {
        let j = self.job_mut(scope, id)?;
        if j.state == State::Completed {
            return Ok(RemoteStop::NotRequested);
        }
        j.state = State::Cancelled;
        Ok(if j.attempted {
            RemoteStop::Unconfirmed
        } else {
            RemoteStop::NotSent
        })
    }
    pub fn recover(&mut self, now: u64) {
        for j in &mut self.jobs {
            if j.state != State::Running {
                continue;
            }
            if !j.attempted {
                j.state = State::Queued;
            } else if j.stream_done && j.report.is_some() {
                j.settle();
            } else if !j.stream_done || j.deadline <= now {
                j.state = State::Unknown;
            }
        }
    }
    pub fn expire(&mut self, now: u64) {
        for j in &mut self.jobs {
            if j.state == State::Running && j.attempted && j.deadline <= now {
                j.state = State::Unknown;
            }
        }
    }
}
