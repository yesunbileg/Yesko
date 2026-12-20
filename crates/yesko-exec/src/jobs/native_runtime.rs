//! Daemon-owned native job service. Bridge handles are disposable; the daemon
//! retains Runtime and explicitly shuts it down. No RPC/socket or policy layer.
use super::{
    native_pty,
    native_worker::{self, LOG_CAP},
    Job, JobKind, Recovery, RecoveryEvent, Status, Supervisor,
};
use std::{
    collections::BTreeMap,
    fs, io,
    os::unix::net::UnixDatagram,
    path::{Path, PathBuf},
    process::Child,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, Receiver, SyncSender, TrySendError},
        Arc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime},
};

const TICK: Duration = Duration::from_millis(50);
const CLEANUP_INTERVAL: Duration = Duration::from_secs(5);
const RETENTION_INTERVAL: Duration = Duration::from_secs(60);
const IDLE_WARNING: u64 = 300;
const QUEUE_CAP: usize = 32;
const SESSION_CAP: usize = 100;

fn error(kind: io::ErrorKind, msg: &str) -> io::Error {
    io::Error::new(kind, msg)
}
fn unavailable() -> io::Error {
    error(io::ErrorKind::BrokenPipe, "native job service unavailable")
}

/// Policy-validated command specification. Fingerprint must be the canonical
/// lowercase SHA-256 used by the caller; the runtime does not persist argv/cwd.
#[derive(Clone)]
pub struct LaunchSpec {
    pub cwd: PathBuf,
    pub command: String,
    pub args: Vec<String>,
    pub fingerprint: String,
    pub request_id: Option<String>,
}

/// Policy-validated interactive start; unlike long commands it never deduplicates.
#[derive(Clone)]
pub struct InteractiveSpec {
    pub cwd: PathBuf,
    pub command: String,
    pub args: Vec<String>,
}

/// Transport-independent background job and interactive process state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JobView {
    pub id: String,
    pub kind: JobKind,
    pub status: Status,
    pub state: &'static str,
    pub running: bool,
    pub exit_code: Option<i32>,
    pub idle_warning: bool,
    pub idle_seconds: Option<u64>,
    /// A terminal record may retain a process identity after ambiguous cleanup.
    pub cleanup_pending: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StartView {
    pub job: JobView,
    pub persistent: bool,
    pub reused: bool,
    pub offset: usize,
    pub cwd: Option<PathBuf>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessOutput {
    pub job: JobView,
    pub output: String,
    pub offset: usize,
    pub next_offset: Option<usize>,
    pub total_bytes: usize,
    pub truncated: bool,
    pub initial_pane: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StopView {
    pub job: JobView,
    pub stopped: bool,
    pub outcome: Recovery,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShutdownReport {
    pub events: Vec<RecoveryEvent>,
    pub unresolved_jobs: Vec<String>,
}

fn age(now: SystemTime, last: SystemTime) -> u64 {
    now.duration_since(last).unwrap_or_default().as_secs()
}
fn view(job: &Job, running: bool, idle_seconds: Option<u64>) -> JobView {
    let state = if running {
        "running"
    } else {
        match job.status {
            Status::Succeeded => "completed",
            Status::Failed => "failed",
            Status::Cancelled => "cancelled",
            _ => "unknown",
        }
    };
    JobView {
        id: job.id.clone(),
        kind: job.kind,
        status: job.status,
        state,
        running,
        exit_code: job.exit_code,
        idle_warning: idle_seconds.is_some_and(|seconds| seconds >= IDLE_WARNING),
        idle_seconds,
        cleanup_pending: !job.status.active() && job.identity.is_some(),
    }
}

struct Service {
    ledger: Supervisor,
    helper: PathBuf,
    children: BTreeMap<String, Child>,
    inputs: BTreeMap<String, UnixDatagram>,
    cleanup_cursor: Option<String>,
    next_cleanup: Instant,
    next_retention: Instant,
}
impl Service {
    fn refresh(&mut self) -> io::Result<()> {
        let mut done = Vec::new();
        for (id, child) in &mut self.children {
            if native_worker::poll(&mut self.ledger, id, child)? {
                done.push(id.clone());
            }
        }
        for id in done {
            self.children.remove(&id);
            self.inputs.remove(&id);
        }
        Ok(())
    }

    fn maintenance(&mut self) -> io::Result<()> {
        self.refresh()?;
        if Instant::now() >= self.next_cleanup {
            // At most one retry per maintenance interval. Do not interrupt live jobs.
            let event = self.ledger.retry_terminal_cleanup(
                self.cleanup_cursor.as_deref(),
                native_worker::stop_identity,
            )?;
            self.cleanup_cursor = event.map(|event| event.job_id);
            self.next_cleanup = Instant::now() + CLEANUP_INTERVAL;
        }
        if Instant::now() >= self.next_retention {
            self.ledger.prune_expired(SystemTime::now())?;
            self.next_retention = Instant::now() + RETENTION_INTERVAL;
        }
        Ok(())
    }

    fn inspect(&self, id: &str) -> io::Result<JobView> {
        let job = self
            .ledger
            .job(id)
            .ok_or_else(|| error(io::ErrorKind::NotFound, "unknown job"))?;
        // A zombie may deliberately remain in children to preserve its session
        // identity until terminal cleanup succeeds. It is not a running job.
        // Absence of a live child does not prove that an orphan is gone.
        let running = match self.children.get(id) {
            Some(child) => native_worker::child_running(child)?,
            None => false,
        };
        let idle_seconds = if running && job.kind == JobKind::LongCommand {
            let activity = self.ledger.root.join(format!("{id}.activity"));
            let metadata = match fs::symlink_metadata(activity) {
                Ok(meta) => meta,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    fs::symlink_metadata(self.ledger.root.join(format!("{id}.job")))?
                }
                Err(e) => return Err(e),
            };
            super::validate_private(&metadata, false)?;
            Some(age(SystemTime::now(), metadata.modified()?))
        } else {
            None
        };
        Ok(view(job, running, idle_seconds))
    }

    fn start(&mut self, spec: LaunchSpec) -> io::Result<StartView> {
        let (reservation, child) = native_worker::launch(
            &mut self.ledger,
            &self.helper,
            &spec.cwd,
            &spec.command,
            &spec.args,
            &spec.fingerprint,
            spec.request_id.as_deref(),
        )?;
        let id = reservation.job.id;
        if let Some(child) = child {
            self.children.insert(id.clone(), child);
        }
        self.refresh()?;
        Ok(StartView {
            job: self.inspect(&id)?,
            persistent: true,
            reused: reservation.reused,
            offset: 0,
            cwd: (!reservation.reused).then_some(spec.cwd),
        })
    }

    fn start_interactive(&mut self, spec: InteractiveSpec) -> io::Result<StartView> {
        let (reservation, child, input) = native_worker::launch_interactive(
            &mut self.ledger,
            &self.helper,
            &spec.cwd,
            &spec.command,
            &spec.args,
        )?;
        let id = reservation.job.id;
        self.children.insert(id.clone(), child);
        self.inputs.insert(id.clone(), input);
        self.refresh()?;
        Ok(StartView {
            job: self.inspect(&id)?,
            persistent: true,
            reused: false,
            offset: 0,
            cwd: Some(spec.cwd),
        })
    }

    fn input(&mut self, id: &str, input: &str, press_enter: bool) -> io::Result<()> {
        self.refresh()?;
        let job = self.inspect(id)?;
        if job.kind != JobKind::Interactive {
            return Err(error(
                io::ErrorKind::InvalidInput,
                "Long commands are noninteractive",
            ));
        }
        if !job.running || !job.status.active() {
            return Err(error(io::ErrorKind::BrokenPipe, "Process has exited"));
        }
        let channel = self.inputs.get(id).ok_or_else(unavailable)?;
        native_pty::send_input(channel, input, press_enter)
    }

    fn output(&mut self, id: &str, offset: usize, limit: usize) -> io::Result<ProcessOutput> {
        self.refresh()?;
        let job = self.inspect(id)?;
        let page = native_worker::output(&self.ledger, id, offset, limit)?;
        // PTY logging starts before command spawn, eliminating tmux's pipe-pane
        // attach gap. An empty live transcript is the only initial-pane fallback;
        // the runtime does not claim to render a VT screen from escape sequences.
        let initial_pane =
            (job.kind == JobKind::Interactive && job.running && page.total == 0).then(String::new);
        Ok(ProcessOutput {
            job,
            output: String::from_utf8_lossy(&page.data).into_owned(),
            offset,
            next_offset: (page.next_offset < page.total).then_some(page.next_offset),
            total_bytes: page.total,
            truncated: page.total >= LOG_CAP,
            initial_pane,
        })
    }

    fn stop(&mut self, id: &str) -> io::Result<StopView> {
        let outcome = native_worker::cancel(&mut self.ledger, id)?;
        self.refresh()?;
        let job = self.inspect(id)?;
        Ok(StopView {
            stopped: outcome != Recovery::Retry && !job.running && !job.cleanup_pending,
            job,
            outcome,
        })
    }

    fn stop_all(&mut self) -> io::Result<ShutdownReport> {
        self.refresh()?;
        // Explicit stop-all and daemon shutdown both interrupt active work.
        let events = self.ledger.recover(native_worker::stop_identity)?;
        self.refresh()?;
        let unresolved_jobs = self
            .ledger
            .jobs()
            .filter(|job| job.identity.is_some() || self.children.contains_key(&job.id))
            .map(|job| job.id.clone())
            .collect();
        Ok(ShutdownReport {
            events,
            unresolved_jobs,
        })
    }
}

type Work = Box<dyn FnOnce(&mut Service) + Send + 'static>;

/// Cloneable bridge handle; dropping it does not stop the daemon or jobs.
#[derive(Clone, Debug)]
pub struct Client {
    sender: SyncSender<Work>,
    priority: SyncSender<Work>,
    stopping: Arc<AtomicBool>,
    epoch: Arc<AtomicU64>,
    cancellation: Option<Arc<AtomicBool>>,
}
impl Client {
    pub fn with_cancellation(mut self, cancellation: Arc<AtomicBool>) -> Self {
        self.cancellation = Some(cancellation);
        self
    }

    fn call<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Service) -> io::Result<T> + Send + 'static,
    ) -> io::Result<T> {
        self.dispatch(false, f)
    }

    fn dispatch<T: Send + 'static>(
        &self,
        priority: bool,
        f: impl FnOnce(&mut Service) -> io::Result<T> + Send + 'static,
    ) -> io::Result<T> {
        if self.stopping.load(Ordering::Acquire) {
            return Err(unavailable());
        }
        let (send, recv) = mpsc::sync_channel(1);
        let epoch = self.epoch.clone();
        let cancellation = self.cancellation.clone();
        let accepted_epoch = epoch.load(Ordering::Acquire);
        let work: Work = Box::new(move |service| {
            let result = if cancellation.is_some_and(|flag| flag.load(Ordering::Acquire)) {
                Err(error(
                    io::ErrorKind::Interrupted,
                    "request cancelled before dispatch",
                ))
            } else if !priority && epoch.load(Ordering::Acquire) != accepted_epoch {
                Err(error(
                    io::ErrorKind::Interrupted,
                    "request superseded by stop-all",
                ))
            } else {
                f(service)
            };
            let _ = send.send(result);
        });
        let sender = if priority {
            &self.priority
        } else {
            &self.sender
        };
        match sender.try_send(work) {
            Ok(()) => (),
            Err(TrySendError::Full(_)) => {
                return Err(error(io::ErrorKind::WouldBlock, "native job queue full"));
            }
            Err(TrySendError::Disconnected(_)) => return Err(unavailable()),
        }
        recv.recv().map_err(|_| unavailable())?
    }

    pub fn run_long_command(&self, spec: LaunchSpec) -> io::Result<StartView> {
        self.call(move |service| service.start(spec))
    }
    pub fn process_start(&self, spec: InteractiveSpec) -> io::Result<StartView> {
        self.call(move |service| service.start_interactive(spec))
    }
    pub fn job(&self, id: &str) -> io::Result<JobView> {
        let id = id.to_owned();
        self.call(move |service| {
            service.refresh()?;
            service.inspect(&id)
        })
    }
    pub fn process_sessions(&self) -> io::Result<Vec<JobView>> {
        self.call(|service| {
            service.refresh()?;
            service
                .ledger
                .jobs()
                .take(SESSION_CAP)
                .map(|job| service.inspect(&job.id))
                .collect()
        })
    }
    pub fn process_output(
        &self,
        id: &str,
        offset: usize,
        limit: usize,
    ) -> io::Result<ProcessOutput> {
        let id = id.to_owned();
        self.call(move |service| service.output(&id, offset, limit))
    }
    pub fn process_stop(&self, id: &str) -> io::Result<StopView> {
        let id = id.to_owned();
        self.call(move |service| service.stop(&id))
    }
    pub fn process_input(&self, id: &str, input: &str, press_enter: bool) -> io::Result<()> {
        // Reject before queueing; the source contract counts Unicode characters.
        if input.chars().count() > 4096 || input.contains('\0') {
            return Err(error(io::ErrorKind::InvalidInput, "invalid process input"));
        }
        let id = id.to_owned();
        let input = input.to_owned();
        self.call(move |service| service.input(&id, &input, press_enter))
    }
    pub fn stop_all(&self) -> io::Result<ShutdownReport> {
        // Reserved queue capacity for stop-all, even when ordinary requests fill
        // the data queue. Discard requests accepted before this stop barrier.
        let epoch = self.epoch.clone();
        self.dispatch(true, move |service| {
            epoch.fetch_add(1, Ordering::AcqRel);
            service.stop_all()
        })
    }
}

/// Own this in the daemon, not in an individual bridge connection. Startup
/// recovery finishes before returning a client. Explicit shutdown joins the
/// worker and returns unresolved identities; it is not a hard deadline promise.
#[derive(Debug)]
pub struct Runtime {
    client: Client,
    worker: Option<JoinHandle<io::Result<ShutdownReport>>>,
    startup: Vec<RecoveryEvent>,
}
impl Runtime {
    pub fn open(root: &Path, helper: &Path) -> io::Result<Self> {
        if !helper.is_absolute() || !helper.is_file() {
            return Err(error(
                io::ErrorKind::InvalidInput,
                "trusted absolute helper required",
            ));
        }
        let mut ledger = Supervisor::open(root)?;
        ledger.root = fs::canonicalize(&ledger.root)?;
        let startup = ledger.recover(native_worker::stop_identity)?;
        ledger.prune_expired(SystemTime::now())?;
        let (sender, receiver) = mpsc::sync_channel(QUEUE_CAP);
        let (priority, priority_receiver) = mpsc::sync_channel(1);
        let epoch = Arc::new(AtomicU64::new(0));
        let stopping = Arc::new(AtomicBool::new(false));
        let flag = stopping.clone();
        let mut service = Service {
            ledger,
            helper: helper.to_path_buf(),
            children: BTreeMap::new(),
            inputs: BTreeMap::new(),
            cleanup_cursor: None,
            next_cleanup: Instant::now() + CLEANUP_INTERVAL,
            next_retention: Instant::now() + RETENTION_INTERVAL,
        };
        let worker = thread::Builder::new()
            .name("yesko-native-jobs".into())
            .spawn(move || run_service(&mut service, receiver, priority_receiver, &flag))?;
        Ok(Self {
            client: Client {
                sender,
                priority,
                stopping,
                epoch,
                cancellation: None,
            },
            worker: Some(worker),
            startup,
        })
    }
    pub fn client(&self) -> Client {
        self.client.clone()
    }
    pub fn startup_recovery(&self) -> &[RecoveryEvent] {
        &self.startup
    }
    pub fn shutdown(mut self) -> io::Result<ShutdownReport> {
        self.client.stopping.store(true, Ordering::Release);
        self.worker
            .take()
            .ok_or_else(unavailable)?
            .join()
            .map_err(|_| io::Error::other("native job worker panicked"))?
    }
}
impl Drop for Runtime {
    fn drop(&mut self) {
        // Drop cannot report cleanup errors. Daemon must use explicit shutdown.
        self.client.stopping.store(true, Ordering::Release);
    }
}

fn run_service(
    service: &mut Service,
    receiver: Receiver<Work>,
    priority: Receiver<Work>,
    stopping: &AtomicBool,
) -> io::Result<ShutdownReport> {
    while !stopping.load(Ordering::Acquire) {
        if let Ok(work) = priority.try_recv() {
            if !stopping.load(Ordering::Acquire) {
                work(service);
            }
            continue;
        }
        if let Err(e) = service.maintenance() {
            stopping.store(true, Ordering::Release);
            // Fail closed. A poisoned ledger is recovered on next daemon startup.
            drop(receiver);
            drop(priority);
            let _ = service.stop_all();
            return Err(e);
        }
        match receiver.recv_timeout(TICK) {
            Ok(work) => {
                // Priority work may have arrived while we were waiting. Its
                // generation barrier invalidates any older ordinary request.
                if let Ok(control) = priority.try_recv() {
                    if !stopping.load(Ordering::Acquire) {
                        control(service);
                    }
                }
                if !stopping.load(Ordering::Acquire) {
                    work(service);
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => (),
        }
    }
    stopping.store(true, Ordering::Release);
    // Reject queued work before cleanup so disconnected clients cannot block shutdown.
    drop(receiver);
    drop(priority);
    service.stop_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn job(status: Status) -> Job {
        Job {
            kind: JobKind::LongCommand,
            id: "ud-p-0000000000000000".into(),
            status,
            fingerprint: "a".repeat(64),
            request_id: None,
            identity: None,
            exit_code: None,
        }
    }
    #[test]
    fn maps_idle_boundary_and_terminal_state() {
        let j = job(Status::Running);
        assert!(!view(&j, true, Some(299)).idle_warning);
        assert!(view(&j, true, Some(300)).idle_warning);
        assert_eq!(
            view(&job(Status::Succeeded), false, None).state,
            "completed"
        );
        assert_eq!(
            view(&job(Status::Interrupted), false, None).state,
            "unknown"
        );
        assert_eq!(
            view(&job(Status::Cancelled), false, None).state,
            "cancelled"
        );
        assert_eq!(
            age(
                std::time::UNIX_EPOCH,
                std::time::UNIX_EPOCH + Duration::from_secs(1)
            ),
            0
        );
    }
}
