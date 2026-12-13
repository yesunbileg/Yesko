//! Native, read-only Yesko operator dashboard for Rust MCP, OmniMCP and UD.
//! Service status is observed via systemd; it does not imply a live MCP handshake.
//! Never starts, stops, modifies or authenticates a service.
use serde_json::{json, Value};
use std::{
    env,
    io::{self, Read, Write},
    os::fd::AsRawFd,
    os::unix::{fs::PermissionsExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const OMNI: &str = "omnimcp.service";
const UD_REMOTE: &str = "universal-developer-remote.service";
const UD_TUNNEL: &str = "universal-developer-personal-tunnel.service";

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
static RESIZE_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_stop_signal(_sig: libc::c_int) {
    STOP_REQUESTED.store(true, Ordering::Release);
}

extern "C" fn handle_winch_signal(_sig: libc::c_int) {
    RESIZE_REQUESTED.store(true, Ordering::Release);
}

struct SignalGuard {
    prev_term: libc::sigaction,
    prev_int: libc::sigaction,
    prev_hup: libc::sigaction,
    prev_winch: libc::sigaction,
}

impl SignalGuard {
    fn install() -> io::Result<Self> {
        STOP_REQUESTED.store(false, Ordering::Release);
        RESIZE_REQUESTED.store(false, Ordering::Release);
        let install_one = |sig: libc::c_int,
                           handler: extern "C" fn(libc::c_int)|
         -> io::Result<libc::sigaction> {
            let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
            sa.sa_sigaction = handler as *const () as usize;
            sa.sa_flags = 0; // No SA_RESTART so poll() returns EINTR immediately.
            unsafe { libc::sigemptyset(&mut sa.sa_mask) };
            let mut prev: libc::sigaction = unsafe { std::mem::zeroed() };
            if unsafe { libc::sigaction(sig, &sa, &mut prev) } != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(prev)
        };
        Ok(Self {
            prev_term: install_one(libc::SIGTERM, handle_stop_signal)?,
            prev_int: install_one(libc::SIGINT, handle_stop_signal)?,
            prev_hup: install_one(libc::SIGHUP, handle_stop_signal)?,
            prev_winch: install_one(libc::SIGWINCH, handle_winch_signal)?,
        })
    }
}

impl Drop for SignalGuard {
    fn drop(&mut self) {
        unsafe {
            libc::sigaction(libc::SIGTERM, &self.prev_term, std::ptr::null_mut());
            libc::sigaction(libc::SIGINT, &self.prev_int, std::ptr::null_mut());
            libc::sigaction(libc::SIGHUP, &self.prev_hup, std::ptr::null_mut());
            libc::sigaction(libc::SIGWINCH, &self.prev_winch, std::ptr::null_mut());
        }
    }
}

// Bound output without detached readers. Kill the isolated process group on cancellation.
fn bounded_output(
    command: &mut Command,
    input: Option<&[u8]>,
    cap: usize,
    timeout: Duration,
    cancel: &AtomicBool,
) -> Option<(std::process::ExitStatus, Vec<u8>)> {
    if cancel.load(Ordering::Acquire) {
        return None;
    }
    let deadline = Instant::now() + timeout;
    let mut child = command
        .process_group(0)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let result = (|| {
        if let Some(input) = input {
            // Fixed request fits in a single Linux pipe write.
            child.stdin.take()?.write_all(input).ok()?;
        }
        let mut pipe = child.stdout.take()?;
        let fd = pipe.as_raw_fd();
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return None;
        }
        let mut bytes = Vec::new();
        let mut eof = false;
        let mut buf = [0u8; 8192];
        loop {
            if cancel.load(Ordering::Acquire) || Instant::now() >= deadline {
                return None;
            }
            if !eof {
                match pipe.read(&mut buf) {
                    Ok(0) => eof = true,
                    Ok(n) => {
                        if n > cap.saturating_sub(bytes.len()) {
                            return None;
                        }
                        bytes.extend_from_slice(&buf[..n]);
                        continue;
                    }
                    Err(e)
                        if e.kind() == io::ErrorKind::WouldBlock
                            || e.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => return None,
                }
            }
            // Observe exit without reaping: keep the group ID reserved until
            // any remaining group members have been terminated. EOF alone
            // does not imply that a descendant has exited.
            if eof {
                let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
                let rc = unsafe {
                    libc::waitid(
                        libc::P_PID,
                        child.id() as libc::id_t,
                        &mut info,
                        libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                    )
                };
                if rc != 0 {
                    if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                        return None;
                    }
                } else if unsafe { info.si_pid() } != 0 {
                    unsafe {
                        libc::kill(-(child.id() as i32), libc::SIGKILL);
                    }
                    return child.wait().ok().map(|exit| (exit, bytes));
                }
            }
            thread::sleep(Duration::from_millis(10));
        }
    })();
    if result.is_none() {
        // Unreaped leader prevents its ID from being reused.
        unsafe {
            libc::kill(-(child.id() as i32), libc::SIGKILL);
        }
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn service_statuses<const N: usize>(units: [&str; N], cancel: &AtomicBool) -> [String; N] {
    let mut cmd = Command::new("systemctl");
    cmd.arg("--user").arg("is-active").args(units);
    let Some((_exit, bytes)) = bounded_output(&mut cmd, None, 4096, Duration::from_secs(2), cancel)
    else {
        return std::array::from_fn(|_| "unavailable".into());
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut lines = text.lines();
    std::array::from_fn(|_| match lines.next().map(str::trim) {
        Some(w @ ("active" | "inactive" | "failed" | "activating" | "deactivating")) => {
            w.to_owned()
        }
        _ => "unknown".into(),
    })
}

fn is_executable_file(path: &Path) -> bool {
    path.is_file()
        && std::fs::metadata(path)
            .map(|m| m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
}

fn resolve_mcp_binary() -> Option<PathBuf> {
    if let Ok(explicit) = env::var("YESKO_MCP_BIN") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            return is_executable_file(&p).then_some(p);
        }
    }
    let mut candidates = Vec::new();
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("yesko-mcp"));
        }
    }
    if let Ok(home) = env::var("HOME") {
        candidates.push(PathBuf::from(home).join(".local/bin/yesko-mcp"));
    }
    candidates.push(PathBuf::from("/usr/local/bin/yesko-mcp"));
    if let Ok(path_var) = env::var("PATH") {
        for dir in env::split_paths(&path_var) {
            candidates.push(dir.join("yesko-mcp"));
        }
    }
    candidates.into_iter().find(|p| is_executable_file(p))
}

fn active_root() -> String {
    if let Ok(root) = env::var("YESKO_MCP_ROOT") {
        let trimmed = root.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    env::current_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| ".".into())
}

fn probe_mcp_handshake(binary: &Path, root: &str, cancel: &AtomicBool) -> (bool, bool) {
    let root_path = Path::new(root);
    if !root_path.is_dir() {
        return (false, false);
    }
    let packet = concat!(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-03-26\",\"clientInfo\":{\"name\":\"yesko-status\",\"version\":\"0.3.0\"},\"capabilities\":{}}}\n",
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\",\"params\":{}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"machine_status\",\"arguments\":{}}}\n"
    );
    let mut cmd = Command::new(binary);
    cmd.args(["--root", root]);
    let Some((exit, stdout_bytes)) = bounded_output(
        &mut cmd,
        Some(packet.as_bytes()),
        1 << 20,
        Duration::from_secs(5),
        cancel,
    ) else {
        return (false, false);
    };
    if !exit.success() {
        return (false, false);
    }

    // A response exists only if it matches our request ids AND the expected
    // read-only Yesko MCP contract. Arbitrary text is not a successful probe.
    let mut initialized = false;
    let mut tools_valid = false;
    let mut machine_valid = false;
    for line in String::from_utf8_lossy(&stdout_bytes).lines() {
        let Ok(msg) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if msg["jsonrpc"] != "2.0" || msg.get("error").is_some() {
            continue;
        }
        match msg.get("id").and_then(Value::as_u64) {
            Some(1) => {
                initialized = msg["result"]["protocolVersion"] == "2025-03-26"
                    && msg["result"]["serverInfo"]["name"] == "Universal Developer"
                    && msg["result"]["capabilities"]["tools"].is_object();
            }
            Some(2) => {
                const EXPECTED: [&str; 4] =
                    ["codex_usage", "list_files", "machine_status", "read_file"];
                if let Some(tools) = msg["result"]["tools"].as_array() {
                    let mut names = tools
                        .iter()
                        .filter(|t| {
                            t["name"].is_string()
                                && t["inputSchema"]["type"] == "object"
                                && t["annotations"]["readOnlyHint"] == true
                        })
                        .filter_map(|t| t["name"].as_str())
                        .collect::<Vec<_>>();
                    names.sort_unstable();
                    tools_valid = tools.len() == EXPECTED.len() && names == EXPECTED;
                }
            }
            Some(3) => {
                if msg["result"]["isError"] == true {
                    continue;
                }
                machine_valid = msg["result"]["content"]
                    .as_array()
                    .and_then(|content| content.first())
                    .and_then(|part| part["text"].as_str())
                    .and_then(|text| serde_json::from_str::<Value>(text).ok())
                    .is_some_and(|payload| {
                        payload["configuredRoot"] == root
                            && payload["hostname"].as_str().is_some_and(|s| !s.is_empty())
                            && payload["platform"].as_str().is_some_and(|s| !s.is_empty())
                            && payload["release"].as_str().is_some_and(|s| !s.is_empty())
                            && payload["uptimeSeconds"].is_number()
                            && payload["totalMemoryBytes"].is_number()
                            && payload["freeMemoryBytes"].is_number()
                    });
            }
            _ => {}
        }
    }
    (
        initialized && tools_valid,
        initialized && tools_valid && machine_valid,
    )
}

#[derive(Clone, Debug)]
pub struct Status {
    pub omnimcp: String,
    pub ud_remote: String,
    pub ud_tunnel: String,
    pub active_root: String,
    pub mcp_binary_found: bool,
    pub mcp_binary_path: Option<String>,
    pub mcp_connected: bool,
    pub verified_by_test_call: bool,
    /// False when only service state was collected; MCP fields are then unknown, not failed.
    pub probed: bool,
}

impl Status {
    fn pending() -> Self {
        Self {
            omnimcp: "unknown".into(),
            ud_remote: "unknown".into(),
            ud_tunnel: "unknown".into(),
            active_root: "unknown".into(),
            mcp_binary_found: false,
            mcp_binary_path: None,
            mcp_connected: false,
            verified_by_test_call: false,
            probed: false,
        }
    }
    /// Full check including a bounded live MCP handshake and test call.
    pub fn probe() -> Self {
        Self::collect(true, &AtomicBool::new(false))
    }
    /// Service state and binary lookup only; never starts the MCP binary.
    pub fn probe_light() -> Self {
        Self::collect(false, &AtomicBool::new(false))
    }
    fn collect(deep: bool, cancel: &AtomicBool) -> Self {
        let root = active_root();
        let binary = resolve_mcp_binary();
        // The handshake and the systemctl query are independent: run them concurrently.
        let ((mcp_connected, verified_by_test_call), [omnimcp, ud_remote, ud_tunnel]) =
            std::thread::scope(|scope| {
                let probe = match (&binary, deep) {
                    (Some(bin), true) => {
                        Some(scope.spawn(|| probe_mcp_handshake(bin, &root, cancel)))
                    }
                    _ => None,
                };
                let services = service_statuses([OMNI, UD_REMOTE, UD_TUNNEL], cancel);
                let handshake = probe
                    .map(|h| h.join().unwrap_or((false, false)))
                    .unwrap_or((false, false));
                (handshake, services)
            });
        Self {
            omnimcp,
            ud_remote,
            ud_tunnel,
            active_root: root,
            mcp_binary_found: binary.is_some(),
            mcp_binary_path: binary.map(|p| p.to_string_lossy().into_owned()),
            mcp_connected,
            verified_by_test_call,
            probed: deep,
        }
    }
    pub fn json(&self) -> Value {
        json!({
            "product": "Yesko",
            "runtime": "Rust",
            "mcp": {
                "entrypoint": "Yesko mcp",
                "mode": "read-only preview",
                "production_deployed": false,
                "binary_found": self.mcp_binary_found,
                "binary_path": self.mcp_binary_path,
                "active_root": self.active_root,
                "probed": self.probed,
                "mcp_connected": if self.probed { json!(self.mcp_connected) } else { Value::Null },
                "verified_by_test_call": if self.probed { json!(self.verified_by_test_call) } else { Value::Null },
                "ready": if self.probed { json!(self.mcp_binary_found && self.mcp_connected && self.verified_by_test_call) } else { Value::Null }
            },
            "omnimcp": { "unit": OMNI, "service_state": self.omnimcp },
            "ud": {
                "remote": { "unit": UD_REMOTE, "service_state": self.ud_remote },
                "tunnel": { "unit": UD_TUNNEL, "service_state": self.ud_tunnel },
                "connection_verified": false
            },
            "note": "Service activity does not prove a live client MCP or cloud connection."
        })
    }
    pub fn text(&self) -> String {
        format!(
            "Yesko | Rust MCP + OmniMCP + UD\n\
             Rust MCP   : binary={} connected={} verified={} (root: {})\n\
             OmniMCP    : {} [{}]\n\
             UD remote  : {} [{}]\n\
             UD tunnel  : {} [{}]\n\
             Note       : Service state, MCP handshake, and test call are tracked separately.\n",
            self.mcp_binary_found,
            if self.probed {
                self.mcp_connected.to_string()
            } else {
                "not probed".to_string()
            },
            if self.probed {
                self.verified_by_test_call.to_string()
            } else {
                "not probed".to_string()
            },
            self.active_root,
            self.omnimcp,
            OMNI,
            self.ud_remote,
            UD_REMOTE,
            self.ud_tunnel,
            UD_TUNNEL
        )
    }
}

#[derive(Clone, Copy)]
enum Page {
    Home,
    Rust,
    Omni,
    Ud,
    Help,
}

fn body_lines(page: Page, s: &Status) -> Vec<String> {
    let mut lines = vec![
        " YESKO   |   RUST / OMNIMCP / UNIVERSAL DEVELOPER ".into(),
        " ------------------------------------------------- ".into(),
    ];
    let observed = |value: bool| {
        if !s.probed {
            "unknown"
        } else if value {
            "true"
        } else {
            "false"
        }
    };
    match page {
        Page::Home => {
            lines.extend([
                format!(
                    "  [1] Rust MCP      bin:{} mcp:{} test:{}",
                    observed(s.mcp_binary_found),
                    observed(s.mcp_connected),
                    observed(s.verified_by_test_call)
                ),
                format!("  [2] OmniMCP       service: {}", s.omnimcp),
                format!(
                    "  [3] Universal Dev remote: {}  tunnel: {}",
                    s.ud_remote, s.ud_tunnel
                ),
                format!("  Root: {}", s.active_root),
                String::from("  Service state is separate from MCP handshake & test call."),
            ]);
        }
        Page::Rust => {
            lines.extend([
                format!(
                    " RUST MCP  |  bin:{} mcp:{} test:{}",
                    observed(s.mcp_binary_found),
                    observed(s.mcp_connected),
                    observed(s.verified_by_test_call)
                ),
                format!(" Root: {}", s.active_root),
                String::from(" Command: Yesko mcp --root /absolute/directory"),
                String::from(" Tools: machine_status, list_files, read_file, codex_usage"),
                String::from(" Mode: READ ONLY, no execute/write/delegate"),
            ]);
        }
        Page::Omni => {
            lines.extend([
                format!(" OMNIMCP SERVICE  |  {}", s.omnimcp),
                format!(" Unit: {OMNI}"),
                String::from(" Legacy worker remains in its existing runtime."),
                String::from(" Rust migration has NOT replaced this process."),
            ]);
        }
        Page::Ud => {
            lines.extend([
                format!(" UD REMOTE SERVICE  |  {}", s.ud_remote),
                format!(" Unit: {UD_REMOTE}"),
                format!(" UD PERSONAL TUNNEL |  {}", s.ud_tunnel),
                format!(" Unit: {UD_TUNNEL}"),
                String::from(" Cloud MCP connection not tested by this dashboard."),
            ]);
        }
        Page::Help => {
            lines.extend([
                String::from("  1 Rust  2 Omni  3 UD  0 Home  r Refresh  ? Help  q Exit"),
                String::from("  Yesko status --json    machine-readable status"),
                String::from("  Yesko mcp --root DIR   Rust MCP stdio entrypoint"),
            ]);
        }
    };
    lines
}

fn footer_line(width: usize) -> &'static str {
    if width >= 66 {
        " 1 Rust | 2 OmniMCP | 3 UD | 0 Home | r Refresh | ? Help | q Exit"
    } else {
        "1:Rust 2:Omni 3:UD r:Ref ?:Help q:Quit"
    }
}

fn render_frame(
    page: Page,
    status: &Status,
    width: usize,
    height: usize,
    freshness: &str,
) -> String {
    let mut buffer = String::from("\x1b[H\x1b[2J");
    let body_cap = height.saturating_sub(1);
    let mut rows = body_lines(page, status);
    rows[1] = format!("  {freshness}");
    let mut emitted = 0usize;
    for row in rows.into_iter().take(body_cap) {
        let clean: String = row
            .chars()
            .take(width.saturating_sub(1))
            .map(|c| {
                if c.is_ascii_graphic() || c == ' ' {
                    c
                } else {
                    ' '
                }
            })
            .collect();
        buffer.push_str(&clean);
        buffer.push_str("\r\n");
        emitted += 1;
    }
    while emitted < body_cap {
        buffer.push_str("\r\n");
        emitted += 1;
    }
    let footer: String = footer_line(width)
        .chars()
        .take(width.saturating_sub(1))
        .collect();
    buffer.push_str(&footer);
    buffer
}

fn draw(page: Page, status: &Status, freshness: &str) -> io::Result<()> {
    let mut size: libc::winsize = unsafe { std::mem::zeroed() };
    let width = if unsafe { libc::ioctl(1, libc::TIOCGWINSZ, &mut size) } == 0 {
        usize::from(size.ws_col).max(30)
    } else {
        80
    };
    let height = if size.ws_row > 0 {
        usize::from(size.ws_row).max(4)
    } else {
        24
    };
    let frame = render_frame(page, status, width, height, freshness);
    io::stdout().write_all(frame.as_bytes())?;
    io::stdout().flush()
}

struct TerminalGuard(libc::termios);
impl TerminalGuard {
    fn enter() -> io::Result<Self> {
        let fd = io::stdin().as_raw_fd();
        let mut original: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(fd, &mut original) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut raw = original;
        unsafe { libc::cfmakeraw(&mut raw) };
        if unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &raw) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // Alternate screen avoids overwriting the user's terminal scrollback.
        if let Err(err) = io::stdout().write_all(b"\x1b[?1049h\x1b[?25l") {
            unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &original) };
            return Err(err);
        }
        Ok(Self(original))
    }
}
impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = io::stdout().write_all(b"\x1b[?25h\x1b[?1049l");
        let _ = io::stdout().flush();
        unsafe { libc::tcsetattr(io::stdin().as_raw_fd(), libc::TCSAFLUSH, &self.0) };
    }
}

// One in-flight generation; repeated refreshes coalesce into that observation.
#[derive(Default)]
struct ProbeWorker {
    cancel: Arc<AtomicBool>,
    task: Option<JoinHandle<Status>>,
}
impl ProbeWorker {
    fn start(&mut self) -> io::Result<bool> {
        if self.task.is_some() {
            return Ok(false);
        }
        let cancel = Arc::clone(&self.cancel);
        self.task = Some(
            thread::Builder::new()
                .name("yesko-status-probe".into())
                .spawn(move || Status::collect(true, &cancel))?,
        );
        Ok(true)
    }
    fn take_finished(&mut self) -> io::Result<Option<Status>> {
        if !self.task.as_ref().is_some_and(|task| task.is_finished()) {
            return Ok(None);
        }
        self.task
            .take()
            .unwrap()
            .join()
            .map(Some)
            .map_err(|_| io::Error::other("status probe worker panicked"))
    }
}
impl Drop for ProbeWorker {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Release);
        if let Some(task) = self.task.take() {
            let _ = task.join();
        }
    }
}

fn freshness(pending: bool, last: Option<Instant>) -> String {
    match (pending, last) {
        (true, None) => "Checking status (not yet observed)".into(),
        (true, Some(t)) => format!(
            "Refreshing; previous observation ({}s old)",
            t.elapsed().as_secs()
        ),
        (false, Some(t)) => format!("Observed {}s ago", t.elapsed().as_secs()),
        (false, None) => "Status not yet observed".into(),
    }
}

pub fn run() -> io::Result<()> {
    if unsafe { libc::isatty(io::stdin().as_raw_fd()) } != 1
        || unsafe { libc::isatty(io::stdout().as_raw_fd()) } != 1
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Yesko dashboard needs a terminal (TTY); use Yesko status for scripts",
        ));
    }
    let _signals = SignalGuard::install()?;
    let _guard = TerminalGuard::enter()?;
    let mut status = Status::pending();
    let mut page = Page::Home;
    let mut last_probe = None;
    draw(page, &status, &freshness(true, last_probe))?;
    let mut worker = ProbeWorker::default();
    worker.start()?;
    loop {
        if STOP_REQUESTED.load(Ordering::Acquire) {
            break;
        }
        if RESIZE_REQUESTED.swap(false, Ordering::AcqRel) {
            draw(page, &status, &freshness(worker.task.is_some(), last_probe))?;
        }
        let mut fd = libc::pollfd {
            fd: 0,
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut fd, 1, 20) };
        if STOP_REQUESTED.load(Ordering::Acquire) {
            break;
        }
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        } else if rc > 0 && fd.revents & libc::POLLIN != 0 {
            let mut ch = [0u8; 1];
            if unsafe { libc::read(0, ch.as_mut_ptr().cast(), 1) } != 1 {
                break;
            }
            page = match ch[0] {
                b'q' | 3 => break,
                b'0' => Page::Home,
                b'1' => Page::Rust,
                b'2' => Page::Omni,
                b'3' => Page::Ud,
                b'?' | b'h' => Page::Help,
                b'r' => {
                    worker.start()?;
                    page
                }
                _ => page,
            };
            draw(page, &status, &freshness(worker.task.is_some(), last_probe))?;
        } else if rc > 0 && (fd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
            break;
        }
        if let Some(result) = worker.take_finished()? {
            status = result;
            last_probe = Some(Instant::now());
            draw(page, &status, &freshness(false, last_probe))?;
        }
        if worker.task.is_none()
            && last_probe.is_some_and(|t| t.elapsed() >= Duration::from_secs(5))
        {
            worker.start()?;
            draw(page, &status, &freshness(true, last_probe))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn render_is_read_only_and_distinguishes_service_from_connection() {
        let s = Status {
            omnimcp: "active".into(),
            ud_remote: "inactive".into(),
            ud_tunnel: "failed".into(),
            active_root: "/tmp/root".into(),
            mcp_binary_found: true,
            mcp_binary_path: Some("/usr/local/bin/yesko-mcp".into()),
            mcp_connected: true,
            verified_by_test_call: true,
            probed: true,
        };
        let home = body_lines(Page::Home, &s).join("\n");
        assert!(home.contains("OmniMCP") && home.contains("Universal Dev"));
        let ud = body_lines(Page::Ud, &s).join("\n");
        assert!(ud.contains("Cloud MCP connection not tested"));
        let result = s.json();
        assert_eq!(result["ud"]["connection_verified"], false);
        assert_eq!(result["mcp"]["production_deployed"], false);
        assert_eq!(result["mcp"]["mcp_connected"], true);
        assert_eq!(result["mcp"]["verified_by_test_call"], true);
    }

    #[test]
    fn light_status_reports_unprobed_mcp_as_null_not_failed() {
        let s = Status {
            omnimcp: "active".into(),
            ud_remote: "active".into(),
            ud_tunnel: "active".into(),
            active_root: "/tmp".into(),
            mcp_binary_found: true,
            mcp_binary_path: Some("/usr/local/bin/yesko-mcp".into()),
            mcp_connected: false,
            verified_by_test_call: false,
            probed: false,
        };
        let mcp = &s.json()["mcp"];
        assert_eq!(mcp["probed"], false);
        assert!(mcp["mcp_connected"].is_null());
        assert!(mcp["verified_by_test_call"].is_null());
        assert!(mcp["ready"].is_null());
        assert!(s.text().contains("not probed"));
    }

    #[test]
    fn compact_44x8_terminal_keeps_keybinding_hints_visible() {
        let s = Status {
            omnimcp: "active".into(),
            ud_remote: "active".into(),
            ud_tunnel: "active".into(),
            active_root: "/tmp".into(),
            mcp_binary_found: false,
            mcp_binary_path: None,
            mcp_connected: false,
            verified_by_test_call: false,
            probed: true,
        };
        let frame = render_frame(Page::Home, &s, 44, 8, "Observed");
        let last_line = frame.lines().last().unwrap();
        assert!(
            last_line.contains("q:Quit") && last_line.contains("?:Help"),
            "got: {last_line}"
        );
        assert!(last_line.len() < 44);
    }
}
