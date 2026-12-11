//! Browser gateway adapter. The configured subprocess must own its automation profile.
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq)]
pub struct Fault {
    pub code: &'static str,
    pub message: String,
    pub result: Option<Value>,
}
impl Fault {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            result: None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ToolMetadata {
    pub name: &'static str,
    pub readonly: bool,
    pub idempotent: bool,
    pub resource: &'static str,
    pub verification: &'static str,
}
const fn metadata(name: &'static str, readonly: bool) -> ToolMetadata {
    ToolMetadata {
        name,
        readonly,
        idempotent: readonly,
        resource: "browser-session",
        verification:
            "Backend accessibility snapshot or navigation result; verify expected page state.",
    }
}
pub const TOOLS: [ToolMetadata; 6] = [
    metadata("browser.tabs", true),
    metadata("browser.snapshot", true),
    metadata("browser.navigate", false),
    metadata("browser.click", false),
    metadata("browser.fill", false),
    metadata("browser.tab", false),
];

pub trait BrowserBackend {
    fn call(&mut self, tool: &str, args: Value) -> Result<Value, Fault>;
    fn close(&mut self);
}

/// Hold one gateway-owned mutex over `invoke`, not separate backend calls.
/// This keeps tab selection and mutation indivisible within this adapter.
pub struct Browser<B: BrowserBackend> {
    backend: B,
}
impl<B: BrowserBackend> Browser<B> {
    pub fn with_backend(backend: B) -> Self {
        Self { backend }
    }
    pub fn backend(&self) -> &B {
        &self.backend
    }
    pub fn close(&mut self) {
        self.backend.close();
    }
    pub fn invoke(&mut self, action: &str, params: Value) -> Result<Value, Fault> {
        if !params.is_object() {
            return Err(invalid("parameters must be an object"));
        }
        match action {
            "browser.tabs" => self.backend.call("browser_tabs", json!({"action":"list"})),
            "browser.snapshot" => self.backend.call("browser_snapshot", json!({})),
            "browser.tab" => {
                let op = string(&params, "operation")?;
                if !matches!(op, "new" | "close" | "select") {
                    return Err(invalid("operation must be new, close or select"));
                }
                let tab = if params.get("tab").is_some() {
                    tab_index(&params)?
                } else {
                    0
                };
                self.backend
                    .call("browser_tabs", json!({"action":op,"index":tab}))
            }
            "browser.navigate" | "browser.click" | "browser.fill" => {
                let tab = tab_index(&params)?;
                let (tool, args) = match action {
                    "browser.navigate" => {
                        ("browser_navigate", json!({"url":string(&params,"url")?}))
                    }
                    "browser.click" => (
                        "browser_click",
                        json!({"ref":string(&params,"ref")?,"element":string(&params,"element")?}),
                    ),
                    _ => {
                        let submit = match params.get("submit") {
                            None => false,
                            Some(v) => v
                                .as_bool()
                                .ok_or_else(|| invalid("submit must be a boolean"))?,
                        };
                        (
                            "browser_type",
                            json!({"ref":string(&params,"ref")?,"element":string(&params,"element")?,"text":string(&params,"text")?,"submit":submit}),
                        )
                    }
                };
                let selected = self
                    .backend
                    .call("browser_tabs", json!({"action":"select","index":tab}))?;
                if selected.get("status").and_then(Value::as_str) != Some("ok") {
                    let mut f =
                        Fault::new("stale_reference", "Tab selection failed; list tabs again.");
                    f.result = Some(selected);
                    return Err(f);
                }
                self.backend.call(tool, args)
            }
            _ => Err(Fault::new("unsupported", "Unknown browser action.")),
        }
    }
}
impl<B: BrowserBackend> Drop for Browser<B> {
    fn drop(&mut self) {
        self.backend.close();
    }
}
fn invalid(message: &str) -> Fault {
    Fault::new("invalid_params", message)
}
fn string<'a>(p: &'a Value, key: &str) -> Result<&'a str, Fault> {
    p.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| Fault::new("invalid_params", format!("{key} must be a string")))
}
fn tab_index(p: &Value) -> Result<u64, Fault> {
    p.get("tab")
        .and_then(Value::as_u64)
        .ok_or_else(|| invalid("tab must be a nonnegative index from browser.tabs."))
}
pub fn adapt_arguments(schema: &Value, mut args: Value) -> Value {
    if let (Some(props), Some(obj)) = (
        schema.get("properties").and_then(Value::as_object),
        args.as_object_mut(),
    ) {
        if props.contains_key("target") && !props.contains_key("ref") {
            if let Some(value) = obj.remove("ref") {
                obj.insert("target".to_owned(), value);
            }
        }
    }
    args
}

fn executable(p: &Path) -> bool {
    if !p.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        p.metadata()
            .map(|m| m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        true
    }
}
fn locate(command: &str) -> Option<PathBuf> {
    let p = Path::new(command);
    if command.contains('/') || command.contains('\\') || p.is_absolute() {
        return executable(p).then(|| p.to_owned());
    }
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|p| p.join(command))
            .find(|p| executable(p))
    })
}
/// The host supplies already-parsed argv; never interpolate arguments into a shell.
/// It must authorize a dedicated automation profile, not a personal browser session.
pub fn availability(argv: &[String]) -> Value {
    if argv.first().and_then(|p| locate(p)).is_none() {
        return json!({"status":"missing_dependency","dependencies":["playwright-mcp"],"reason":"Configure browser.command or OMNIMCP_BROWSER_COMMAND as argv."});
    }
    // A launcher can forward arguments after `--` to another executable.
    // Attachment options are therefore rejected throughout the configured argv.
    if argv.iter().skip(1).any(|arg| {
        arg == "--extension"
            || arg.starts_with("--extension=")
            || arg == "--cdp-endpoint"
            || arg.starts_with("--cdp-endpoint=")
    }) {
        return json!({"status":"unsupported","reason":"Implicit or remote browser attachment is not permitted by this adapter."});
    }
    let mut browser = None;
    for (i, arg) in argv.iter().enumerate().skip(1) {
        if arg == "--" {
            break;
        }
        if let Some(path) = arg.strip_prefix("--executable-path=") {
            browser = Some(path);
        } else if arg == "--executable-path" {
            browser = Some(argv.get(i + 1).map(String::as_str).unwrap_or(""));
        }
    }
    if let Some(path) = browser {
        if path.is_empty() || path.starts_with("--") {
            return json!({"status":"unsupported","reason":"--executable-path needs a path."});
        }
        if !executable(Path::new(path)) {
            return json!({"status":"missing_dependency","dependencies":[path],"reason":"The configured browser executable is missing or not executable."});
        }
    }
    json!({"status":"available"})
}

const MAX_LINE: usize = 16 * 1024 * 1024;
const MAX_SCHEMA_PAGES: usize = 128;
type Wire = Result<Value, &'static str>;
type WriteJob = (Vec<u8>, Sender<Result<(), ()>>);

struct Session {
    child: Child,
    outgoing: Sender<WriteJob>,
    incoming: Receiver<Wire>,
    next_id: u64,
    broken: bool,
    schemas: std::collections::HashMap<String, Value>,
}
impl Session {
    fn spawn(argv: &[String], environment: &BTreeMap<OsString, OsString>) -> Result<Self, Fault> {
        let status = availability(argv);
        if status["status"] != "available" {
            let code = if status["status"] == "unsupported" {
                "unsupported"
            } else {
                "missing_dependency"
            };
            return Err(Fault {
                code,
                message: status["reason"]
                    .as_str()
                    .unwrap_or("Browser configuration unavailable.")
                    .to_owned(),
                result: Some(status),
            });
        }
        // Resolve the executable against the host's trusted configured PATH before
        // clearing the environment. Never fall back to a child PATH lookup.
        let executable = locate(&argv[0]).ok_or_else(|| {
            Fault::new(
                "missing_dependency",
                "Browser backend executable disappeared.",
            )
        })?;
        let executable = std::path::absolute(executable).map_err(|_| {
            Fault::new(
                "backend_error",
                "Browser backend executable path could not be resolved.",
            )
        })?;
        let mut child = Command::new(executable)
            .args(&argv[1..])
            .env_clear()
            .envs(environment)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| Fault::new("backend_error", "Browser backend could not start."))?;
        let Some(mut stdin) = child.stdin.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Fault::new("backend_error", "Missing backend stdin."));
        };
        let Some(stdout) = child.stdout.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Fault::new("backend_error", "Missing backend stdout."));
        };
        let (outgoing, writes) = mpsc::channel::<WriteJob>();
        let (input, incoming) = mpsc::sync_channel::<Wire>(16);
        if thread::Builder::new()
            .name("browser-mcp-write".into())
            .spawn(move || {
                while let Ok((bytes, reply)) = writes.recv() {
                    let result = stdin
                        .write_all(&bytes)
                        .and_then(|_| stdin.flush())
                        .map_err(|_| ());
                    let failed = result.is_err();
                    let _ = reply.send(result);
                    if failed {
                        break;
                    }
                }
            })
            .is_err()
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Fault::new(
                "backend_error",
                "Browser writer could not start.",
            ));
        }
        if thread::Builder::new()
            .name("browser-mcp-read".into())
            .spawn(move || {
                let mut reader = BufReader::new(stdout);
                loop {
                    let mut bytes = Vec::new();
                    match (&mut reader)
                        .take((MAX_LINE + 1) as u64)
                        .read_until(b'\n', &mut bytes)
                    {
                        Ok(0) => {
                            let _ = input.send(Err("Browser backend closed its stream."));
                            break;
                        }
                        Ok(n) if n > MAX_LINE || bytes.last() != Some(&b'\n') => {
                            let _ = input.send(Err(
                                "Browser backend emitted an invalid or oversized frame.",
                            ));
                            break;
                        }
                        Ok(_) => match serde_json::from_slice(&bytes) {
                            Ok(value) => {
                                if input.send(Ok(value)).is_err() {
                                    break;
                                }
                            }
                            Err(_) => {
                                let _ = input.send(Err("Browser backend emitted invalid JSON."));
                                break;
                            }
                        },
                        Err(_) => {
                            let _ = input.send(Err("Browser backend read failed."));
                            break;
                        }
                    }
                }
            })
            .is_err()
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Fault::new(
                "backend_error",
                "Browser reader could not start.",
            ));
        }
        Ok(Self {
            child,
            outgoing,
            incoming,
            next_id: 0,
            broken: false,
            schemas: Default::default(),
        })
    }
    fn fatal(&mut self, code: &'static str, message: &'static str) -> Fault {
        self.broken = true;
        Fault::new(code, message)
    }
    fn timeout(&mut self) -> Fault {
        self.fatal(
            "timeout",
            "Browser backend did not respond; inspect state before retrying.",
        )
    }
    fn send(&mut self, value: Value, deadline: Instant) -> Result<(), Fault> {
        let mut bytes = serde_json::to_vec(&value)
            .map_err(|_| Fault::new("invalid_params", "Cannot encode browser request."))?;
        bytes.push(b'\n');
        if bytes.len() > MAX_LINE {
            return Err(Fault::new(
                "invalid_params",
                "Browser request exceeds frame limit.",
            ));
        }
        // Never enqueue a request whose deadline is already exhausted.
        if Instant::now() >= deadline {
            return Err(self.timeout());
        }
        let (tx, rx) = mpsc::channel();
        if self.outgoing.send((bytes, tx)).is_err() {
            return Err(self.fatal("backend_error", "Browser backend writer stopped."));
        }
        match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(Ok(())) => Ok(()),
            Err(mpsc::RecvTimeoutError::Timeout) => Err(self.timeout()),
            _ => Err(self.fatal("backend_error", "Browser backend write failed.")),
        }
    }
    fn request(&mut self, method: &str, params: Value, deadline: Instant) -> Result<Value, Fault> {
        self.next_id = self
            .next_id
            .checked_add(1)
            .ok_or_else(|| self.fatal("backend_error", "Browser request IDs exhausted."))?;
        let id = self.next_id;
        self.send(
            json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}),
            deadline,
        )?;
        loop {
            if Instant::now() >= deadline {
                return Err(self.timeout());
            }
            let value = match self
                .incoming
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            {
                Ok(Ok(v)) => v,
                Ok(Err(msg)) => return Err(self.fatal("backend_error", msg)),
                Err(mpsc::RecvTimeoutError::Timeout) => return Err(self.timeout()),
                Err(_) => {
                    return Err(self.fatal("backend_error", "Browser backend reader stopped."))
                }
            };
            if value["jsonrpc"] != "2.0" {
                return Err(self.fatal("backend_error", "Invalid JSON-RPC version."));
            }
            if let Some(server_method) = value.get("method").and_then(Value::as_str) {
                if let Some(server_id) = value.get("id") {
                    let response = if server_method == "ping" {
                        json!({"jsonrpc":"2.0","id":server_id,"result":{}})
                    } else {
                        json!({"jsonrpc":"2.0","id":server_id,"error":{"code":-32601,"message":"Method not supported"}})
                    };
                    self.send(response, deadline)?;
                }
                continue;
            }
            if value.get("id").and_then(Value::as_u64) != Some(id) {
                return Err(self.fatal("backend_error", "Unexpected browser response ID."));
            }
            if value.get("error").is_some() {
                return Err(Fault::new(
                    "backend_error",
                    "Browser backend returned an MCP error.",
                ));
            }
            return value
                .get("result")
                .cloned()
                .ok_or_else(|| self.fatal("backend_error", "Missing browser response result."));
        }
    }
    fn initialize(&mut self, deadline: Instant) -> Result<(), Fault> {
        let result = self.request("initialize", json!({"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"yesko-integrations-browser","version":"0.1.0"}}), deadline)?;
        if !matches!(
            result.get("protocolVersion").and_then(Value::as_str),
            Some("2024-11-05" | "2025-03-26" | "2025-06-18" | "2025-11-25")
        ) {
            return Err(Fault::new(
                "unsupported",
                "Unsupported MCP protocol version.",
            ));
        }
        self.send(
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            deadline,
        )?;
        let mut params = json!({});
        let mut seen = std::collections::HashSet::new();
        for _ in 0..MAX_SCHEMA_PAGES {
            let page = self.request("tools/list", params, deadline)?;
            let tools = page
                .get("tools")
                .and_then(Value::as_array)
                .ok_or_else(|| Fault::new("backend_error", "Invalid browser tool list."))?;
            for tool in tools {
                let name = tool
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| Fault::new("backend_error", "Missing browser tool name."))?;
                let schema = tool
                    .get("inputSchema")
                    .filter(|s| s.is_object())
                    .ok_or_else(|| Fault::new("backend_error", "Missing browser tool schema."))?;
                self.schemas.insert(name.to_owned(), schema.clone());
            }
            match page.get("nextCursor") {
                None | Some(Value::Null) => return Ok(()),
                Some(v) => {
                    let cursor = v.as_str().ok_or_else(|| {
                        Fault::new("backend_error", "Invalid browser tool cursor.")
                    })?;
                    if !seen.insert(cursor.to_owned()) {
                        return Err(Fault::new("backend_error", "Repeated browser tool cursor."));
                    }
                    params = json!({"cursor":cursor});
                }
            }
        }
        Err(Fault::new(
            "backend_error",
            "Browser tool pagination limit reached.",
        ))
    }
    fn call_tool(&mut self, tool: &str, args: Value, deadline: Instant) -> Result<Value, Fault> {
        let schema = self
            .schemas
            .get(tool)
            .ok_or_else(|| Fault::new("unsupported", format!("Browser backend lacks {tool}.")))?;
        let arguments = adapt_arguments(schema, args);
        let result = self.request(
            "tools/call",
            json!({"name":tool,"arguments":arguments}),
            deadline,
        )?;
        let content = result
            .get("content")
            .and_then(Value::as_array)
            .ok_or_else(|| Fault::new("backend_error", "Missing browser tool content."))?;
        let is_error = match result.get("isError") {
            None => false,
            Some(v) => v
                .as_bool()
                .ok_or_else(|| Fault::new("backend_error", "Invalid browser tool error flag."))?,
        };
        Ok(json!({"status":if is_error {"failed"} else {"ok"},"content":content}))
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Lazy MCP subprocess transport. No provider is launched until the first call.
pub struct StdioBackend {
    argv: Vec<String>,
    environment: BTreeMap<OsString, OsString>,
    session: Option<Session>,
    timeout: Duration,
}
impl StdioBackend {
    pub fn new(argv: Vec<String>) -> Self {
        // Only PATH is inherited by default, for configured launchers and their
        // helper processes. HOME, tokens and session variables are not copied.
        let mut environment = BTreeMap::new();
        if let Some(path) = std::env::var_os("PATH") {
            environment.insert(OsString::from("PATH"), path);
        }
        Self {
            argv,
            environment,
            session: None,
            timeout: Duration::from_secs(60),
        }
    }
    /// Replace the child environment with explicitly approved configuration.
    /// The caller must provide only non-secret values and dedicated automation
    /// directories, never a copy of the host environment or personal profile.
    /// An already-started session is closed before the policy changes.
    pub fn with_environment(mut self, environment: BTreeMap<OsString, OsString>) -> Self {
        self.close();
        self.environment = environment;
        self
    }
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
    pub fn availability(&self) -> Value {
        availability(&self.argv)
    }
}
impl Browser<StdioBackend> {
    pub fn new(argv: Vec<String>) -> Self {
        Self::with_backend(StdioBackend::new(argv))
    }
    pub fn availability(&self) -> Value {
        self.backend.availability()
    }
}
impl BrowserBackend for StdioBackend {
    fn call(&mut self, tool: &str, args: Value) -> Result<Value, Fault> {
        let deadline = Instant::now()
            .checked_add(self.timeout)
            .ok_or_else(|| invalid("timeout exceeds supported range"))?;
        if Instant::now() >= deadline {
            return Err(Fault::new(
                "timeout",
                "Browser request deadline exhausted before dispatch.",
            ));
        }
        if self.session.is_none() {
            let mut session = Session::spawn(&self.argv, &self.environment)?;
            session.initialize(deadline)?;
            self.session = Some(session);
        }
        let session = self.session.as_mut().expect("session initialized");
        let result = session.call_tool(tool, args, deadline);
        if session.broken {
            self.session = None;
        }
        result
    }
    fn close(&mut self) {
        self.session = None;
    }
}
