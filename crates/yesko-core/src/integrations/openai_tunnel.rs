//! First-party tunnel lifecycle adapter. The external tunnel protocol is not implemented here.
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs::{self, File},
    io,
    net::SocketAddr,
    path::Path,
    process::Command,
    time::Duration,
};

pub const TUNNEL_UNIT: &str = "yesko-personal-tunnel.service";
pub const REMOTE_UNIT: &str = "yesko-web.service";
const KEY_FILE: &str = "YESKO_TUNNEL_API_KEY_FILE";
const LEGACY_KEY_FILE: &str = "UD_TUNNEL_API_KEY_FILE";

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

/// Parse literal KEY=VALUE assignments, not executable Bash. Unsupported syntax fails closed.
/// Merge over inherited settings in the caller; this function never changes process environment.
pub fn parse_settings(input: &str) -> io::Result<BTreeMap<String, String>> {
    let mut result = BTreeMap::new();
    for line in input.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let (key, raw) = line
            .split_once('=')
            .ok_or_else(|| invalid("invalid settings assignment"))?;
        let mut chars = key.chars();
        if !matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
            || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return Err(invalid("invalid settings key"));
        }
        let value = if let Some(value) = raw.strip_prefix('\'') {
            let value = value
                .strip_suffix('\'')
                .ok_or_else(|| invalid("unsupported settings quoting"))?;
            if value.contains('\'') {
                return Err(invalid("unsupported settings quoting"));
            }
            value
        } else if let Some(value) = raw.strip_prefix('"') {
            let value = value
                .strip_suffix('"')
                .ok_or_else(|| invalid("unsupported settings quoting"))?;
            if value.chars().any(|c| matches!(c, '$' | '`' | '"' | '\\')) {
                return Err(invalid("unsupported settings expansion"));
            }
            value
        } else {
            if raw.chars().any(|c| {
                c.is_whitespace()
                    || matches!(
                        c,
                        '$' | '`'
                            | '\\'
                            | '\''
                            | '"'
                            | ';'
                            | '&'
                            | '|'
                            | '<'
                            | '>'
                            | '('
                            | ')'
                            | '*'
                            | '?'
                            | '['
                            | ']'
                            | '~'
                            | '#'
                    )
            }) {
                return Err(invalid("unsupported settings syntax"));
            }
            raw
        };
        if value.contains('\0') {
            return Err(invalid("invalid settings value"));
        }
        result.insert(key.to_owned(), value.to_owned());
    }
    Ok(result)
}

fn port(value: &str, minimum: u16) -> Option<u16> {
    if value.is_empty() || value.starts_with('0') || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse::<u16>().ok().filter(|p| *p >= minimum)
}

fn web_target(addr: SocketAddr) -> io::Result<String> {
    if !addr.ip().is_loopback() || addr.port() == 0 {
        return Err(invalid("tunnel origin must be a fixed loopback listener"));
    }
    Ok(format!("http://{addr}/mcp"))
}

/// Render an official client profile with only an HTTP main channel. The
/// independently validated HTTPS origin is trusted for OAuth discovery only,
/// not as a token-forwarding, callout, or additional MCP target. Never reads
/// credentials or serializes the workspace configuration.
pub fn web_tunnel_profile(addr: SocketAddr, oauth_origin: &str) -> io::Result<String> {
    let target = web_target(addr)?;
    let parsed =
        url::Url::parse(oauth_origin).map_err(|_| invalid("invalid OAuth discovery origin"))?;
    if parsed.scheme() != "https"
        || parsed.port() == Some(0)
        || oauth_origin.contains('*')
        || parsed.origin().ascii_serialization() != oauth_origin
    {
        return Err(invalid("expected one exact HTTPS OAuth discovery origin"));
    }
    // JSON's double-quoted scalar is valid YAML and cannot inject profile fields.
    let trusted = serde_json::to_string(oauth_origin).map_err(io::Error::other)?;
    Ok(format!(
        "config_version: 1\ncontrol_plane:\n  poll_channels: [main]\n  api_key: env:CONTROL_PLANE_API_KEY\n\
         mcp:\n  server_urls:\n    - channel: main\n      url: '{target}'\n  oauth_discovery: auto\n\
         \x20 oauth_trusted_origins:\n    - {trusted}\n\
         health:\n  listen_addr: '127.0.0.1:0'\nadmin_ui:\n  enabled: false\n"
    ))
}

/// Intentionally not Debug: the settings can contain an inline credential.
pub struct Config {
    dashboard_port: u16,
    health_addr: String,
    tunnel_id: String,
    key_file: Option<String>,
    inline_key: Option<String>,
}

impl Config {
    pub fn from_settings(settings: &BTreeMap<String, String>) -> io::Result<Self> {
        let value = |key: &str| {
            settings
                .get(key)
                .map(String::as_str)
                .filter(|v| !v.is_empty())
        };
        let dashboard_port = port(value("DASHBOARD_PORT").unwrap_or("18789"), 1024)
            .ok_or_else(|| invalid("DASHBOARD_PORT must be between 1024 and 65535"))?;
        let health_addr = value("HEALTH_LISTEN_ADDR").unwrap_or("127.0.0.1:18080");
        if health_addr
            .strip_prefix("127.0.0.1:")
            .and_then(|v| port(v, 1))
            .is_none()
        {
            return Err(invalid(
                "HEALTH_LISTEN_ADDR must be IPv4 loopback with a port from 1 to 65535",
            ));
        }
        let tunnel_id = value("CONTROL_PLANE_TUNNEL_ID")
            .ok_or_else(|| invalid("local tunnel ID unavailable"))?;
        let key_file = value(KEY_FILE).or_else(|| value(LEGACY_KEY_FILE));
        let inline_key = value("CONTROL_PLANE_API_KEY");
        if [Some(tunnel_id), key_file, inline_key]
            .into_iter()
            .flatten()
            .any(|v| v.contains('\0'))
        {
            return Err(invalid("invalid tunnel setting"));
        }
        Ok(Self {
            dashboard_port,
            health_addr: health_addr.to_owned(),
            tunnel_id: tunnel_id.to_owned(),
            key_file: key_file.map(str::to_owned),
            inline_key: inline_key.map(str::to_owned),
        })
    }

    pub fn dashboard_port(&self) -> u16 {
        self.dashboard_port
    }
    pub fn health_addr(&self) -> &str {
        &self.health_addr
    }

    pub fn client_args(&self) -> Vec<OsString> {
        let mut args = [
            "run",
            "--control-plane.tunnel-id",
            self.tunnel_id.as_str(),
            "--health.listen-addr",
            self.health_addr.as_str(),
        ]
        .into_iter()
        .map(OsString::from)
        .collect::<Vec<_>>();
        if let Some(path) = &self.key_file {
            args.push(OsString::from("--control-plane.api-key"));
            args.push(OsString::from(format!("file:{path}")));
        }
        args
    }

    /// Caller supplies the trusted Rust MCP command string understood by the external runtime.
    /// Never log the resulting Command (its environment may contain an inline key).
    pub fn start_command(&self, mcp_dir: &Path, rust_mcp_command: &str) -> io::Result<Command> {
        if !mcp_dir.is_absolute()
            || rust_mcp_command.trim().is_empty()
            || rust_mcp_command.contains('\0')
        {
            return Err(invalid(
                "absolute MCP directory and trusted Rust MCP command required",
            ));
        }
        let root = mcp_dir
            .parent()
            .ok_or_else(|| invalid("project directory unavailable"))?;
        let mut command =
            self.runtime_command(&mcp_dir.join("bin/tunnel-client-runtime"), root, false)?;
        command.env("MCP_COMMAND", rust_mcp_command);
        Ok(command)
    }

    /// Compatibility default for the built-in Web listener.
    pub fn start_web_command(
        &self,
        tunnel_client: &Path,
        project_dir: &Path,
    ) -> io::Result<Command> {
        self.start_web_command_at(
            tunnel_client,
            project_dir,
            SocketAddr::from(([127, 0, 0, 1], 18790)),
        )
    }

    /// Prepare a foreground official client using the already-running HTTP
    /// Web listener. No donor process, inherited profile, or static Web
    /// authorization header can become part of this command.
    pub fn start_web_command_at(
        &self,
        tunnel_client: &Path,
        project_dir: &Path,
        addr: SocketAddr,
    ) -> io::Result<Command> {
        if !tunnel_client.is_absolute() || !project_dir.is_absolute() {
            return Err(invalid("absolute tunnel-client and project paths required"));
        }
        let target = web_target(addr)?;
        let mut command = self.runtime_command(tunnel_client, project_dir, true)?;
        command
            .args([
                "--mcp.server-url",
                &target,
                "--control-plane.poll-channel=main",
                "--log.http-raw-unsafe=false",
            ])
            .env("MCP_SERVER_URL", &target)
            .env_remove(LEGACY_KEY_FILE);
        Ok(command)
    }

    fn runtime_command(&self, executable: &Path, root: &Path, clean: bool) -> io::Result<Command> {
        if let Some(path) = &self.key_file {
            // Resolve relative credential paths from the runtime's working directory.
            let path = root.join(path);
            let readable = fs::metadata(&path).map(|m| m.is_file()).unwrap_or(false)
                && File::open(path).is_ok();
            if !readable {
                return Err(invalid("local tunnel credential file is unreadable"));
            }
        } else if self.inline_key.is_none() {
            return Err(invalid(
                "set CONTROL_PLANE_API_KEY or YESKO_TUNNEL_API_KEY_FILE",
            ));
        }
        let mut command = Command::new(executable);
        if clean {
            command.env_clear();
        }
        command
            .current_dir(root)
            .args(self.client_args())
            .env("CONTROL_PLANE_TUNNEL_ID", &self.tunnel_id)
            .env("DASHBOARD_PORT", self.dashboard_port.to_string())
            .env("HEALTH_LISTEN_ADDR", &self.health_addr)
            .env_remove("NODE_ENV")
            .env_remove("YESKO_TEST_ROOT")
            .env_remove("UD_TEST_ROOT");
        if let Some(path) = &self.key_file {
            command
                .env(KEY_FILE, path)
                .env(LEGACY_KEY_FILE, path)
                .env_remove("CONTROL_PLANE_API_KEY");
        } else if let Some(key) = &self.inline_key {
            command
                .env("CONTROL_PLANE_API_KEY", key)
                .env_remove(KEY_FILE)
                .env_remove(LEGACY_KEY_FILE);
        }
        Ok(command)
    }
}

/// Exact executable and argument boundaries; no substring or shell-flattened matching.
pub fn matches_process(client: &Path, config: &Config, argv: &[OsString]) -> bool {
    argv.first().map(|v| v.as_os_str()) == Some(client.as_os_str())
        && argv.get(1..) == Some(config.client_args().as_slice())
}

/// Build the systemd stop sequence only after the caller verifies same-file project ownership
/// and that the corresponding user service is loaded. The remote unit failure is a warning;
/// the tunnel unit failure is fatal, matching the shell reference.
pub fn service_stop_commands(
    project_owns_loaded_unit: bool,
    remote_loaded: bool,
) -> Vec<(Command, bool)> {
    if !project_owns_loaded_unit {
        return Vec::new();
    }
    let mut commands = Vec::new();
    if remote_loaded {
        let mut command = Command::new("systemctl");
        command.args(["--user", "stop", REMOTE_UNIT]);
        commands.push((command, false));
    }
    let mut command = Command::new("systemctl");
    command.args(["--user", "stop", TUNNEL_UNIT]);
    commands.push((command, true));
    commands
}

pub struct Process<H> {
    pub handle: H,
    pub argv: Vec<OsString>,
}

/// Platform integration must use stable process handles (e.g. Linux pidfds), not recycled PIDs.
/// `processes` must bind the observed argv to the handle before returning it.
pub trait StopBackend {
    type Handle;
    fn processes(&mut self) -> io::Result<Vec<Process<Self::Handle>>>;
    fn terminate(&mut self, handle: &Self::Handle) -> io::Result<()>;
    fn alive(&mut self, handle: &Self::Handle) -> io::Result<bool>;
    fn wait(&mut self, delay: Duration);
}

#[derive(Debug, PartialEq, Eq)]
pub enum StopOutcome {
    AlreadyStopped,
    Stopped,
    StillStopping(usize),
}

/// Scoped graceful termination with the reference's 40 x 250ms polling budget.
pub fn stop_matching<B: StopBackend>(
    backend: &mut B,
    client: &Path,
    config: &Config,
) -> io::Result<StopOutcome> {
    let mut handles = backend
        .processes()?
        .into_iter()
        .filter(|p| matches_process(client, config, &p.argv))
        .map(|p| p.handle)
        .collect::<Vec<_>>();
    if handles.is_empty() {
        return Ok(StopOutcome::AlreadyStopped);
    }
    for handle in &handles {
        if backend.alive(handle)? {
            backend.terminate(handle)?;
        }
    }
    for step in 0..=40 {
        let mut live = Vec::new();
        for handle in handles {
            if backend.alive(&handle)? {
                live.push(handle);
            }
        }
        handles = live;
        if handles.is_empty() {
            return Ok(StopOutcome::Stopped);
        }
        if step < 40 {
            backend.wait(Duration::from_millis(250));
        }
    }
    Ok(StopOutcome::StillStopping(handles.len()))
}
