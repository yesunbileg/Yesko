use std::os::unix::fs::PermissionsExt;
use std::{collections::BTreeMap, env, fs, io, path::PathBuf};
use toml::Value;

pub const PROFILES: [&str; 3] = ["legacy", "compact", "gateway"];
pub const WORKER_COMMANDS: [&str; 8] = [
    "run",
    "install",
    "status",
    "start",
    "stop",
    "stop-all",
    "auth-reset",
    "prune",
];
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
#[derive(Clone)]
pub struct Config {
    env: BTreeMap<String, String>,
    home: PathBuf,
    uid: u32,
}
impl Config {
    pub fn new(env: BTreeMap<String, String>, home: PathBuf, uid: u32) -> Self {
        Self { env, home, uid }
    }
    pub fn from_process() -> io::Result<Self> {
        let home = env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .ok_or_else(|| invalid("HOME unavailable"))?;
        Ok(Self::new(
            env::vars_os()
                .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
                .collect(),
            home.into(),
            unsafe { libc::getuid() },
        ))
    }
    pub fn apply(&mut self, options: CliOptions) -> Vec<String> {
        self.env.extend(options.overrides);
        options.remaining
    }
    fn env(&self, key: &str) -> Option<&str> {
        self.env
            .get(key)
            .map(String::as_str)
            .filter(|s| !s.is_empty())
    }
    pub fn config_dir(&self) -> PathBuf {
        self.env("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| self.home.join(".config"))
            .join("omnimcp")
    }
    pub fn settings(&self) -> io::Result<toml::Table> {
        match fs::read_to_string(self.config_dir().join("config.toml")) {
            Ok(s) => toml::from_str(&s).map_err(|_| invalid("Invalid OmniMCP config.toml")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(toml::Table::new()),
            Err(e) => Err(e),
        }
    }
    pub fn setting(
        &self,
        env: &str,
        key: &str,
        default: Option<Value>,
        section: &str,
    ) -> io::Result<Option<Value>> {
        if let Some(v) = self.env(env) {
            return Ok(Some(Value::String(v.into())));
        }
        let data = self.settings()?;
        let table = if section.is_empty() {
            &data
        } else {
            match data.get(section) {
                None => return Ok(default),
                Some(v) => v
                    .as_table()
                    .ok_or_else(|| invalid("OmniMCP config section must be a table"))?,
            }
        };
        Ok(table.get(key).cloned().or(default))
    }
    pub fn profile(&self) -> io::Result<String> {
        let v = self.setting(
            "OMNIMCP_PROFILE",
            "profile",
            Some(Value::String("legacy".into())),
            "",
        )?;
        match v {
            Some(Value::String(s)) if PROFILES.contains(&s.as_str()) => Ok(s),
            _ => Err(invalid(
                "OmniMCP profile must be legacy, compact or gateway",
            )),
        }
    }
    fn expand_home(&self, s: &str) -> io::Result<PathBuf> {
        if s == "~" {
            return Ok(self.home.clone());
        }
        if let Some(rest) = s.strip_prefix("~/") {
            return Ok(self.home.join(rest));
        }
        // Match Python expanduser for named users through the system account database.
        if let Some(rest) = s.strip_prefix('~') {
            let (user, suffix) = rest.split_once('/').unwrap_or((rest, ""));
            if let Ok(name) = std::ffi::CString::new(user) {
                let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
                let mut result = std::ptr::null_mut();
                let mut buf = vec![0u8; 16384];
                let rc = unsafe {
                    libc::getpwnam_r(
                        name.as_ptr(),
                        &mut pwd,
                        buf.as_mut_ptr().cast(),
                        buf.len(),
                        &mut result,
                    )
                };
                if rc == 0 && !result.is_null() && !pwd.pw_dir.is_null() {
                    use std::os::unix::ffi::OsStrExt;
                    let home = unsafe { std::ffi::CStr::from_ptr(pwd.pw_dir) }.to_bytes();
                    return Ok(PathBuf::from(std::ffi::OsStr::from_bytes(home)).join(suffix));
                }
            }
        }
        Ok(PathBuf::from(s))
    }
    fn path_setting(&self, env: &str, key: &str, default: PathBuf) -> io::Result<PathBuf> {
        match self.setting(
            env,
            key,
            Some(Value::String(default.to_string_lossy().into_owned())),
            "worker",
        )? {
            Some(Value::String(s)) if !s.trim().is_empty() && !s.contains('\0') => {
                self.expand_home(&s)
            }
            _ => Err(invalid("OmniMCP worker path must be nonempty")),
        }
    }
    pub fn socket_path(&self) -> io::Result<PathBuf> {
        let base = self
            .env("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(format!("/run/user/{}", self.uid)));
        self.path_setting(
            "OMNIMCP_SOCKET",
            "socket",
            base.join("omnimcp-core/worker.sock"),
        )
    }
    pub fn state_dir(&self) -> io::Result<PathBuf> {
        let base = self
            .env("XDG_STATE_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| self.home.join(".local/state"));
        self.path_setting("OMNIMCP_STATE_DIR", "state_dir", base.join("omnimcp"))
    }
    pub fn browser_command(&self) -> io::Result<Option<Vec<String>>> {
        let command = if let Some(s) = self.env("OMNIMCP_BROWSER_COMMAND") {
            serde_json::from_str::<serde_json::Value>(s)
                .map_err(|_| invalid("Invalid browser command JSON"))?
        } else if let Some(v) =
            self.setting("OMNIMCP_BROWSER_COMMAND", "command", None, "browser")?
        {
            serde_json::to_value(v).map_err(|_| invalid("Invalid browser command"))?
        } else {
            match fs::read_to_string(self.config_dir().join("browser.json")) {
                Ok(s) => {
                    let v: serde_json::Value =
                        serde_json::from_str(&s).map_err(|_| invalid("Invalid browser.json"))?;
                    v.get("command")
                        .cloned()
                        .ok_or_else(|| invalid("browser.json must contain command"))?
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    let path = self.env("PATH").unwrap_or("/bin:/usr/bin");
                    for dir in env::split_paths(path) {
                        let p = dir.join("playwright-mcp");
                        if fs::metadata(&p)
                            .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
                        {
                            return Ok(Some(vec![
                                p.to_string_lossy().into_owned(),
                                "--user-data-dir".into(),
                                self.state_dir()?
                                    .join("browser-profile")
                                    .to_string_lossy()
                                    .into_owned(),
                            ]));
                        }
                    }
                    return Ok(None);
                }
                Err(e) => return Err(e),
            }
        };
        let args: Vec<String> = serde_json::from_value(command)
            .map_err(|_| invalid("Browser command must be a non-empty argv list"))?;
        if args.is_empty() || args[0].is_empty() || args.iter().any(|a| a.contains('\0')) {
            return Err(invalid("Browser command must be a non-empty argv list"));
        }
        Ok(Some(args))
    }
    pub fn debug_endpoint(&self) -> io::Result<String> {
        match self.setting(
            "OMNIMCP_BROWSER_DEBUG_ENDPOINT",
            "debug_endpoint",
            Some(Value::String(String::new())),
            "browser",
        )? {
            Some(Value::String(s)) => Ok(s),
            _ => Err(invalid("OmniMCP browser.debug_endpoint must be a URL")),
        }
    }
    pub fn backup_browser_config(&self) -> io::Result<Option<PathBuf>> {
        let source = self.config_dir().join("browser.json");
        let target = source.with_extension("json.bak");
        if !source.is_file() || target.exists() {
            return Ok(None);
        }
        // Do not overwrite an existing backup, even when another process wins the race.
        let bytes = fs::read(source)?;
        if crate::private_paths::publish_private(&target, &bytes)? {
            Ok(Some(target))
        } else {
            Ok(None)
        }
    }
}
#[derive(Debug, Default)]
pub struct CliOptions {
    pub overrides: BTreeMap<String, String>,
    pub remaining: Vec<String>,
}
impl CliOptions {
    pub fn parse(argv: &[String]) -> io::Result<Self> {
        let mut out = Self::default();
        let mut i = 0;
        while i < argv.len() {
            let arg = &argv[i];
            let (name, inline) = arg
                .split_once('=')
                .map_or((arg.as_str(), None), |(a, b)| (a, Some(b)));
            let key = match name {
                "--profile" => Some("OMNIMCP_PROFILE"),
                "--socket" => Some("OMNIMCP_SOCKET"),
                "--state-dir" => Some("OMNIMCP_STATE_DIR"),
                "--browser-command" => Some("OMNIMCP_BROWSER_COMMAND"),
                "--browser-debug-endpoint" => Some("OMNIMCP_BROWSER_DEBUG_ENDPOINT"),
                _ => None,
            };
            if let Some(key) = key {
                let value = if let Some(v) = inline {
                    v
                } else {
                    i += 1;
                    argv.get(i)
                        .filter(|v| !v.starts_with('-'))
                        .map(String::as_str)
                        .ok_or_else(|| invalid("Missing CLI option value"))?
                };
                if value.is_empty() || (key == "OMNIMCP_PROFILE" && !PROFILES.contains(&value)) {
                    return Err(invalid("Invalid CLI option value"));
                }
                out.overrides.insert(key.into(), value.into());
            } else if (out.remaining.is_empty()
                && ["serve", "doctor", "worker"].contains(&arg.as_str()))
                || (out.remaining == ["worker"] && WORKER_COMMANDS.contains(&arg.as_str()))
                || (out.remaining == ["doctor"] && arg == "--quick")
            {
                out.remaining.push(arg.clone());
            } else {
                out.remaining.extend_from_slice(&argv[i..]);
                break;
            }
            i += 1;
        }
        Ok(out)
    }
}
