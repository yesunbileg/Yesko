//! Native command adapters. Execution is delegated to the authorized worker's runner.
//! No direct spawning, elevation, shell interpolation or host access occurs here.
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    InvalidParams,
    PermissionRequired,
    Execution,
    VerificationFailed,
    NotFound,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Command {
    pub argv: Vec<String>,
    pub cwd: String,
    pub timeout_ms: u64,
    pub admin: bool,
    pub accepted: Vec<i32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    pub code: i32,
    pub text: String,
    pub truncated: bool,
}

/// The integration must enforce authorization, cancellation, output budgets,
/// artifact retention and graphical authentication for `admin` requests.
pub trait Runner {
    fn run(&mut self, command: Command) -> Result<Reply, Fault>;
}

fn command(argv: &[&str], admin: bool, seconds: u64) -> Command {
    Command {
        argv: argv.iter().map(|s| (*s).to_owned()).collect(),
        cwd: String::new(),
        timeout_ms: seconds * 1000,
        admin,
        accepted: vec![0],
    }
}

fn valid_text(s: &str) -> bool {
    !s.contains('\0')
}

fn checked(runner: &mut impl Runner, cmd: Command) -> Result<Reply, Fault> {
    let accepted = cmd.accepted.clone();
    let reply = runner.run(cmd)?;
    if !accepted.contains(&reply.code) {
        return Err(Fault::Execution);
    }
    Ok(reply)
}

fn complete(reply: Reply) -> Result<Reply, Fault> {
    if reply.truncated {
        Err(Fault::VerificationFailed)
    } else {
        Ok(reply)
    }
}

pub fn user_command(
    argv: &[String],
    cwd: &str,
    timeout_s: f64,
    admin: bool,
) -> Result<Command, Fault> {
    let executable = argv
        .first()
        .filter(|s| !s.is_empty())
        .ok_or(Fault::InvalidParams)?;
    if !argv.iter().all(|s| valid_text(s))
        || !valid_text(cwd)
        || !timeout_s.is_finite()
        || timeout_s <= 0.0
        || timeout_s > 86400.0
    {
        return Err(Fault::InvalidParams);
    }
    if matches!(
        Path::new(executable).file_name().and_then(|s| s.to_str()),
        Some("sudo" | "su" | "pkexec" | "doas")
    ) {
        return Err(Fault::PermissionRequired);
    }
    Ok(Command {
        argv: argv.to_vec(),
        cwd: cwd.to_owned(),
        timeout_ms: (timeout_s * 1000.0).ceil() as u64,
        admin,
        accepted: vec![0],
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    User,
    System,
}
impl Scope {
    fn flag(self) -> &'static str {
        match self {
            Self::User => "--user",
            Self::System => "--system",
        }
    }
}

fn simple_name(s: &str, extra: &[u8]) -> bool {
    s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
}

pub fn desktop_launch(id: &str) -> Result<Command, Fault> {
    if !simple_name(id, b"_.-") || !id.ends_with(".desktop") {
        return Err(Fault::InvalidParams);
    }
    Ok(command(&["gtk-launch", id], false, 120))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackageOperation {
    Install,
    Remove,
    Update,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageReceipt {
    pub verified: bool,
    pub transaction: Reply,
    pub state: Reply,
}
pub fn flatpak(
    r: &mut impl Runner,
    operation: PackageOperation,
    reference: &str,
    scope: Scope,
    remote: &str,
) -> Result<PackageReceipt, Fault> {
    if !simple_name(reference, b"_.+/-") || !simple_name(remote, b"_.+/-") {
        return Err(Fault::InvalidParams);
    }
    let verb = match operation {
        PackageOperation::Install => "install",
        PackageOperation::Remove => "uninstall",
        PackageOperation::Update => "update",
    };
    let mut args = vec!["flatpak", scope.flag(), verb, "-y"];
    if operation == PackageOperation::Install {
        args.push(remote);
    }
    args.push(reference);
    let transaction = checked(r, command(&args, scope == Scope::System, 86400))?;
    let mut info = command(&["flatpak", scope.flag(), "info", reference], false, 3600);
    info.accepted = vec![0, 1];
    let state = checked(r, info)?;
    // Preserve the source exit-code check. Exit 1 does not establish the reason for
    // absence; the integrating worker must not interpret this as provider E2E.
    let verified = !state.truncated
        && state.code
            == if operation == PackageOperation::Remove {
                1
            } else {
                0
            };
    Ok(PackageReceipt {
        verified,
        transaction,
        state,
    })
}

fn unit_valid(unit: &str) -> bool {
    !unit.is_empty()
        && !unit.starts_with('-')
        && unit
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.:@\\-".contains(&b))
}
fn systemctl(scope: Scope) -> Vec<&'static str> {
    let mut argv = vec!["systemctl", "--no-pager"];
    if scope == Scope::User {
        argv.push("--user");
    }
    argv
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceOperation {
    Start,
    Stop,
    Restart,
    Reload,
    Enable,
    Disable,
}
impl ServiceOperation {
    fn verb(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
            Self::Reload => "reload",
            Self::Enable => "enable",
            Self::Disable => "disable",
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnitKind {
    Service,
    Timer,
    Socket,
    Target,
}
pub fn service_list(scope: Scope, kind: UnitKind) -> Command {
    let ty = match kind {
        UnitKind::Service => "--type=service",
        UnitKind::Timer => "--type=timer",
        UnitKind::Socket => "--type=socket",
        UnitKind::Target => "--type=target",
    };
    let mut args = systemctl(scope);
    args.extend(["list-units", "--all", "--output=json", ty]);
    command(&args, false, 3600)
}
pub fn service_status(
    r: &mut impl Runner,
    unit: &str,
    scope: Scope,
) -> Result<BTreeMap<String, String>, Fault> {
    if !unit_valid(unit) {
        return Err(Fault::InvalidParams);
    }
    let mut args = systemctl(scope);
    args.extend([
        "show",
        unit,
        "--property=Id,LoadState,ActiveState,SubState,UnitFileState,Result,MainPID",
    ]);
    let reply = complete(checked(r, command(&args, false, 3600))?)?;
    let fields: BTreeMap<String, String> = reply
        .text
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
    if fields.get("LoadState").map(String::as_str) == Some("not-found") {
        return Err(Fault::NotFound);
    }
    if !fields.contains_key("ActiveState") {
        return Err(Fault::VerificationFailed);
    }
    Ok(fields)
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceReceipt {
    pub verified: bool,
    pub before: BTreeMap<String, String>,
    pub after: BTreeMap<String, String>,
    pub undo: ServiceOperation,
}
pub fn service_change(
    r: &mut impl Runner,
    unit: &str,
    scope: Scope,
    op: ServiceOperation,
) -> Result<ServiceReceipt, Fault> {
    let before = service_status(r, unit, scope)?;
    let enabled_dimension = matches!(op, ServiceOperation::Enable | ServiceOperation::Disable);
    if enabled_dimension && !before.contains_key("UnitFileState") {
        return Err(Fault::VerificationFailed);
    }
    let undo = if enabled_dimension {
        if before
            .get("UnitFileState")
            .is_some_and(|s| s.starts_with("enabled"))
        {
            ServiceOperation::Enable
        } else {
            ServiceOperation::Disable
        }
    } else if before.get("ActiveState").map(String::as_str) == Some("active") {
        ServiceOperation::Start
    } else {
        ServiceOperation::Stop
    };
    let mut args = systemctl(scope);
    args.extend([op.verb(), unit]);
    checked(r, command(&args, scope == Scope::System, 120))?;
    let after = service_status(r, unit, scope)?;
    let active = after.get("ActiveState").map(String::as_str);
    let enabled = after.get("UnitFileState").map(String::as_str);
    let verified = match op {
        ServiceOperation::Stop => active == Some("inactive"),
        ServiceOperation::Enable => matches!(enabled, Some("enabled" | "enabled-runtime")),
        ServiceOperation::Disable => matches!(enabled, Some("disabled" | "static" | "indirect")),
        _ => active == Some("active"),
    };
    Ok(ServiceReceipt {
        verified,
        before,
        after,
        undo,
    })
}

pub fn journal_command(
    scope: Scope,
    unit: &str,
    since: &str,
    lines: u32,
    cursor: &str,
) -> Result<Command, Fault> {
    if !(1..=1000).contains(&lines)
        || (!unit.is_empty() && !unit_valid(unit))
        || !valid_text(since)
        || !valid_text(cursor)
    {
        return Err(Fault::InvalidParams);
    }
    let count = format!("--lines={lines}");
    let mut args = vec!["journalctl", "--no-pager", "--output=json", &count];
    if scope == Scope::User {
        args.push("--user");
    }
    if !unit.is_empty() {
        args.extend(["--unit", unit]);
    }
    // Use equals form for free-form values, so a value beginning with '-' cannot become an option.
    let since_arg = format!("--since={since}");
    let cursor_arg = format!("--after-cursor={cursor}");
    if !since.is_empty() {
        args.push(&since_arg);
    }
    if !cursor.is_empty() {
        args.push(&cursor_arg);
    }
    Ok(command(&args, false, 3600))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateReceipt {
    pub verified: bool,
    pub state: Reply,
}
pub fn set_dnd(r: &mut impl Runner, enabled: bool) -> Result<StateReceipt, Fault> {
    checked(
        r,
        command(
            &[
                "caelestia",
                "shell",
                "notifs",
                if enabled { "enableDnd" } else { "disableDnd" },
            ],
            false,
            3600,
        ),
    )?;
    let state = checked(
        r,
        command(
            &["caelestia", "shell", "notifs", "isDndEnabled"],
            false,
            3600,
        ),
    )?;
    let verified = !state.truncated
        && state
            .text
            .trim()
            .eq_ignore_ascii_case(if enabled { "true" } else { "false" });
    Ok(StateReceipt { verified, state })
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThemeMode {
    Dark,
    Light,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThemeReceipt {
    pub verified: bool,
    pub before: Reply,
    pub after: Reply,
}
pub fn set_theme(r: &mut impl Runner, name: &str, mode: ThemeMode) -> Result<ThemeReceipt, Fault> {
    if name.is_empty() || name.starts_with('-') || !valid_text(name) {
        return Err(Fault::InvalidParams);
    }
    let read = || command(&["caelestia", "scheme", "get", "-n"], false, 3600);
    let before = complete(checked(r, read())?)?;
    let mode = match mode {
        ThemeMode::Dark => "dark",
        ThemeMode::Light => "light",
    };
    checked(
        r,
        command(
            &["caelestia", "scheme", "set", "--name", name, "--mode", mode],
            false,
            120,
        ),
    )?;
    let after = checked(r, read())?;
    let verified = !after.truncated && after.text.trim() == name;
    Ok(ThemeReceipt {
        verified,
        before,
        after,
    })
}
pub fn brightness_command(percent: u32) -> Result<Command, Fault> {
    if !(1..=100).contains(&percent) {
        return Err(Fault::InvalidParams);
    }
    let value = if percent == 100 {
        "1.0".to_owned()
    } else {
        format!("0.{percent:02}")
    };
    Ok(command(
        &["caelestia", "shell", "brightness", "set", &value],
        false,
        3600,
    ))
}
pub fn set_brightness(r: &mut impl Runner, percent: u32) -> Result<StateReceipt, Fault> {
    checked(r, brightness_command(percent)?)?;
    let state = checked(
        r,
        command(&["caelestia", "shell", "brightness", "get"], false, 3600),
    )?;
    // Legacy only checks complete readback; this is not value equality verification.
    let verified = !state.truncated;
    Ok(StateReceipt { verified, state })
}
pub fn file_search(root: &str, pattern: &str, glob: &str, fixed: bool) -> Result<Command, Fault> {
    if root.is_empty() || ![root, pattern, glob].iter().all(|s| valid_text(s)) {
        return Err(Fault::InvalidParams);
    }
    let mut args = vec![
        "rg",
        "--line-number",
        "--no-heading",
        "--color=never",
        "--max-columns=1000",
    ];
    if fixed {
        args.push("--fixed-strings");
    }
    let glob_arg = format!("--glob={glob}");
    if !glob.is_empty() {
        args.push(&glob_arg);
    }
    args.extend(["--", pattern, root]);
    let mut cmd = command(&args, false, 3600);
    cmd.accepted = vec![0, 1];
    Ok(cmd)
}

pub fn alias(name: &str) -> Option<(&'static str, Option<&'static str>)> {
    Some(match name {
        "service.start" => ("service.change", Some("start")),
        "service.stop" => ("service.change", Some("stop")),
        "service.restart" => ("service.change", Some("restart")),
        "service.reload" => ("service.change", Some("reload")),
        "service.enable" => ("service.change", Some("enable")),
        "service.disable" => ("service.change", Some("disable")),
        "package.install" => ("package.change", Some("install")),
        "package.remove" => ("package.change", Some("remove")),
        "package.upgrade" => ("package.change", Some("upgrade")),
        "build.run" | "test.run" => ("command.exec", None),
        "server.start" => ("pty.start", None),
        _ => return None,
    })
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    pub id: &'static str,
    pub action: &'static str,
    pub params: BTreeMap<String, String>,
}
pub fn diagnose_slow() -> Vec<Step> {
    [
        ("system", "system.snapshot"),
        ("processes", "process.list"),
        ("storage", "storage.list"),
    ]
    .into_iter()
    .map(|(id, action)| Step {
        id,
        action,
        params: BTreeMap::new(),
    })
    .collect()
}
pub fn diagnose_service(unit: &str, scope: Scope) -> Result<Vec<Step>, Fault> {
    if !unit_valid(unit) {
        return Err(Fault::InvalidParams);
    }
    let scope = if scope == Scope::User {
        "user"
    } else {
        "system"
    };
    Ok([("state", "service.status"), ("logs", "log.read")]
        .into_iter()
        .map(|(id, action)| Step {
            id,
            action,
            params: BTreeMap::from([("unit".into(), unit.into()), ("scope".into(), scope.into())]),
        })
        .collect())
}
/// The dispatcher must return an error for every unsuccessful nested action.
pub fn run_recipe(
    steps: &[Step],
    mut dispatch: impl FnMut(&Step) -> Result<(), Fault>,
) -> Result<(), Fault> {
    for step in steps {
        dispatch(step)?;
    }
    Ok(())
}
