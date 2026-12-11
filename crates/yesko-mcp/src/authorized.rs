//! Authorized host MCP registry integrating `yesko-auth`, `yesko-exec`,
//! `yesko-state`, and `yesko-platform` with fail-closed admission, approval,
//! verified backups, revision checks, rollback, and bounded execution.
use serde_json::{json, Value};
use std::fs;
use std::io::{self, BufRead, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use yesko_auth::admission::McpAdmission;
use yesko_auth::private_paths::atomic_write_private;
use yesko_auth::safety::sanitize_action;
use yesko_contract::mcp::{text_result, tools, validate_tool};
use yesko_exec::command::{run as run_cmd, CommandSpec, Outcome, Profile};
use yesko_integrations::codex_usage;
use yesko_platform::file_identity::{FileError, VerifiedFiles};
use yesko_platform::system_metrics::machine_status;
use yesko_state::store::Store;

use crate::dispatch::{serve, CallContext, Registry, Tool, ToolFailure};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorizedProfile {
    ReadOnly,
    Authorized,
}

pub trait ApprovalGate: Send + Sync {
    fn approve(&self, action: &str, args: &Value) -> bool;
}

#[derive(Debug, Default)]
pub struct DenyAllApprovals;

impl ApprovalGate for DenyAllApprovals {
    fn approve(&self, _action: &str, _args: &Value) -> bool {
        false
    }
}

#[derive(Clone)]
pub struct AuthorizedConfig {
    pub root: PathBuf,
    pub state_dir: PathBuf,
    pub profile: AuthorizedProfile,
    pub expected_token: String,
    pub presented_token: String,
    pub approval: Arc<dyn ApprovalGate>,
    pub admission: McpAdmission,
    pub command_timeout: Duration,
}

impl AuthorizedConfig {
    pub fn read_only(
        root: impl Into<PathBuf>,
        state_dir: impl Into<PathBuf>,
        expected_token: impl Into<String>,
        presented_token: impl Into<String>,
    ) -> Self {
        Self {
            root: root.into(),
            state_dir: state_dir.into(),
            profile: AuthorizedProfile::ReadOnly,
            expected_token: expected_token.into(),
            presented_token: presented_token.into(),
            approval: Arc::new(DenyAllApprovals),
            admission: McpAdmission::default(),
            command_timeout: Duration::from_secs(20),
        }
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() || a.is_empty() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn is_secret_path(path: &Path) -> bool {
    for comp in path.components() {
        if let Some(name) = comp.as_os_str().to_str() {
            let lower = name.to_ascii_lowercase();
            if lower == ".env"
                || lower.starts_with(".env.")
                || lower == "auth.json"
                || lower == "id_rsa"
                || lower == "id_ed25519"
                || lower.ends_with(".pem")
                || lower.ends_with(".key")
                || lower.contains("secret")
                || lower.contains("credentials")
            {
                return true;
            }
        }
    }
    false
}

fn check_confined(root: &Path, target: &Path) -> Result<PathBuf, ToolFailure> {
    if is_secret_path(target) {
        return Err(ToolFailure::PermissionRequired);
    }
    let canon_root = root
        .canonicalize()
        .map_err(|_| ToolFailure::PermissionRequired)?;
    let canon_target = if target.exists() {
        target.canonicalize().map_err(|_| ToolFailure::Backend)?
    } else if let Some(parent) = target.parent() {
        let cp = parent
            .canonicalize()
            .map_err(|_| ToolFailure::PermissionRequired)?;
        let name = target.file_name().ok_or(ToolFailure::InvalidArguments)?;
        cp.join(name)
    } else {
        return Err(ToolFailure::InvalidArguments);
    };
    if !canon_target.starts_with(&canon_root) || is_secret_path(&canon_target) {
        return Err(ToolFailure::PermissionRequired);
    }
    Ok(canon_target)
}

fn resolve_target(root: &Path, raw: &str) -> Result<PathBuf, ToolFailure> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(ToolFailure::InvalidArguments);
    }
    let p = Path::new(raw);
    let target = if p.is_absolute() {
        p.to_path_buf()
    } else {
        root.join(p)
    };
    check_confined(root, &target)
}

fn json_text(v: Value) -> Value {
    text_result(&serde_json::to_string_pretty(&v).unwrap_or_else(|_| "{}".into()))
}

fn descriptor_for(name: &str, read_only: bool, destructive: bool) -> Value {
    let schema = match name {
        "machine_status" => json!({
            "type": "object", "properties": {}, "additionalProperties": false
        }),
        "read_file" => json!({
            "type": "object",
            "properties": {"path": {"type": "string", "minLength": 1, "maxLength": 2048}},
            "required": ["path"], "additionalProperties": false
        }),
        "codex_usage" => json!({
            "type": "object",
            "properties": {"timezone": {"type": "string", "minLength": 1, "maxLength": 128}},
            "additionalProperties": false
        }),
        "write_file" => json!({
            "type": "object",
            "properties": {
                "path": {"type": "string", "minLength": 1, "maxLength": 2048},
                "content": {"type": "string", "maxLength": 262144},
                "expected_revision": {"type": "string", "minLength": 1, "maxLength": 128}
            },
            "required": ["path", "content"], "additionalProperties": false
        }),
        "edit_block" => json!({
            "type": "object",
            "properties": {
                "path": {"type": "string", "minLength": 1, "maxLength": 2048},
                "old_text": {"type": "string", "minLength": 1, "maxLength": 65536},
                "new_text": {"type": "string", "maxLength": 65536},
                "expected_revision": {"type": "string", "minLength": 1, "maxLength": 128}
            },
            "required": ["path", "old_text", "new_text"], "additionalProperties": false
        }),
        "run_command" => json!({
            "type": "object",
            "properties": {
                "program": {"type": "string", "minLength": 1, "maxLength": 256},
                "args": {
                    "type": "array",
                    "items": {"type": "string", "maxLength": 4096},
                    "maxItems": 32
                }
            },
            "required": ["program"], "additionalProperties": false
        }),
        _ => tools()
            .get(name)
            .and_then(|t| t.get("inputSchema"))
            .cloned()
            .expect("all registered tools must have a schema"),
    };
    json!({
        "name": name,
        "description": format!("Yesko unified tool: {name}"),
        "inputSchema": schema,
        "annotations": {
            "readOnlyHint": read_only,
            "destructiveHint": destructive,
            "idempotentHint": read_only,
            "openWorldHint": false
        }
    })
}

fn validate_args(name: &str, args: &Value) -> Result<(), ToolFailure> {
    let Some(obj) = args.as_object() else {
        return Err(ToolFailure::InvalidArguments);
    };
    match name {
        "machine_status" if obj.is_empty() => Ok(()),
        "read_file"
            if obj.len() == 1
                && obj
                    .get("path")
                    .and_then(Value::as_str)
                    .is_some_and(|p| !p.is_empty() && p.len() <= 2048) =>
        {
            Ok(())
        }
        "codex_usage"
            if obj.is_empty()
                || (obj.len() == 1
                    && obj
                        .get("timezone")
                        .and_then(Value::as_str)
                        .is_some_and(|tz| !tz.is_empty() && tz.len() <= 128)) =>
        {
            Ok(())
        }
        "write_file" => {
            let valid_keys = obj
                .keys()
                .all(|k| matches!(k.as_str(), "path" | "content" | "expected_revision"));
            let path_ok = obj
                .get("path")
                .and_then(Value::as_str)
                .is_some_and(|p| !p.is_empty() && p.len() <= 2048);
            let content_ok = obj
                .get("content")
                .and_then(Value::as_str)
                .is_some_and(|c| c.len() <= 262_144 && !c.contains('\0'));
            let rev_ok = obj
                .get("expected_revision")
                .is_none_or(|v| v.as_str().is_some_and(|s| !s.is_empty() && s.len() <= 128));
            if valid_keys && path_ok && content_ok && rev_ok {
                Ok(())
            } else {
                Err(ToolFailure::InvalidArguments)
            }
        }
        "edit_block" => {
            let valid_keys = obj.keys().all(|k| {
                matches!(
                    k.as_str(),
                    "path" | "old_text" | "new_text" | "expected_revision"
                )
            });
            let path_ok = obj
                .get("path")
                .and_then(Value::as_str)
                .is_some_and(|p| !p.is_empty() && p.len() <= 2048);
            let old_ok = obj
                .get("old_text")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty() && s.len() <= 65_536 && !s.contains('\0'));
            let new_ok = obj
                .get("new_text")
                .and_then(Value::as_str)
                .is_some_and(|s| s.len() <= 65_536 && !s.contains('\0'));
            let rev_ok = obj
                .get("expected_revision")
                .is_none_or(|v| v.as_str().is_some_and(|s| !s.is_empty() && s.len() <= 128));
            if valid_keys && path_ok && old_ok && new_ok && rev_ok {
                Ok(())
            } else {
                Err(ToolFailure::InvalidArguments)
            }
        }
        "run_command" => {
            let valid_keys = obj.keys().all(|k| matches!(k.as_str(), "program" | "args"));
            let prog_ok = obj
                .get("program")
                .and_then(Value::as_str)
                .is_some_and(|p| !p.is_empty() && p.len() <= 256 && !p.contains('\0'));
            let args_ok = obj.get("args").is_none_or(|v| {
                v.as_array().is_some_and(|arr| {
                    arr.len() <= 32
                        && arr.iter().all(|a| {
                            a.as_str()
                                .is_some_and(|s| s.len() <= 4096 && !s.contains('\0'))
                        })
                })
            });
            if valid_keys && prog_ok && args_ok {
                Ok(())
            } else {
                Err(ToolFailure::InvalidArguments)
            }
        }
        "machine_status" | "read_file" | "codex_usage" => Err(ToolFailure::InvalidArguments),
        _ => validate_tool(name, args)
            .map(|_| ())
            .map_err(|_| ToolFailure::InvalidArguments),
    }
}

fn register_validated(
    reg: &mut Registry,
    name: &'static str,
    read_only: bool,
    destructive: bool,
    handler: impl Fn(Value, &CallContext) -> Result<Value, ToolFailure> + Send + Sync + 'static,
) -> Result<(), &'static str> {
    let desc = descriptor_for(name, read_only, destructive);
    let tool = Tool::new(desc, move |args| validate_args(name, args), handler)?;
    reg.register(tool)
}

fn verify_access(cfg: &AuthorizedConfig) -> Result<yesko_auth::admission::McpPermit, ToolFailure> {
    if !constant_time_eq(
        cfg.expected_token.as_bytes(),
        cfg.presented_token.as_bytes(),
    ) {
        return Err(ToolFailure::PermissionRequired);
    }
    cfg.admission
        .try_acquire()
        .map_err(|_| ToolFailure::Backend)
}

fn record_job_event(
    lock: &Mutex<()>,
    state_dir: &Path,
    id: &str,
    root: &Path,
    action: &str,
    outcome: &str,
) {
    if let Ok(_guard) = lock.lock() {
        if let Ok(mut store) = Store::open(state_dir) {
            let safe_id = sanitize_action(id);
            let plan = json!([{"step": action, "status": outcome}]).to_string();
            let root_str = root.to_string_lossy();
            let _ = store.start(
                &safe_id,
                action,
                &root_str,
                &json!({"action": action, "outcome": outcome}).to_string(),
                &plan,
                "2026-12-12T00:00:00Z",
            );
        }
    }
}

fn verified_files_for(
    root: PathBuf,
) -> VerifiedFiles<impl Fn(&Path) -> Result<PathBuf, FileError>> {
    VerifiedFiles::new(move |p: &Path| {
        let cr = root.canonicalize().map_err(|_| FileError::NotFound)?;
        if !p.starts_with(&cr) {
            return Err(FileError::NotFound);
        }
        Ok(p.to_path_buf())
    })
}

fn atomic_write_target(target: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let parent = target
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing parent"))?;
    let tmp = parent.join(format!(
        ".yesko-tmp-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, target)?;
    Ok(())
}

fn backup_and_write(
    root: &Path,
    state_dir: &Path,
    target: &Path,
    new_bytes: &[u8],
    simulate_post_write_failure: bool,
) -> Result<PathBuf, ToolFailure> {
    let backup_dir = state_dir.join("backups");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&backup_dir)
        .map_err(|_| ToolFailure::Backend)?;
    let _ = fs::set_permissions(&backup_dir, fs::Permissions::from_mode(0o700));
    let backup_name = format!(
        "bak-{}-{}.bin",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    );
    let backup_path = backup_dir.join(backup_name);
    let prior = if target.exists() {
        let vf = verified_files_for(root.to_path_buf());
        let cur = vf
            .current(target, 512 * 1024)
            .map_err(|_| ToolFailure::PermissionRequired)?;
        Some(cur.bytes)
    } else {
        None
    };

    if let Some(ref old_bytes) = prior {
        atomic_write_private(&backup_path, old_bytes).map_err(|_| ToolFailure::Backend)?;
    }

    if atomic_write_target(target, new_bytes).is_err() || simulate_post_write_failure {
        if let Some(ref old_bytes) = prior {
            let _ = atomic_write_target(target, old_bytes);
        } else {
            let _ = fs::remove_file(target);
        }
        return Err(ToolFailure::Backend);
    }

    Ok(backup_path)
}

pub fn build_authorized_registry(cfg: AuthorizedConfig) -> Result<Registry, &'static str> {
    let mut reg = Registry::new();
    let cfg = Arc::new(cfg);
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&cfg.state_dir)
        .map_err(|_| "cannot initialize state directory")?;
    let _ = fs::set_permissions(&cfg.state_dir, fs::Permissions::from_mode(0o700));
    let _ = Store::open(&cfg.state_dir).map_err(|_| "cannot open state store")?;
    let store = Arc::new(Mutex::new(()));

    // Read-only tools (available in both ReadOnly and Authorized profiles)
    {
        let c = Arc::clone(&cfg);
        register_validated(
            &mut reg,
            "machine_status",
            true,
            false,
            move |_args, ctx| {
                let _permit = verify_access(&c)?;
                if ctx.is_cancelled() {
                    return Err(ToolFailure::Backend);
                }
                let status = machine_status(c.root.to_string_lossy().into_owned())
                    .map_err(|_| ToolFailure::Backend)?;
                let val = serde_json::to_value(status).map_err(|_| ToolFailure::Backend)?;
                Ok(json_text(val))
            },
        )?;
    }

    {
        let c = Arc::clone(&cfg);
        register_validated(&mut reg, "list_files", true, false, move |args, ctx| {
            let _permit = verify_access(&c)?;
            if ctx.is_cancelled() {
                return Err(ToolFailure::Backend);
            }
            let raw = args.get("path").and_then(Value::as_str).unwrap_or(".");
            let confined = resolve_target(&c.root, raw)?;
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(100)
                .min(200) as usize;
            let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
            let mut entries = Vec::new();
            for entry in fs::read_dir(&confined).map_err(|_| ToolFailure::Backend)? {
                if ctx.is_cancelled() || entries.len() >= 20_000 {
                    return Err(ToolFailure::Backend);
                }
                let entry = entry.map_err(|_| ToolFailure::Backend)?;
                if is_secret_path(&entry.path()) {
                    continue;
                }
                let ft = entry.file_type().map_err(|_| ToolFailure::Backend)?;
                entries.push(json!({
                    "name": entry.file_name().to_string_lossy(),
                    "kind": if ft.is_dir() { "dir" } else if ft.is_file() { "file" } else { "other" }
                }));
            }
            entries.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
            let total = entries.len();
            let page: Vec<_> = entries.into_iter().skip(offset).take(limit).collect();
            let next = offset.checked_add(page.len()).filter(|n| *n < total);
            Ok(json_text(json!({
                "path": confined, "entries": page, "total": total, "nextOffset": next
            })))
        })?;
    }

    {
        let c = Arc::clone(&cfg);
        register_validated(&mut reg, "read_file", true, false, move |args, ctx| {
            let _permit = verify_access(&c)?;
            if ctx.is_cancelled() {
                return Err(ToolFailure::Backend);
            }
            let raw = args
                .get("path")
                .and_then(Value::as_str)
                .ok_or(ToolFailure::InvalidArguments)?;
            let confined = resolve_target(&c.root, raw)?;
            let vf = verified_files_for(c.root.clone());
            let cur = vf
                .current(&confined, 256 * 1024)
                .map_err(|_| ToolFailure::PermissionRequired)?;
            if cur.metadata.is_none() {
                return Err(ToolFailure::Backend);
            }
            let content =
                std::str::from_utf8(&cur.bytes).map_err(|_| ToolFailure::InvalidArguments)?;
            if content.contains('\0') {
                return Err(ToolFailure::InvalidArguments);
            }
            Ok(json_text(json!({
                "path": confined,
                "revision": cur.revision,
                "content": content
            })))
        })?;
    }

    {
        let c = Arc::clone(&cfg);
        register_validated(&mut reg, "get_file_info", true, false, move |args, ctx| {
            let _permit = verify_access(&c)?;
            if ctx.is_cancelled() {
                return Err(ToolFailure::Backend);
            }
            let raw = args
                .get("path")
                .and_then(Value::as_str)
                .ok_or(ToolFailure::InvalidArguments)?;
            let confined = resolve_target(&c.root, raw)?;
            let vf = verified_files_for(c.root.clone());
            let info = vf
                .get_info(&confined)
                .map_err(|_| ToolFailure::PermissionRequired)?;
            let modified = info
                .modified_at
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let val = json!({
                "path": confined,
                "kind": info.kind,
                "sizeBytes": info.size_bytes,
                "modifiedEpochSecs": modified
            });
            Ok(json_text(val))
        })?;
    }

    {
        let c = Arc::clone(&cfg);
        register_validated(&mut reg, "codex_usage", true, false, move |args, ctx| {
            let _permit = verify_access(&c)?;
            if ctx.is_cancelled() {
                return Err(ToolFailure::Backend);
            }
            let tz = args
                .get("timezone")
                .and_then(Value::as_str)
                .unwrap_or("UTC");
            let val = codex_usage::read_usage(codex_usage::DEFAULT_TIMEOUT_S, tz);
            Ok(json_text(val))
        })?;
    }

    // Mutation & execution tools are ONLY registered when profile == AuthorizedProfile::Authorized.
    if cfg.profile == AuthorizedProfile::Authorized {
        {
            let c = Arc::clone(&cfg);
            let st = Arc::clone(&store);
            register_validated(&mut reg, "write_file", false, true, move |args, ctx| {
                let _permit = verify_access(&c)?;
                if ctx.is_cancelled() || !c.approval.approve("write_file", &args) {
                    return Err(ToolFailure::PermissionRequired);
                }
                let raw = args
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or(ToolFailure::InvalidArguments)?;
                let content = args
                    .get("content")
                    .and_then(Value::as_str)
                    .ok_or(ToolFailure::InvalidArguments)?;
                let confined = resolve_target(&c.root, raw)?;
                let vf = verified_files_for(c.root.clone());
                if let Some(expected_rev) = args.get("expected_revision").and_then(Value::as_str) {
                    let cur = vf
                        .current(&confined, 256 * 1024)
                        .map_err(|_| ToolFailure::PermissionRequired)?;
                    if cur.revision != expected_rev {
                        return Err(ToolFailure::PermissionRequired);
                    }
                }
                let backup =
                    backup_and_write(&c.root, &c.state_dir, &confined, content.as_bytes(), false)?;
                let cur = vf
                    .current(&confined, 256 * 1024)
                    .map_err(|_| ToolFailure::Backend)?;
                let job_id = format!(
                    "write-{}",
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_nanos()
                );
                record_job_event(&st, &c.state_dir, &job_id, &c.root, "write_file", "ok");
                Ok(json_text(json!({
                    "path": confined,
                    "revision": cur.revision,
                    "backup": backup,
                    "bytes": content.len()
                })))
            })?;
        }

        {
            let c = Arc::clone(&cfg);
            let st = Arc::clone(&store);
            register_validated(&mut reg, "edit_block", false, false, move |args, ctx| {
                let _permit = verify_access(&c)?;
                if ctx.is_cancelled() || !c.approval.approve("edit_block", &args) {
                    return Err(ToolFailure::PermissionRequired);
                }
                let raw = args
                    .get("path")
                    .and_then(Value::as_str)
                    .ok_or(ToolFailure::InvalidArguments)?;
                let old_text = args
                    .get("old_text")
                    .and_then(Value::as_str)
                    .ok_or(ToolFailure::InvalidArguments)?;
                let new_text = args
                    .get("new_text")
                    .and_then(Value::as_str)
                    .ok_or(ToolFailure::InvalidArguments)?;
                let confined = resolve_target(&c.root, raw)?;
                let vf = verified_files_for(c.root.clone());
                let cur = vf
                    .current(&confined, 256 * 1024)
                    .map_err(|_| ToolFailure::PermissionRequired)?;
                if let Some(expected_rev) = args.get("expected_revision").and_then(Value::as_str) {
                    if cur.revision != expected_rev {
                        return Err(ToolFailure::PermissionRequired);
                    }
                }
                let text =
                    std::str::from_utf8(&cur.bytes).map_err(|_| ToolFailure::InvalidArguments)?;
                let matches = text.matches(old_text).count();
                if matches != 1 {
                    return Err(ToolFailure::InvalidArguments);
                }
                let updated = text.replacen(old_text, new_text, 1);
                let backup =
                    backup_and_write(&c.root, &c.state_dir, &confined, updated.as_bytes(), false)?;
                let next = vf
                    .current(&confined, 256 * 1024)
                    .map_err(|_| ToolFailure::Backend)?;
                let job_id = format!(
                    "edit-{}",
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_nanos()
                );
                record_job_event(&st, &c.state_dir, &job_id, &c.root, "edit_block", "ok");
                Ok(json_text(json!({
                    "path": confined,
                    "revision": next.revision,
                    "backup": backup
                })))
            })?;
        }

        {
            let c = Arc::clone(&cfg);
            let st = Arc::clone(&store);
            register_validated(&mut reg, "run_command", false, true, move |args, ctx| {
                let _permit = verify_access(&c)?;
                if ctx.is_cancelled() || !c.approval.approve("run_command", &args) {
                    return Err(ToolFailure::PermissionRequired);
                }
                let program = args
                    .get("program")
                    .and_then(Value::as_str)
                    .ok_or(ToolFailure::InvalidArguments)?;
                let cmd_args: Vec<String> = args
                    .get("args")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();

                let mut spec = CommandSpec::new(program, Profile::Ud);
                spec.args = cmd_args.into_iter().map(Into::into).collect();
                spec.cwd = Some(c.root.clone());
                spec.root = Some(c.root.clone());
                spec.timeout = c.command_timeout;

                let cancel = std::sync::atomic::AtomicBool::new(ctx.is_cancelled());
                let res = run_cmd(&spec, &cancel).map_err(|_| ToolFailure::Backend)?;
                let job_id = format!(
                    "cmd-{}",
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_nanos()
                );
                let outcome_label = match res.outcome {
                    Outcome::Ok => "ok",
                    Outcome::Failed => "failed",
                    Outcome::Timeout => "timeout",
                    Outcome::Cancelled => "cancelled",
                    Outcome::TimeoutPending | Outcome::CancellationPending => "uncertain",
                    Outcome::BackendError => "backend_error",
                };
                record_job_event(
                    &st,
                    &c.state_dir,
                    &job_id,
                    &c.root,
                    "run_command",
                    outcome_label,
                );

                if res.may_have_partially_completed
                    || matches!(
                        res.outcome,
                        Outcome::TimeoutPending | Outcome::CancellationPending
                    )
                {
                    return Err(ToolFailure::PossiblyCompleted);
                }

                Ok(json_text(json!({
                    "job_id": job_id,
                    "outcome": outcome_label,
                    "code": res.code,
                    "stdout": String::from_utf8_lossy(&res.stdout),
                    "stderr": String::from_utf8_lossy(&res.stderr),
                    "truncated": res.truncated
                })))
            })?;
        }
    }

    Ok(reg)
}

pub fn serve_authorized_rw<R: BufRead, W: Write + Send>(
    reader: R,
    writer: &mut W,
    cfg: AuthorizedConfig,
) -> io::Result<()> {
    let reg = build_authorized_registry(cfg)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    serve(reader, writer, &reg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_and_write_rolls_back_on_post_write_failure() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let state = dir.path().join("state");
        fs::create_dir_all(&root).unwrap();
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&state)
            .unwrap();
        let target = root.join("important.txt");
        fs::write(&target, b"original-data").unwrap();

        let err = backup_and_write(&root, &state, &target, b"corrupted", true);
        assert_eq!(err, Err(ToolFailure::Backend));
        assert_eq!(fs::read(&target).unwrap(), b"original-data");
    }
}
