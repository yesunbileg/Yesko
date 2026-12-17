//! Shared tool catalog and workspace handlers; ingress owns authorization.
use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use yesko_auth::session::{Capability, Effect};
use yesko_contract::mcp::{text_result, tools, validate_tool};
use yesko_platform::file_identity::{FileError, SnapshotId, VerifiedFiles, TEXT_BYTES};

use crate::{
    async_search::{self, AsyncSearch},
    dispatch::{CallContext, Registry, Tool, ToolFailure},
};

/// Workspace and desktop capabilities available to authenticated Web clients.
pub(crate) const WEB_TOOL_IDS: [&str; 23] = [
    "capture_screenshot",
    "create_directory",
    "delete_file",
    "edit_block",
    "get_file_info",
    "list_files",
    "list_searches",
    "move_file",
    "process_input",
    "process_output",
    "process_sessions",
    "process_start",
    "process_stop",
    "read_file",
    "read_multiple_files",
    "run_command",
    "run_long_command",
    "search_results",
    "search_start",
    "search_stop",
    "search_text",
    "view_image",
    "write_file",
];
pub(crate) fn capability(name: &str) -> Option<Capability> {
    if !WEB_TOOL_IDS.contains(&name) && !crate::desktop_tools::LOCAL_TOOL_IDS.contains(&name) {
        return None;
    }
    let effect = match tools().get(name).map(|tool| &tool["annotations"]) {
        _ if name == "window_action" => Effect::Destructive,
        None => Effect::Read, // Yesko's additional read tools.
        Some(annotations) if annotations["readOnlyHint"] == true => Effect::Read,
        Some(annotations) if annotations["destructiveHint"] == true => Effect::Destructive,
        Some(_) => Effect::Write,
    };
    Some(Capability::new(name, effect).expect("static capability ID"))
}

pub(crate) fn is_secret_path(path: &Path) -> bool {
    // Sensitive names are denied in workspace tools, including listings.
    if yesko_exec::workspace_policy::is_private_web_state(path) {
        return true;
    }
    let mut previous = String::new();
    let mut previous2 = String::new();
    for component in path.components() {
        let Some(name) = component.as_os_str().to_str() else {
            return true;
        };
        let name = name.to_ascii_lowercase();
        let denied = matches!(
            name.as_str(),
            ".ssh"
                | ".aws"
                | ".gnupg"
                | ".kube"
                | ".docker"
                | ".git"
                | ".password-store"
                | ".netrc"
                | ".pgpass"
                | ".npmrc"
                | ".pypirc"
                | ".env"
                | ".envrc"
                | "auth.json"
                | "oauth-state.json"
                | "token.txt"
                | "id_rsa"
                | "id_ecdsa"
                | "id_ed25519"
                | ".bash_history"
                | ".zsh_history"
                | ".python_history"
        ) || name.starts_with(".env.")
            || (name.starts_with("id_") && !name.ends_with(".pub"))
            || name.ends_with("_history")
            || name.ends_with(".pem")
            || name.ends_with(".key")
            || name.ends_with(".p12")
            || name.ends_with(".pfx")
            || name.ends_with(".kdbx")
            || name.contains("secret")
            || name.contains("credentials")
            || (previous == ".config" && name == "gh")
            || (previous2 == ".local" && previous == "share" && name == "keyrings");
        if denied {
            return true;
        }
        previous2 = std::mem::replace(&mut previous, name);
    }
    false
}

/// Resolve an existing read target; never apply the missing-target write policy.
pub(crate) fn resolve_read_target(
    root: &Path,
    raw: &str,
    allow_empty: bool,
) -> Result<PathBuf, ToolFailure> {
    if raw.contains('\0') || (!allow_empty && raw.is_empty()) {
        return Err(ToolFailure::InvalidArguments);
    }
    check_confined(root, &root.join(raw))
}

fn check_confined(root: &Path, target: &Path) -> Result<PathBuf, ToolFailure> {
    if is_secret_path(target) {
        return Err(ToolFailure::PermissionRequired);
    }
    let canon_root = root
        .canonicalize()
        .map_err(|_| ToolFailure::PermissionRequired)?;
    // A granted canonical root must never silently follow a replacement symlink.
    if canon_root != root {
        return Err(ToolFailure::PermissionRequired);
    }
    if let Ok(meta) = fs::symlink_metadata(target) {
        if meta.file_type().is_symlink() {
            return Err(ToolFailure::PermissionRequired);
        }
        let canon_target = target.canonicalize().map_err(|_| ToolFailure::Backend)?;
        if !canon_target.starts_with(&canon_root) || is_secret_path(&canon_target) {
            return Err(ToolFailure::PermissionRequired);
        }
        return Ok(canon_target);
    }
    // Target does not exist: check nearest existing ancestor to distinguish NotFound vs traversal.
    let mut probe = target.parent();
    while let Some(ancestor) = probe {
        if ancestor.exists() {
            let ca = ancestor
                .canonicalize()
                .map_err(|_| ToolFailure::PermissionRequired)?;
            if !ca.starts_with(&canon_root) {
                return Err(ToolFailure::PermissionRequired);
            }
            return Err(ToolFailure::NotFound);
        }
        probe = ancestor.parent();
    }
    Err(ToolFailure::NotFound)
}

pub(crate) fn verified_read_files(
    root: PathBuf,
) -> VerifiedFiles<impl Fn(&Path) -> Result<PathBuf, FileError>> {
    VerifiedFiles::new(move |path: &Path| {
        let resolved = check_confined(&root, path).map_err(|err| match err {
            ToolFailure::NotFound => FileError::NotFound,
            ToolFailure::InvalidArguments => FileError::InvalidParams,
            _ => FileError::Denied,
        })?;
        if resolved != path {
            return Err(FileError::Denied);
        }
        Ok(resolved)
    })
}

fn batch_preflight_message(error: ToolFailure) -> &'static str {
    match error {
        ToolFailure::NotFound => "File not found.",
        ToolFailure::PermissionRequired => "Permission denied.",
        ToolFailure::InvalidArguments | ToolFailure::InvalidParams(_) => "Invalid local path.",
        _ => "Could not read file.",
    }
}

fn batch_file_error(error: &FileError, accepted_bytes: usize) -> String {
    match error {
        FileError::NotFound => "File not found.".into(),
        FileError::Denied | FileError::Symlink => "Permission denied.".into(),
        FileError::InvalidText => "Expected UTF-8 text. Binary files are not supported.".into(),
        FileError::TooLarge { limit } if accepted_bytes > 0 => {
            format!("File exceeds remaining batch budget of {limit} bytes. Retry individually.")
        }
        FileError::TooLarge { limit } => format!("File exceeds {limit} bytes."),
        FileError::Unsupported => "Unsupported filesystem object.".into(),
        FileError::StaleRevision => "File changed during read. Retry the request.".into(),
        _ => "Could not read file.".into(),
    }
}

fn map_file_error(err: FileError) -> ToolFailure {
    match err {
        FileError::NotFound => ToolFailure::NotFound,
        FileError::TooLarge { limit } => ToolFailure::FileTooLarge { limit },
        FileError::InvalidText => ToolFailure::NonUtf8,
        FileError::InvalidParams => ToolFailure::InvalidArguments,
        FileError::Denied | FileError::Symlink => ToolFailure::PermissionRequired,
        FileError::Unsupported => ToolFailure::InvalidParams("Unsupported filesystem object."),
        FileError::StaleRevision | FileError::VerificationFailed(_) => ToolFailure::Backend,
    }
}

impl From<FileError> for ToolFailure {
    fn from(error: FileError) -> Self {
        map_file_error(error)
    }
}

type DirectoryEntry = (String, &'static str);
type DirectoryEntries = Arc<[DirectoryEntry]>;
const CACHED_DIRECTORIES: usize = 4;
const MAX_DIRECTORY_CACHE_BYTES: usize = 4 * 1024 * 1024;
// Count every observed entry, including filtered/hidden entries. No partial
// directory is returned as if it were complete.
const MAX_DIRECTORY_SCAN_ENTRIES: usize = 20_000;
const MAX_DIRECTORY_SCAN_BYTES: usize = 8 * 1024 * 1024;
const MAX_REVISION_CURSORS: usize = 256;
const STALE_CURSOR: ToolFailure = ToolFailure::InvalidParams(
    "[stale_cursor] Directory changed or continuation expired. Restart from the first page.",
);
const INVALID_CURSOR: ToolFailure =
    ToolFailure::InvalidParams("[invalid_cursor] Invalid continuation or path/filter mismatch.");
const SCAN_LIMIT: ToolFailure = ToolFailure::InvalidParams(
    "[directory_scan_limit] Directory exceeds the bounded scan limit; use a smaller directory.",
);

// Directory identity changes have a specific retry instruction, without
// changing file-read error semantics elsewhere in the shared core.
struct DirectoryFailure(ToolFailure);
impl From<FileError> for DirectoryFailure {
    fn from(error: FileError) -> Self {
        Self(match error {
            FileError::StaleRevision => STALE_CURSOR,
            other => map_file_error(other),
        })
    }
}
impl From<ToolFailure> for DirectoryFailure {
    fn from(error: ToolFailure) -> Self {
        Self(error)
    }
}

struct DirectorySnapshot {
    revision: SnapshotId,
    entries: DirectoryEntries,
}

fn scan_directory(
    directory: &Path,
    is_cancelled: impl Fn() -> bool,
    max_entries: usize,
    max_bytes: usize,
) -> Result<DirectoryEntries, ToolFailure> {
    let mut entries = Vec::new();
    let mut retained_bytes = 0usize;
    for (index, entry) in fs::read_dir(directory)
        .map_err(|_| ToolFailure::Backend)?
        .enumerate()
    {
        if is_cancelled() {
            return Err(ToolFailure::Backend);
        }
        if index >= max_entries {
            return Err(SCAN_LIMIT);
        }
        let entry = entry.map_err(|_| ToolFailure::Backend)?;
        let name = entry.file_name();
        if is_secret_path(Path::new(&name)) {
            continue;
        }
        let name = name.to_string_lossy().into_owned();
        retained_bytes = retained_bytes
            .saturating_add(name.capacity())
            .saturating_add(std::mem::size_of::<DirectoryEntry>());
        if retained_bytes > max_bytes {
            return Err(SCAN_LIMIT);
        }
        let file_type = entry.file_type().map_err(|_| ToolFailure::Backend)?;
        let kind = if file_type.is_dir() {
            "dir"
        } else if file_type.is_file() {
            "file"
        } else {
            "other"
        };
        entries.push((name, kind));
    }
    if is_cancelled() {
        return Err(ToolFailure::Backend);
    }
    // Stable presentation order even when distinct non-UTF8 names have the
    // same lossy display name. Identical displayed entries are indistinguishable.
    entries.sort_unstable();
    if is_cancelled() {
        return Err(ToolFailure::Backend);
    }
    Ok(entries.into())
}

#[derive(Default)]
struct DirectoryCache(Mutex<VecDeque<DirectorySnapshot>>);
impl DirectoryCache {
    fn list(
        &self,
        root: &Path,
        path: &Path,
        ctx: &CallContext,
        expected: Option<&SnapshotId>,
    ) -> Result<DirectorySnapshot, ToolFailure> {
        let verified = verified_read_files(root.to_path_buf());
        let (snapshot, scanned) = verified
            .with_directory(path, |directory, revision| -> Result<_, DirectoryFailure> {
                if ctx.is_cancelled() {
                    return Err(ToolFailure::Backend.into());
                }
                if expected.is_some_and(|value| value != &revision) {
                    return Err(STALE_CURSOR.into());
                }
                if let Some(entries) = self.0.lock().ok().and_then(|cache| {
                    cache
                        .iter()
                        .find(|item| item.revision == revision)
                        .map(|item| Arc::clone(&item.entries))
                }) {
                    return Ok((DirectorySnapshot { revision, entries }, false));
                }
                let entries = scan_directory(
                    directory,
                    || ctx.is_cancelled(),
                    MAX_DIRECTORY_SCAN_ENTRIES,
                    MAX_DIRECTORY_SCAN_BYTES,
                )?;
                Ok((DirectorySnapshot { revision, entries }, true))
            })
            .map_err(|error| error.0)?;
        if scanned
            && snapshot
                .entries
                .iter()
                .map(|(name, _)| name.capacity() + std::mem::size_of::<DirectoryEntry>())
                .sum::<usize>()
                <= MAX_DIRECTORY_CACHE_BYTES
        {
            if let Ok(mut cache) = self.0.lock() {
                cache.retain(|item| item.revision != snapshot.revision);
                if cache.len() == CACHED_DIRECTORIES {
                    cache.pop_front();
                }
                cache.push_back(DirectorySnapshot {
                    revision: snapshot.revision.clone(),
                    entries: Arc::clone(&snapshot.entries),
                });
            }
        }
        Ok(snapshot)
    }
}

// Opaque registry-lifetime continuation. The exact platform SnapshotId is
// retained, not a lossy hash. The token is not an authorization credential.
#[derive(Clone)]
struct RevisionCursor {
    path: PathBuf,
    pattern: Option<String>,
    revision: SnapshotId,
    start: usize,
}
#[derive(Default)]
struct RevisionCursors(Mutex<VecDeque<(String, RevisionCursor)>>);
impl RevisionCursors {
    fn resolve(
        &self,
        token: &str,
        path: &Path,
        pattern: Option<&str>,
    ) -> Result<RevisionCursor, ToolFailure> {
        if !valid_revision_cursor(token) {
            return Err(INVALID_CURSOR);
        }
        let cursors = self.0.lock().map_err(|_| ToolFailure::Backend)?;
        let cursor = cursors
            .iter()
            .find(|(id, _)| id == token)
            .map(|(_, cursor)| cursor)
            .ok_or(STALE_CURSOR)?;
        if cursor.path != path || cursor.pattern.as_deref() != pattern {
            return Err(INVALID_CURSOR);
        }
        Ok(cursor.clone())
    }

    fn issue(&self, cursor: RevisionCursor) -> Result<String, ToolFailure> {
        let mut random = [0u8; 16];
        fs::File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(&mut random))
            .map_err(|_| ToolFailure::Backend)?;
        let token = format!("r1:{:032x}", u128::from_be_bytes(random));
        let mut cursors = self.0.lock().map_err(|_| ToolFailure::Backend)?;
        // Fail closed on a token collision rather than aliasing a continuation.
        if cursors.iter().any(|(id, _)| id == &token) {
            return Err(ToolFailure::Backend);
        }
        if cursors.len() == MAX_REVISION_CURSORS {
            cursors.pop_front();
        }
        cursors.push_back((token.clone(), cursor));
        Ok(token)
    }
}
fn valid_revision_cursor(token: &str) -> bool {
    token.strip_prefix("r1:").is_some_and(|id| {
        id.len() == 32
            && id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

fn match_name(name: &str, pattern: &str) -> bool {
    let name_l = name.to_ascii_lowercase();
    let pat_l = pattern.to_ascii_lowercase();
    if !pat_l.contains('*') && !pat_l.contains('?') {
        return name_l.contains(&pat_l);
    }
    let n: Vec<char> = name_l.chars().collect();
    let p: Vec<char> = pat_l.chars().collect();
    let (mut ni, mut pi, mut star, mut match_ni) = (0usize, 0usize, None, 0usize);
    while ni < n.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
            ni += 1;
            pi += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            match_ni = ni;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            match_ni += 1;
            ni = match_ni;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn json_text(v: Value, legacy: bool) -> Value {
    let text = if legacy {
        serde_json::to_string_pretty(&v)
    } else {
        serde_json::to_string(&v)
    };
    text_result(&text.unwrap_or_else(|_| "{}".into()))
}

fn descriptor_for(name: &str, legacy: bool) -> Value {
    if let Some((_, title, description)) = async_search::TOOLS.iter().find(|tool| tool.0 == name) {
        let mut descriptor = tools()[name].clone();
        descriptor["title"] = json!(title);
        descriptor["description"] = json!(description);
        return descriptor;
    }
    // Workspace tools with a Yesko-specific read schema declare it explicitly.
    let schema = match name {
        "view_image" => tools()["view_image"]["inputSchema"].clone(),
        "get_file_info" => json!({
            "type": "object",
            "properties": {"path": {"type": "string", "minLength": 1, "maxLength": 2048}},
            "required": ["path"], "additionalProperties": false
        }),
        "list_files" if legacy => tools()["list_files"]["inputSchema"].clone(),
        "list_files" => json!({
            "type": "object",
            "properties": {
                "path": {"type": "string", "default": ".", "maxLength": 2048},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 100},
                "offset": {"type": "integer", "minimum": 0, "maximum": 9007199254740991_u64, "default": 0},
                "pattern": {"type": "string", "minLength": 1, "maxLength": 256},
                "cursor": {"type": "string", "minLength": 1, "maxLength": 512, "description": "Legacy filename continuation (best effort). Prefer revision_cursor."},
                "revision_cursor": {"type": "string", "minLength": 35, "maxLength": 35, "pattern": "^r1:[0-9a-f]{32}$", "description": "Opaque nextRevisionCursor from this registry session; same path and pattern; no offset or cursor. Restart on stale_cursor."}
            },
            "additionalProperties": false
        }),
        "read_multiple_files" => json!({
            "type": "object",
            "properties": {"paths": {
                "type": "array", "minItems": 1, "maxItems": 10,
                "items": {"type": "string", "minLength": 1, "maxLength": 2048}
            }},
            "required": ["paths"], "additionalProperties": false
        }),
        "search_text" => json!({
            "type": "object",
            "properties": {
                "path": {"type": "string", "maxLength": 2048, "default": "."},
                "pattern": {"type": "string", "minLength": 1, "maxLength": 256},
                "ignore_case": {"type": "boolean", "default": false},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 50}
            },
            "required": ["pattern"],
            "additionalProperties": false
        }),
        "read_file" if legacy => json!({
            "type":"object","properties":{"path":{"type":"string","minLength":1,"maxLength":2048}},
            "required":["path"],"additionalProperties":false
        }),
        "read_file" => json!({
            "type": "object",
            "properties": {
                "path": {"type": "string", "minLength": 1, "maxLength": 2048},
                "start_line": {"type": "integer", "minimum": 1, "maximum": 9007199254740991_u64},
                "line_count": {"type": "integer", "minimum": 1, "maximum": 1000},
                "max_bytes": {"type": "integer", "minimum": 1, "maximum": 262144},
                "byte_offset": {"type": "integer", "minimum": 0, "maximum": 9007199254740991_u64}
            },
            "required": ["path"], "additionalProperties": false
        }),
        _ => unreachable!("only shared read capabilities belong in this catalog"),
    };
    json!({
        "name": name,
        "description": format!("Yesko unified tool: {name}"),
        "inputSchema": schema,
        "annotations": {
            "readOnlyHint": true,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": false
        }
    })
}

fn validate_server_tool(name: &str, args: &Value, legacy: bool) -> Result<(), ToolFailure> {
    if name == "view_image"
        || (legacy && name == "list_files")
        || async_search::TOOLS.iter().any(|tool| tool.0 == name)
    {
        return validate_tool(name, args)
            .map(|_| ())
            .map_err(|_| ToolFailure::InvalidArguments);
    }
    if legacy && name == "read_file" && args.as_object().is_some_and(|o| o.len() != 1) {
        return Err(ToolFailure::InvalidArguments);
    }
    match name {
        "list_files"
            if args.as_object().is_some_and(|v| {
                v.keys().all(|k| {
                    matches!(
                        k.as_str(),
                        "path" | "limit" | "offset" | "pattern" | "cursor" | "revision_cursor"
                    )
                }) && v
                    .get("path")
                    .is_none_or(|p| p.as_str().is_some_and(|s| s.len() <= 2048))
                    && v.get("limit")
                        .is_none_or(|n| n.as_u64().is_some_and(|x| (1..=200).contains(&x)))
                    && v.get("offset")
                        .is_none_or(|n| n.as_u64().is_some_and(|x| x <= 9_007_199_254_740_991))
                    && v.get("pattern")
                        .is_none_or(|p| p.as_str().is_some_and(|s| !s.is_empty() && s.len() <= 256))
                    && v.get("cursor")
                        .is_none_or(|c| c.as_str().is_some_and(|s| !s.is_empty() && s.len() <= 512))
                    && v.get("revision_cursor").is_none_or(|c| {
                        c.as_str().is_some_and(valid_revision_cursor)
                            && !v.contains_key("offset")
                            && !v.contains_key("cursor")
                    })
            }) =>
        {
            Ok(())
        }
        "get_file_info"
            if args.as_object().is_some_and(|v| {
                v.len() == 1
                    && v.get("path")
                        .and_then(Value::as_str)
                        .is_some_and(|p| !p.is_empty() && p.len() <= 2048)
            }) =>
        {
            Ok(())
        }
        "read_multiple_files"
            if args.as_object().is_some_and(|v| {
                v.len() == 1
                    && v.get("paths")
                        .and_then(Value::as_array)
                        .is_some_and(|paths| {
                            (1..=10).contains(&paths.len())
                                && paths.iter().all(|path| {
                                    path.as_str()
                                        .is_some_and(|p| !p.is_empty() && p.len() <= 2048)
                                })
                        })
            }) =>
        {
            Ok(())
        }
        "search_text"
            if args.as_object().is_some_and(|v| {
                v.keys()
                    .all(|k| matches!(k.as_str(), "path" | "pattern" | "ignore_case" | "limit"))
                    && v.get("path").is_none_or(|path| {
                        path.as_str()
                            .is_some_and(|p| p.len() <= 2048 && !p.contains('\0'))
                    })
                    && v.get("pattern")
                        .and_then(Value::as_str)
                        .is_some_and(|p| !p.is_empty() && p.len() <= 256 && !p.contains('\0'))
                    && v.get("ignore_case").is_none_or(Value::is_boolean)
                    && v.get("limit")
                        .is_none_or(|l| l.as_u64().is_some_and(|n| (1..=100).contains(&n)))
            }) =>
        {
            Ok(())
        }
        "read_file"
            if args.as_object().is_some_and(|v| {
                v.keys().all(|k| {
                    matches!(
                        k.as_str(),
                        "path" | "start_line" | "line_count" | "max_bytes" | "byte_offset"
                    )
                }) && v
                    .get("path")
                    .and_then(Value::as_str)
                    .is_some_and(|p| !p.is_empty() && p.len() <= 2048)
                    && v.get("start_line").is_none_or(|n| {
                        n.as_u64()
                            .is_some_and(|x| (1..=9_007_199_254_740_991).contains(&x))
                    })
                    && v.get("line_count")
                        .is_none_or(|n| n.as_u64().is_some_and(|x| (1..=1000).contains(&x)))
                    && v.get("max_bytes")
                        .is_none_or(|n| n.as_u64().is_some_and(|x| (1..=262_144).contains(&x)))
                    && v.get("byte_offset")
                        .is_none_or(|n| n.as_u64().is_some_and(|x| x <= 9_007_199_254_740_991))
            }) =>
        {
            Ok(())
        }
        "get_file_info" | "list_files" | "read_file" | "read_multiple_files" | "search_text" => {
            Err(ToolFailure::InvalidArguments)
        }
        _ => Err(ToolFailure::InvalidArguments),
    }
}

fn register_validated(
    reg: &mut Registry,
    name: &'static str,
    legacy: bool,
    handler: impl Fn(Value, &CallContext) -> Result<Value, ToolFailure> + Send + Sync + 'static,
) -> Result<(), &'static str> {
    let desc = descriptor_for(name, legacy);
    let tool = Tool::new(
        desc,
        move |args| validate_server_tool(name, args, legacy),
        handler,
    )?;
    reg.register(tool)
}

/// Register workspace capabilities for the Web ingress. The legacy flag
/// selects the authorized v1 wire projection (including whole-file read budget);
/// it does not grant permission. The host-supplied gate is held throughout execution.
pub(crate) fn register_shared<P, G>(
    reg: &mut Registry,
    root: PathBuf,
    image_worker: Option<PathBuf>,
    search_state: PathBuf,
    search_worker: PathBuf,
    legacy: bool,
    gate: G,
) -> Result<(), &'static str>
where
    G: Fn() -> Result<P, ToolFailure> + Send + Sync + 'static,
{
    let root = Arc::new(root);
    let gate = Arc::new(gate);

    // A. get_file_info — verified metadata only; never read bytes from the target.
    {
        let root = Arc::clone(&root);
        let gate = Arc::clone(&gate);
        register_validated(reg, "get_file_info", legacy, move |args, ctx| {
            let _permit = gate()?;
            if ctx.is_cancelled() {
                return Err(ToolFailure::Backend);
            }
            let raw = args["path"].as_str().ok_or(ToolFailure::InvalidArguments)?;
            let confined = resolve_read_target(&root, raw, false)?;
            let info = verified_read_files(root.as_ref().clone())
                .get_info(&confined)
                .map_err(map_file_error)?;
            let modified: DateTime<Utc> = info.modified_at.into();
            Ok(json_text(
                json!({
                    "type": info.kind,
                    "sizeBytes": info.size_bytes,
                    "modifiedAt": modified.to_rfc3339_opts(SecondsFormat::Millis, true)
                }),
                legacy,
            ))
        })?;
    }

    // 2. list_files
    {
        let root = Arc::clone(&root);
        let gate = Arc::clone(&gate);
        let directories = DirectoryCache::default();
        let revision_cursors = RevisionCursors::default();
        register_validated(reg, "list_files", legacy, move |args, ctx| {
            let _permit = gate()?;
            if ctx.is_cancelled() {
                return Err(ToolFailure::Backend);
            }
            let raw = args.get("path").and_then(Value::as_str).unwrap_or(".");
            let revision_token = args.get("revision_cursor").and_then(Value::as_str);
            let confined = resolve_read_target(&root, raw, !legacy).map_err(|error| {
                if revision_token.is_some() && error == ToolFailure::NotFound {
                    STALE_CURSOR
                } else {
                    error
                }
            })?;
            if !confined.is_dir() {
                return Err(if revision_token.is_some() {
                    STALE_CURSOR
                } else {
                    ToolFailure::InvalidParams("path must be a directory.")
                });
            }
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(100)
                .min(200) as usize;
            let offset = usize::try_from(args.get("offset").and_then(Value::as_u64).unwrap_or(0))
                .unwrap_or(usize::MAX);
            let pattern = args.get("pattern").and_then(Value::as_str);
            let cursor = args.get("cursor").and_then(Value::as_str);

            let continuation = revision_token
                .map(|token| revision_cursors.resolve(token, &confined, pattern))
                .transpose()?;
            let snapshot = directories.list(
                &root,
                &confined,
                ctx,
                continuation.as_ref().map(|cursor| &cursor.revision),
            )?;
            let start = if let Some(ref continuation) = continuation {
                if continuation.start > snapshot.entries.len() {
                    return Err(STALE_CURSOR);
                }
                continuation.start
            } else {
                cursor.map_or(0, |cursor| {
                    snapshot
                        .entries
                        .partition_point(|(name, _)| name.as_str() <= cursor)
                })
            };
            let skip = if cursor.is_some() || continuation.is_some() {
                0
            } else {
                offset
            };
            let mut page = Vec::with_capacity(limit);
            let mut total = 0;
            let mut next_start = start;
            for (index, (name, kind)) in snapshot.entries.iter().enumerate().skip(start) {
                if ctx.is_cancelled() {
                    return Err(ToolFailure::Backend);
                }
                if pattern.is_none_or(|pattern| match_name(name, pattern)) {
                    if total >= skip && page.len() < limit {
                        page.push(json!({"name": name, "kind": kind}));
                        next_start = index + 1;
                    }
                    total += 1;
                }
            }
            let has_more = skip.saturating_add(page.len()) < total;
            let next_offset = if cursor.is_none() && continuation.is_none() && has_more {
                Some(skip + page.len())
            } else {
                None
            };
            let next_cursor = if has_more {
                page.last()
                    .and_then(|e| e["name"].as_str())
                    .map(str::to_owned)
            } else {
                None
            };
            let next_revision_cursor = if !legacy && has_more {
                if ctx.is_cancelled() {
                    return Err(ToolFailure::Backend);
                }
                Some(revision_cursors.issue(RevisionCursor {
                    path: confined.clone(),
                    pattern: pattern.map(str::to_owned),
                    revision: snapshot.revision,
                    start: next_start,
                })?)
            } else {
                None
            };
            if legacy {
                return Ok(json_text(
                    json!({"path":confined,"entries":page,"total":total,"nextOffset":next_offset}),
                    true,
                ));
            }
            Ok(json_text(
                json!({
                    "path": confined,
                    "entries": page,
                    "total": total,
                    "nextOffset": next_offset,
                    "nextCursor": next_cursor,
                    "nextRevisionCursor": next_revision_cursor,
                    "truncated": has_more
                }),
                legacy,
            ))
        })?;
    }

    // Read 1-10 verified UTF-8 files with one shared 256 KiB accepted budget.
    // A missing/denied path returns an item-local error and later items proceed.
    {
        let root = Arc::clone(&root);
        let gate = Arc::clone(&gate);
        register_validated(reg, "read_multiple_files", legacy, move |args, ctx| {
            let _permit = gate()?;
            if ctx.is_cancelled() {
                return Err(ToolFailure::Backend);
            }
            let requested = args["paths"]
                .as_array()
                .ok_or(ToolFailure::InvalidArguments)?;
            let mut authorized = Vec::with_capacity(requested.len());
            let mut preflight = Vec::with_capacity(requested.len());
            for raw in requested {
                if ctx.is_cancelled() {
                    return Err(ToolFailure::Backend);
                }
                let path = raw.as_str().ok_or(ToolFailure::InvalidArguments)?;
                match resolve_read_target(&root, path, false) {
                    Ok(path) => {
                        authorized.push(path);
                        preflight.push(None);
                    }
                    Err(error) => preflight.push(Some(batch_preflight_message(error))),
                }
            }
            let batch = if authorized.is_empty() {
                None
            } else {
                Some(
                    verified_read_files(root.as_ref().clone())
                        .read_multiple_files(&authorized, TEXT_BYTES)
                        .map_err(map_file_error)?,
                )
            };
            if ctx.is_cancelled() {
                return Err(ToolFailure::Backend);
            }
            let total_bytes = batch.as_ref().map_or(0, |b| b.total_bytes);
            let mut verified = batch.into_iter().flat_map(|b| b.results);
            let mut results = Vec::with_capacity(requested.len());
            let mut accepted = 0usize;
            for (path, denied) in requested.iter().zip(preflight) {
                let path = path.as_str().ok_or(ToolFailure::InvalidArguments)?;
                if let Some(error) = denied {
                    results.push(json!({"path": path, "ok": false, "error": error}));
                    continue;
                }
                let entry = verified.next().ok_or(ToolFailure::Backend)?;
                match entry.result {
                    Ok(text) => {
                        accepted += text.len();
                        results.push(json!({"path": path, "ok": true, "text": text}));
                    }
                    Err(error) => results.push(json!({
                        "path": path, "ok": false,
                        "error": batch_file_error(&error, accepted)
                    })),
                }
            }
            Ok(json_text(
                json!({"results": results, "totalBytes": total_bytes}),
                legacy,
            ))
        })?;
    }

    // 3. read_file
    {
        let root = Arc::clone(&root);
        let gate = Arc::clone(&gate);
        register_validated(reg, "read_file", legacy, move |args, ctx| {
            let _permit = gate()?;
            if ctx.is_cancelled() {
                return Err(ToolFailure::Backend);
            }
            let raw = args
                .get("path")
                .and_then(Value::as_str)
                .ok_or(ToolFailure::InvalidArguments)?;
            let confined = resolve_read_target(&root, raw, false)?;
            let start_line = args
                .get("start_line")
                .and_then(Value::as_u64)
                .map(|v| v as usize);
            let line_count = args
                .get("line_count")
                .and_then(Value::as_u64)
                .map(|v| v as usize);
            let byte_offset = args.get("byte_offset").and_then(Value::as_u64);
            let max_bytes = args
                .get("max_bytes")
                .and_then(Value::as_u64)
                .map(|v| v as usize)
                .unwrap_or(32 * 1024)
                .min(TEXT_BYTES);

            let vf = verified_read_files(root.as_ref().clone());

            if legacy {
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
                return Ok(json_text(
                    json!({"path":confined,"revision":cur.revision,"content":content}),
                    true,
                ));
            }
            if start_line.is_none() && line_count.is_none() && byte_offset.is_none() {
                let info = vf.get_info(&confined).map_err(map_file_error)?;
                if info.size_bytes.is_some_and(|s| s > TEXT_BYTES as u64) {
                    return Err(ToolFailure::FileTooLarge { limit: TEXT_BYTES });
                }
            }

            let page = vf
                .read_line_range(
                    &confined,
                    start_line.unwrap_or(1),
                    line_count,
                    max_bytes,
                    byte_offset,
                )
                .map_err(map_file_error)?;

            Ok(json_text(
                json!({
                    "path": page.path,
                    "revision": page.revision,
                    "size_bytes": page.size_bytes,
                    "start_line": page.start_line,
                    "end_line": page.end_line,
                    "total_lines": page.total_lines,
                    "next_line": page.next_line,
                    "next_byte_offset": page.next_byte_offset,
                    "truncated": page.truncated,
                    "content": page.text
                }),
                legacy,
            ))
        })?;
    }

    // 4. search_text — bounded, synchronous, verified workspace-only search.
    {
        let root = Arc::clone(&root);
        let gate = Arc::clone(&gate);
        register_validated(reg, "search_text", legacy, move |args, ctx| {
            let _permit = gate()?;
            if ctx.is_cancelled() {
                return Err(ToolFailure::Backend);
            }
            let found = crate::search_capability::search_text(&root, &args, ctx)?;
            Ok(json_text(found, legacy))
        })?;
    }

    {
        let root = Arc::clone(&root);
        let gate = Arc::clone(&gate);
        register_validated(reg, "view_image", legacy, move |args, ctx| {
            use yesko_platform::image_preview::{Decoder, MAX_IMAGE_BYTES};
            let _permit = gate()?;
            if ctx.is_cancelled() {
                return Err(ToolFailure::Backend);
            }
            let raw = args["path"].as_str().ok_or(ToolFailure::InvalidArguments)?;
            let confined = resolve_read_target(&root, raw, false)?;
            let worker = image_worker
                .as_ref()
                .filter(|p| p.is_absolute())
                .ok_or(ToolFailure::Backend)?;
            let bytes = verified_read_files(root.as_ref().clone())
                .read_bounded_file(&confined, MAX_IMAGE_BYTES)
                .map_err(map_file_error)?;
            let block = Decoder::new(worker).image_content(&bytes).map_err(|_| {
                ToolFailure::InvalidParams("Image could not be decoded by the trusted worker.")
            })?;
            if ctx.is_cancelled() {
                return Err(ToolFailure::Backend);
            }
            Ok(json!({"content":[block]}))
        })?;
    }

    let search = Arc::new(AsyncSearch {
        root: root.as_ref().clone(),
        state: search_state,
        worker: search_worker,
    });
    for (name, _, _) in async_search::TOOLS {
        let search = Arc::clone(&search);
        let gate = Arc::clone(&gate);
        register_validated(reg, name, legacy, move |args, ctx| {
            let _permit = gate()?;
            search.call(name, &args, ctx)
        })?;
    }

    Ok(())
}

#[cfg(test)]
mod paging_r3_tests {
    use super::*;
    use crate::server::{build_web_registry, ServerConfig};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[test]
    fn credential_paths_are_denied_and_listed_only_when_safe() {
        for blocked in [
            ".ssh/id_ecdsa",
            ".ssh/config",
            ".aws/config",
            ".config/gh/hosts.yml",
            ".docker/config.json",
            ".kube/config",
            ".gnupg/private-keys-v1.d/key",
            ".netrc",
            ".npmrc",
            ".pgpass",
            ".envrc",
            "token.txt",
            ".bash_history",
            "id_ecdsa",
            ".local/share/keyrings/session",
        ] {
            assert!(is_secret_path(Path::new(blocked)), "{blocked}");
        }
        for permitted in ["hello.txt", "code/main.rs", "id_ed25519.pub"] {
            assert!(!is_secret_path(Path::new(permitted)), "{permitted}");
        }
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join(".netrc"), b"synthetic fixture").unwrap();
        fs::write(temp.path().join("hello.txt"), b"hello").unwrap();
        let reg = registry(temp.path());
        assert!(reg
            .invoke_tool(
                "read_file",
                json!({"path":".netrc"}),
                Arc::new(AtomicBool::new(false)),
            )
            .is_err());
        assert!(reg
            .invoke_tool(
                "read_file",
                json!({"path":"hello.txt"}),
                Arc::new(AtomicBool::new(false)),
            )
            .is_ok());
        let page = call(&reg, json!({})).unwrap();
        assert!(!names(&page).contains(&".netrc"));
    }

    fn registry(root: &Path) -> Registry {
        build_web_registry(ServerConfig::new(root, root.join("unused-state"))).unwrap()
    }

    fn call(registry: &Registry, args: Value) -> Result<Value, ToolFailure> {
        let result = registry.invoke_tool("list_files", args, Arc::new(AtomicBool::new(false)))?;
        Ok(serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap())
    }

    fn fixture(root: &Path) {
        for name in ["a.log", "b.txt", "c.log", "d.log", "e.log"] {
            fs::write(root.join(name), b"x").unwrap();
        }
    }

    fn next(page: &Value) -> &str {
        page["nextRevisionCursor"].as_str().unwrap()
    }

    fn names(page: &Value) -> Vec<&str> {
        page["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["name"].as_str().unwrap())
            .collect()
    }

    #[test]
    fn revision_cursor_walks_unchanged_filtered_pages_and_replays_read_safely() {
        let dir = tempfile::tempdir().unwrap();
        fixture(dir.path());
        let reg = registry(dir.path());
        let first = call(&reg, json!({"pattern":"*.log","limit":2})).unwrap();
        assert_eq!(names(&first), ["a.log", "c.log"]);
        assert_eq!(first["nextCursor"], "c.log");
        assert_eq!(first["nextOffset"], 2);
        let second = call(
            &reg,
            json!({"pattern":"*.log","limit":1,"revision_cursor":next(&first)}),
        )
        .unwrap();
        assert_eq!(names(&second), ["d.log"]);
        assert!(second["nextOffset"].is_null());
        let third = call(
            &reg,
            json!({"pattern":"*.log","limit":2,"revision_cursor":next(&second)}),
        )
        .unwrap();
        assert_eq!(names(&third), ["e.log"]);
        assert_eq!(third["truncated"], false);
        assert!(third["nextRevisionCursor"].is_null());
        let replay = call(
            &reg,
            json!({"pattern":"*.log","limit":1,"revision_cursor":next(&first)}),
        )
        .unwrap();
        assert_eq!(names(&replay), names(&second));
        assert!(!dir.path().join("unused-state").exists());
    }

    #[test]
    fn revision_cursor_rejects_mutation_and_directory_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("sub");
        fs::create_dir(&sub).unwrap();
        fixture(&sub);
        let reg = registry(dir.path());
        let first = call(&reg, json!({"path":"sub","limit":1})).unwrap();
        fs::write(sub.join("new.log"), b"x").unwrap();
        assert_eq!(
            call(&reg, json!({"path":"sub","revision_cursor":next(&first)})),
            Err(STALE_CURSOR)
        );
        let fresh = call(&reg, json!({"path":"sub","limit":1})).unwrap();
        fs::rename(&sub, dir.path().join("old")).unwrap();
        assert_eq!(
            call(&reg, json!({"path":"sub","revision_cursor":next(&fresh)})),
            Err(STALE_CURSOR)
        );
        fs::create_dir(&sub).unwrap();
        fixture(&sub);
        assert_eq!(
            call(&reg, json!({"path":"sub","revision_cursor":next(&fresh)})),
            Err(STALE_CURSOR)
        );
    }

    #[test]
    fn revision_cursor_rejects_malformed_cross_filter_cross_path_and_cross_registry() {
        let dir = tempfile::tempdir().unwrap();
        fixture(dir.path());
        let sub = dir.path().join("sub");
        fs::create_dir(&sub).unwrap();
        fixture(&sub);
        let reg = registry(dir.path());
        let first = call(&reg, json!({"pattern":"*.log","limit":1})).unwrap();
        let token = next(&first);
        assert_eq!(
            call(&reg, json!({"pattern":"*.txt","revision_cursor":token})),
            Err(INVALID_CURSOR)
        );
        assert_eq!(
            call(
                &reg,
                json!({"path":"sub","pattern":"*.log","revision_cursor":token})
            ),
            Err(INVALID_CURSOR)
        );
        for args in [
            json!({"revision_cursor":"not-a-token"}),
            json!({"revision_cursor":token,"offset":0}),
            json!({"revision_cursor":token,"cursor":"a.log"}),
            json!({"revision_cursor":42}),
        ] {
            assert_eq!(call(&reg, args), Err(ToolFailure::InvalidArguments));
        }
        assert_eq!(
            call(
                &registry(dir.path()),
                json!({"pattern":"*.log","revision_cursor":token})
            ),
            Err(STALE_CURSOR)
        );
        assert_eq!(
            call(
                &reg,
                json!({"revision_cursor":"r1:00000000000000000000000000000000"})
            ),
            Err(STALE_CURSOR)
        );
    }

    #[test]
    fn revision_cursor_capacity_is_bounded_and_eviction_is_explicit() {
        let dir = tempfile::tempdir().unwrap();
        fixture(dir.path());
        let reg = registry(dir.path());
        let first = call(&reg, json!({"limit":1})).unwrap();
        for _ in 0..MAX_REVISION_CURSORS {
            assert!(call(&reg, json!({"limit":1})).is_ok());
        }
        assert_eq!(
            call(&reg, json!({"revision_cursor":next(&first)})),
            Err(STALE_CURSOR)
        );
    }

    #[test]
    fn scanner_counts_hidden_entries_and_checks_byte_budget_and_midscan_cancellation() {
        let dir = tempfile::tempdir().unwrap();
        for name in [".env.a", ".env.b", ".env.c"] {
            fs::write(dir.path().join(name), b"x").unwrap();
        }
        assert_eq!(
            scan_directory(dir.path(), || false, 2, 1024),
            Err(SCAN_LIMIT)
        );
        assert!(scan_directory(dir.path(), || false, 3, 1024)
            .unwrap()
            .is_empty());
        fixture(dir.path());
        assert_eq!(scan_directory(dir.path(), || false, 20, 1), Err(SCAN_LIMIT));
        let flag = AtomicBool::new(false);
        let polls = AtomicUsize::new(0);
        assert_eq!(
            scan_directory(
                dir.path(),
                || {
                    if polls.fetch_add(1, Ordering::SeqCst) == 2 {
                        flag.store(true, Ordering::Release);
                    }
                    flag.load(Ordering::Acquire)
                },
                20,
                1024
            ),
            Err(ToolFailure::Backend)
        );
        assert_eq!(polls.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn scan_limit_counts_hidden_entries_without_partial_result() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir(&root).unwrap();
        for i in 0..=MAX_DIRECTORY_SCAN_ENTRIES {
            fs::File::create(root.join(format!(".env.{i:05}"))).unwrap();
        }
        let preview = registry(&root);
        assert_eq!(call(&preview, json!({"limit":1})), Err(SCAN_LIMIT));
        fs::remove_file(root.join(format!(".env.{:05}", MAX_DIRECTORY_SCAN_ENTRIES))).unwrap();
        let page = call(&preview, json!({"limit":1})).unwrap();
        assert_eq!(page["total"], 0);
        assert_eq!(page["entries"], json!([]));
        assert!(!root.join("state.sqlite3").exists());
    }
}
