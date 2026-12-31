//! Shared tool catalog and workspace handlers; ingress owns authorization.
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use yesko_core::auth::session::{Capability, Effect};
use yesko_core::contract::mcp::{text_result, tools, validate_arguments, validate_native_read};
use yesko_core::platform::file_identity::{FileError, SnapshotId, VerifiedFiles, TEXT_BYTES};

use crate::{
    async_search::{self, AsyncSearch},
    dispatch::{CallContext, Registry, Tool, ToolFailure},
};

/// UTC with milliseconds, such as `2026-01-31T23:59:59.000Z`.
fn rfc3339_millis(time: std::time::SystemTime) -> String {
    let nanos = match time.duration_since(std::time::UNIX_EPOCH) {
        Ok(after) => after.as_nanos() as i128,
        Err(before) => -(before.duration().as_nanos() as i128),
    };
    let millis = nanos.div_euclid(1_000_000);
    let seconds = millis.div_euclid(1000);
    let day = seconds.div_euclid(86_400);
    let clock = seconds.rem_euclid(86_400);
    // Howard Hinnant's civil_from_days, counting from 0000-03-01.
    let shifted = day + 719_468;
    let era = shifted.div_euclid(146_097);
    let of_era = shifted.rem_euclid(146_097);
    let year_of_era = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * of_year + 2) / 153;
    let date = of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i128::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{date:02}T{:02}:{:02}:{:02}.{:03}Z",
        clock / 3600,
        clock / 60 % 60,
        clock % 60,
        millis.rem_euclid(1000)
    )
}

#[cfg(test)]
mod time_format_tests {
    use super::rfc3339_millis;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn formats_epoch_leap_day_and_earlier_times() {
        let at = |ms| rfc3339_millis(UNIX_EPOCH + Duration::from_millis(ms));
        assert_eq!(at(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(at(951_827_696_007), "2000-02-29T12:34:56.007Z");
        assert_eq!(at(1_798_761_599_999), "2026-12-31T23:59:59.999Z");
        assert_eq!(
            rfc3339_millis(UNIX_EPOCH - Duration::from_millis(1)),
            "1969-12-31T23:59:59.999Z"
        );
    }
}

/// Workspace and desktop capabilities available to authenticated Web clients.
pub(crate) const WEB_TOOL_IDS: [&str; 34] = [
    "app_launch",
    "app_list",
    "capture_screenshot",
    "create_directory",
    "delete_file",
    "desktop_click",
    "desktop_drag",
    "desktop_keyboard",
    "desktop_snapshot",
    "desktop_ui",
    "desktop_ui_action",
    "desktop_wait",
    "desktop_zoom",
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
    "window_action",
    "write_file",
];
pub(crate) fn capability(name: &str) -> Option<Capability> {
    let effect = match name {
        #[cfg(feature = "native-clipboard")]
        crate::desktop_clipboard::ID => Effect::Destructive,
        _ if crate::private_modules::IDS.contains(&name) => Effect::Write,
        _ if WEB_TOOL_IDS.contains(&name) => {
            let annotations = &tools().get(name)?["annotations"];
            if annotations["readOnlyHint"] == true {
                Effect::Read
            } else if annotations["destructiveHint"] == true {
                Effect::Destructive
            } else {
                Effect::Write
            }
        }
        _ => return None,
    };
    Some(Capability::new(name, effect).expect("static capability ID"))
}

pub(crate) const SYMLINK: &str =
    "[symlink] Path is or contains a symbolic link. Next: use the resolved target path.";

pub(crate) fn is_secret_path(path: &Path) -> bool {
    yesko_core::exec::search::is_sensitive_workspace_path(path)
}

pub(crate) fn workspace_path_denied(path: &Path, isolated_owner_root: bool) -> bool {
    if isolated_owner_root {
        yesko_core::exec::workspace_policy::is_isolated_owner_private_path(path)
    } else {
        is_secret_path(path)
    }
}

/// Check each logical component before following any path for I/O, including
/// when the leaf is absent. Callers still pin and revalidate actual objects.
pub(crate) fn verify_owner_root_path(path: &Path) -> Result<(), ToolFailure> {
    if workspace_path_denied(path, true) {
        return Err(ToolFailure::PermissionRequired);
    }
    let mut checked = PathBuf::from("/");
    for part in path.components() {
        let std::path::Component::Normal(name) = part else {
            continue;
        };
        checked.push(name);
        match fs::symlink_metadata(&checked) {
            Ok(meta) if !meta.file_type().is_symlink() => {}
            Ok(_) => return Err(ToolFailure::External(SYMLINK)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            _ => return Err(ToolFailure::PermissionRequired),
        }
    }
    Ok(())
}

pub(crate) fn resolve_read_target(
    root: &Path,
    raw: &str,
    allow_empty: bool,
    isolated_owner_root: bool,
) -> Result<PathBuf, ToolFailure> {
    if raw.contains('\0') || (!allow_empty && raw.is_empty()) {
        return Err(ToolFailure::InvalidArguments);
    }
    check_confined(root, &root.join(raw), isolated_owner_root)
}

fn check_confined(
    root: &Path,
    target: &Path,
    isolated_owner_root: bool,
) -> Result<PathBuf, ToolFailure> {
    if workspace_path_denied(target, isolated_owner_root) {
        return Err(ToolFailure::PermissionRequired);
    }
    if isolated_owner_root {
        verify_owner_root_path(target)?;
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
            return Err(ToolFailure::External(SYMLINK));
        }
        let canon_target = target.canonicalize().map_err(|_| ToolFailure::Backend)?;
        if !canon_target.starts_with(&canon_root)
            || workspace_path_denied(&canon_target, isolated_owner_root)
            || (isolated_owner_root && canon_target != target)
        {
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
            if !ca.starts_with(&canon_root)
                || (isolated_owner_root && (ca != ancestor || workspace_path_denied(&ca, true)))
            {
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
    isolated_owner_root: bool,
) -> VerifiedFiles<impl Fn(&Path) -> Result<PathBuf, FileError>> {
    VerifiedFiles::new(move |path: &Path| {
        let resolved =
            check_confined(&root, path, isolated_owner_root).map_err(|err| match err {
                ToolFailure::NotFound => FileError::NotFound,
                ToolFailure::InvalidArguments => FileError::InvalidParams,
                ToolFailure::External(SYMLINK) => FileError::Symlink,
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
        ToolFailure::External(message) => message,
        ToolFailure::PermissionRequired => "Permission denied.",
        ToolFailure::InvalidArguments | ToolFailure::InvalidParams(_) => "Invalid local path.",
        _ => "Could not read file.",
    }
}

fn batch_file_error(error: &FileError, accepted_bytes: usize) -> String {
    match error {
        FileError::NotFound => "File not found.".into(),
        FileError::Denied => "Permission denied.".into(),
        FileError::Symlink => SYMLINK.into(),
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
        FileError::Denied => ToolFailure::PermissionRequired,
        FileError::Symlink => ToolFailure::External(SYMLINK),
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
    isolated_logical_directory: Option<&Path>,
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
        let denied = match isolated_logical_directory {
            Some(logical) => workspace_path_denied(&logical.join(&name), true),
            None => is_secret_path(Path::new(&name)),
        };
        if denied {
            continue;
        }
        let file_type = entry.file_type().map_err(|_| ToolFailure::Backend)?;
        if isolated_logical_directory.is_some() && file_type.is_symlink() {
            continue;
        }
        let name = name.to_string_lossy().into_owned();
        retained_bytes = retained_bytes
            .saturating_add(name.capacity())
            .saturating_add(std::mem::size_of::<DirectoryEntry>());
        if retained_bytes > max_bytes {
            return Err(SCAN_LIMIT);
        }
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
        isolated_owner_root: bool,
        ctx: &CallContext,
        expected: Option<&SnapshotId>,
    ) -> Result<DirectorySnapshot, ToolFailure> {
        let verified = verified_read_files(root.to_path_buf(), isolated_owner_root);
        let (snapshot, scanned) = verified
            .with_directory(path, |directory, revision| -> Result<_, DirectoryFailure> {
                if ctx.is_cancelled() {
                    return Err(ToolFailure::Backend.into());
                }
                if expected.is_some_and(|value| value != &revision) {
                    return Err(STALE_CURSOR.into());
                }
                let cacheable = revision.is_settled();
                if let Some(entries) = self.0.lock().ok().filter(|_| cacheable).and_then(|cache| {
                    cache
                        .iter()
                        .find(|item| item.revision == revision)
                        .map(|item| Arc::clone(&item.entries))
                }) {
                    return Ok((DirectorySnapshot { revision, entries }, false));
                }
                let entries = scan_directory(
                    directory,
                    isolated_owner_root.then_some(path),
                    || ctx.is_cancelled(),
                    MAX_DIRECTORY_SCAN_ENTRIES,
                    MAX_DIRECTORY_SCAN_BYTES,
                )?;
                Ok((DirectorySnapshot { revision, entries }, true))
            })
            .map_err(|error| error.0)?;
        if scanned
            && snapshot.revision.is_settled()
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
    /// Set when the revision alone cannot prove the listing is unchanged.
    digest: Option<u64>,
    start: usize,
}

fn listing_digest(entries: &DirectoryEntries) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for (name, kind) in entries.iter() {
        std::hash::Hash::hash(&(name, kind), &mut hasher);
    }
    std::hash::Hasher::finish(&hasher)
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

// Compile once per list request. Wildcards operate on Unicode scalar values,
// while case folding remains ASCII-only, as in the original substring filter.
enum NameFilter<'a> {
    Contains(&'a [u8]),
    Glob(Vec<char>),
}

impl<'a> NameFilter<'a> {
    fn new(pattern: &'a str) -> Self {
        if pattern.contains(['*', '?']) {
            Self::Glob(pattern.chars().collect())
        } else {
            Self::Contains(pattern.as_bytes())
        }
    }

    fn matches(&self, name: &str) -> bool {
        let pattern = match self {
            Self::Contains(needle) => {
                return needle.is_empty()
                    || name
                        .as_bytes()
                        .windows(needle.len())
                        .any(|part| part.eq_ignore_ascii_case(needle))
            }
            Self::Glob(pattern) => pattern,
        };
        let mut rest = name.chars();
        let mut index = 0;
        let mut retry = None;
        while !rest.as_str().is_empty() {
            match pattern.get(index) {
                Some('*') => {
                    index += 1;
                    retry = Some((index, rest.clone()));
                }
                Some(c) if *c == '?' || c.eq_ignore_ascii_case(&rest.clone().next().unwrap()) => {
                    rest.next();
                    index += 1;
                }
                _ => {
                    let Some((after_star, matched)) = &mut retry else {
                        return false;
                    };
                    matched.next();
                    rest = matched.clone();
                    index = *after_star;
                }
            }
        }
        pattern[index..].iter().all(|c| *c == '*')
    }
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
    let mut descriptor = tools()[name].clone();
    if let Some((_, title, description)) = async_search::TOOLS.iter().find(|tool| tool.0 == name) {
        descriptor["title"] = json!(title);
        descriptor["description"] = json!(description);
    }
    if legacy {
        let schema = &mut descriptor["inputSchema"];
        match name {
            "list_files" => {
                let properties = schema["properties"]
                    .as_object_mut()
                    .expect("list properties");
                properties.retain(|key, _| matches!(key.as_str(), "path" | "limit" | "offset"));
                properties.insert("path".into(), json!({"type":"string","default":"."}));
                schema["required"] = json!([]);
            }
            "read_file" => {
                schema["properties"] = json!({"path":schema["properties"]["path"]});
            }
            _ => {}
        }
    }
    descriptor
}

fn validate_server_tool(
    name: &str,
    args: &Value,
    legacy: bool,
    schema: &Value,
) -> Result<(), ToolFailure> {
    if name == "search_text"
        && ["path", "pattern"]
            .iter()
            .filter_map(|key| args.get(key).and_then(Value::as_str))
            .any(|value| value.contains('\0'))
    {
        return Err(ToolFailure::InvalidArguments);
    }
    let native = matches!(
        name,
        "get_file_info" | "read_file" | "read_multiple_files" | "search_text"
    ) || (name == "list_files" && !legacy);
    let validated = if native {
        validate_native_read(name, schema, args)
    } else {
        validate_arguments(schema, args)
    };
    validated
        .map(|_| ())
        .map_err(|_| ToolFailure::InvalidArguments)
}

fn register_validated(
    reg: &mut Registry,
    name: &'static str,
    legacy: bool,
    handler: impl Fn(Value, &CallContext) -> Result<Value, ToolFailure> + Send + Sync + 'static,
) -> Result<(), &'static str> {
    let desc = descriptor_for(name, legacy);
    let schema = desc["inputSchema"].clone();
    let tool = Tool::new(
        desc,
        move |args| validate_server_tool(name, args, legacy, &schema),
        handler,
    )?;
    reg.register(tool)
}

/// Register workspace capabilities for the Web ingress. The legacy flag
/// selects the authorized v1 wire projection (including whole-file read budget);
/// authorization and concurrency gates belong to the registry.
pub(crate) fn register_shared(
    reg: &mut Registry,
    search: AsyncSearch,
    image_worker: Option<PathBuf>,
    legacy: bool,
    isolated_owner_root: bool,
) -> Result<(), &'static str> {
    let root = Arc::new(search.root.clone());

    // A. get_file_info — verified metadata only; never read bytes from the target.
    {
        let root = Arc::clone(&root);
        register_validated(reg, "get_file_info", legacy, move |args, ctx| {
            if ctx.is_cancelled() {
                return Err(ToolFailure::Backend);
            }
            let raw = args["path"].as_str().ok_or(ToolFailure::InvalidArguments)?;
            let confined = resolve_read_target(&root, raw, false, isolated_owner_root)?;
            let info = verified_read_files(root.as_ref().clone(), isolated_owner_root)
                .get_info(&confined)
                .map_err(map_file_error)?;
            Ok(json_text(
                json!({
                    "type": info.kind,
                    "sizeBytes": info.size_bytes,
                    "modifiedAt": rfc3339_millis(info.modified_at)
                }),
                legacy,
            ))
        })?;
    }

    // 2. list_files
    {
        let root = Arc::clone(&root);
        let directories = DirectoryCache::default();
        let revision_cursors = RevisionCursors::default();
        register_validated(reg, "list_files", legacy, move |args, ctx| {
            if ctx.is_cancelled() {
                return Err(ToolFailure::Backend);
            }
            let raw = args.get("path").and_then(Value::as_str).unwrap_or(".");
            let revision_token = args.get("revision_cursor").and_then(Value::as_str);
            let confined =
                resolve_read_target(&root, raw, !legacy, isolated_owner_root).map_err(|error| {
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
                isolated_owner_root,
                ctx,
                continuation.as_ref().map(|cursor| &cursor.revision),
            )?;
            let start = if let Some(ref continuation) = continuation {
                if continuation
                    .digest
                    .is_some_and(|digest| digest != listing_digest(&snapshot.entries))
                {
                    return Err(STALE_CURSOR);
                }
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
            let mut next_start = start;
            let remaining = &snapshot.entries[start..];
            let total = if let Some(pattern) = pattern {
                let filter = NameFilter::new(pattern);
                let mut count = 0;
                for (index, (name, kind)) in remaining.iter().enumerate() {
                    if ctx.is_cancelled() {
                        return Err(ToolFailure::Backend);
                    }
                    if filter.matches(name) {
                        if count >= skip && page.len() < limit {
                            page.push(json!({"name": name, "kind": kind}));
                            next_start = start + index + 1;
                        }
                        count += 1;
                    }
                }
                count
            } else {
                // The snapshot already contains only visible entries in cursor order.
                for (name, kind) in remaining.iter().skip(skip).take(limit) {
                    if ctx.is_cancelled() {
                        return Err(ToolFailure::Backend);
                    }
                    page.push(json!({"name": name, "kind": kind}));
                }
                next_start += skip.min(remaining.len()) + page.len();
                remaining.len()
            };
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
                Some(
                    revision_cursors.issue(RevisionCursor {
                        path: confined.clone(),
                        pattern: pattern.map(str::to_owned),
                        digest: (!snapshot.revision.is_settled())
                            .then(|| listing_digest(&snapshot.entries)),
                        revision: snapshot.revision,
                        start: next_start,
                    })?,
                )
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
        register_validated(reg, "read_multiple_files", legacy, move |args, ctx| {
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
                match resolve_read_target(&root, path, false, isolated_owner_root) {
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
                    verified_read_files(root.as_ref().clone(), isolated_owner_root)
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
        register_validated(reg, "read_file", legacy, move |args, ctx| {
            if ctx.is_cancelled() {
                return Err(ToolFailure::Backend);
            }
            let raw = args
                .get("path")
                .and_then(Value::as_str)
                .ok_or(ToolFailure::InvalidArguments)?;
            let confined = resolve_read_target(&root, raw, false, isolated_owner_root)?;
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

            let vf = verified_read_files(root.as_ref().clone(), isolated_owner_root);

            if !legacy && yesko_core::contract::mcp::uses_donor_line_range(&args) {
                // Validated against the safe-integer donor contract before
                // dispatch. The bounded read uses the identical file guard.
                let offset = args["offset"].as_f64().unwrap_or(0.0) as i64;
                let length = args["length"].as_f64().unwrap_or(100.0) as usize;
                let page = vf
                    .read_text_range(&confined, offset, length, TEXT_BYTES)
                    .map_err(map_file_error)?;
                return Ok(json_text(
                    json!({
                        "path": raw,
                        "offset": page.offset,
                        "length": page.length,
                        "totalLines": page.total_lines,
                        "text": page.text,
                        "nextOffset": page.next_offset,
                        "truncated": page.truncated
                    }),
                    false,
                ));
            }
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
        register_validated(reg, "search_text", legacy, move |args, ctx| {
            if ctx.is_cancelled() {
                return Err(ToolFailure::Backend);
            }
            let found =
                crate::search_capability::search_text(&root, &args, ctx, isolated_owner_root)?;
            Ok(json_text(found, legacy))
        })?;
    }

    {
        let root = Arc::clone(&root);
        register_validated(reg, "view_image", legacy, move |args, ctx| {
            use yesko_core::platform::image_preview::{Decoder, MAX_IMAGE_BYTES};
            if ctx.is_cancelled() {
                return Err(ToolFailure::Backend);
            }
            let raw = args["path"].as_str().ok_or(ToolFailure::InvalidArguments)?;
            let confined = resolve_read_target(&root, raw, false, isolated_owner_root)?;
            let worker = image_worker
                .as_ref()
                .filter(|p| p.is_absolute())
                .ok_or(ToolFailure::Backend)?;
            let bytes = verified_read_files(root.as_ref().clone(), isolated_owner_root)
                .read_bounded_file(&confined, MAX_IMAGE_BYTES)
                .map_err(map_file_error)?;
            let block = Decoder::new(worker).image_content(&bytes).map_err(|_| {
                ToolFailure::InvalidParams("Image could not be decoded by the trusted worker.")
            })?;
            if ctx.is_cancelled() {
                return Err(ToolFailure::Backend);
            }
            let mut reply = json!({"content":[{"type":block.kind,"mimeType":block.mime_type}]});
            reply["content"][0]["data"] = Value::String(block.data);
            Ok(reply)
        })?;
    }

    let confined_search = search.fixed_directories.is_some();
    let search = Arc::new(search);
    for (name, _, _) in async_search::TOOLS {
        let search = Arc::clone(&search);
        let handle = move |args: Value, ctx: &CallContext| search.call(name, &args, ctx);
        if confined_search && name == "search_start" {
            let mut descriptor = descriptor_for(name, legacy);
            descriptor["description"] = json!(async_search::CONFINED_SEARCH_DESCRIPTION);
            let schema = descriptor["inputSchema"].clone();
            reg.register(Tool::new(
                descriptor,
                move |args| validate_server_tool(name, args, legacy, &schema),
                handle,
            )?)?;
        } else {
            register_validated(reg, name, legacy, handle)?;
        }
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

    #[test]
    fn read_descriptors_keep_actionable_catalog_descriptions() {
        for (name, purpose) in [
            ("get_file_info", "metadata"),
            ("list_files", "directory"),
            ("read_file", "UTF-8"),
            ("read_multiple_files", "per-file"),
            ("search_text", "matches"),
            ("view_image", "image"),
        ] {
            for legacy in [false, true] {
                let descriptor = descriptor_for(name, legacy);
                let description = descriptor["description"].as_str().unwrap();
                assert!(description.contains(purpose), "{name}: {description}");
                assert_eq!(descriptor["description"], tools()[name]["description"]);
            }
        }
    }

    #[test]
    fn native_reads_keep_byte_limits_and_unsigned_integer_arguments() {
        let listing = descriptor_for("list_files", false);
        let schema = &listing["inputSchema"];
        for args in [
            json!({"limit":1.0}),
            json!({"path":"é".repeat(1025)}),
            json!({"pattern":"é".repeat(129)}),
            json!({"offset":9_007_199_254_740_992_u64}),
        ] {
            assert_eq!(
                validate_server_tool("list_files", &args, false, schema),
                Err(ToolFailure::InvalidArguments)
            );
        }
        let args = json!({"limit":1,"path":"é".repeat(1024),"pattern":"é".repeat(128)});
        assert!(validate_server_tool("list_files", &args, false, schema).is_ok());
        let listing = descriptor_for("list_files", true);
        assert!(validate_server_tool(
            "list_files",
            &json!({"limit":1.0,"path":"é".repeat(2049)}),
            true,
            &listing["inputSchema"],
        )
        .is_ok());
    }

    #[test]
    fn legacy_file_projection_keeps_its_schema_and_result() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("test.txt"), "legacy text").unwrap();
        let mut registry = Registry::new();
        register_shared(
            &mut registry,
            AsyncSearch {
                root: dir.path().into(),
                state: dir.path().join("unused-state"),
                worker: PathBuf::new(),
                fixed_directories: None,
            },
            None,
            true,
            false,
        )
        .unwrap();
        let list = descriptor_for("list_files", true);
        assert_eq!(
            list["inputSchema"],
            json!({
                "type":"object",
                "properties":{
                    "path":{"type":"string","default":"."},
                    "limit":{"type":"integer","minimum":1,"maximum":200,"default":100},
                    "offset":{"type":"integer","minimum":0,"maximum":9007199254740991_u64,"default":0}
                },
                "required":[], "additionalProperties":false
            })
        );
        assert_eq!(
            call(&registry, json!({"pattern":"*.txt"})),
            Err(ToolFailure::InvalidArguments)
        );
        let page = call(&registry, json!({})).unwrap();
        assert_eq!(page["entries"][0]["name"], "test.txt");
        assert!(page.get("nextRevisionCursor").is_none());

        let read = |args| registry.invoke_tool("read_file", args, Arc::new(AtomicBool::new(false)));
        assert_eq!(
            read(json!({"path":"test.txt","start_line":1})),
            Err(ToolFailure::InvalidArguments)
        );
        let response = read(json!({"path":"test.txt"})).unwrap();
        let payload: Value =
            serde_json::from_str(response["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(payload["content"], "legacy text");
        assert!(payload.get("start_line").is_none());
    }

    #[test]
    fn web_read_file_preserves_donor_line_paging_and_native_paging() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("fixture.txt"), "first\r\nsecond\nthird").unwrap();
        let reg = registry(dir.path());
        let read = |args| {
            let reply = reg.invoke_tool("read_file", args, Arc::new(AtomicBool::new(false)))?;
            Ok::<Value, ToolFailure>(
                serde_json::from_str(reply["content"][0]["text"].as_str().unwrap()).unwrap(),
            )
        };

        let page = read(json!({"path":"fixture.txt","offset":-2,"length":1.0})).unwrap();
        assert_eq!(
            page,
            json!({"path":"fixture.txt","offset":1,"length":1,"totalLines":3,
                "text":"second\n","nextOffset":2,"truncated":true})
        );
        let tail = read(json!({"path":"fixture.txt","offset":page["nextOffset"]})).unwrap();
        assert_eq!(tail["text"], "third");
        assert_eq!(tail["nextOffset"], Value::Null);
        let first = read(json!({"path":"fixture.txt","length":1})).unwrap();
        assert_eq!(first["offset"], 0);
        assert_eq!(first["text"], "first\r\n");

        let native = read(json!({"path":"fixture.txt","start_line":2,"line_count":1})).unwrap();
        assert_eq!(native["content"], "second\n");
        assert_eq!(native["next_line"], 3);
        assert_eq!(
            read(json!({"path":"fixture.txt","offset":-1,"byte_offset":1})),
            Err(ToolFailure::InvalidArguments)
        );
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
    fn name_filters_preserve_unicode_and_glob_backtracking() {
        for (pattern, name, expected) in [
            ("", "abc", true),
            ("Ab", "xABxy", true),
            ("?", "雪", true),
            ("*ab?d", "aabAb雪D", true),
            ("**a*b*", "ab", true),
            ("*?", "", false),
            ("?", "a雪", false),
            ("Ä", "ä", false),
            ("*x", "a*", false),
            ("a*b", "a*b", true),
        ] {
            assert_eq!(
                NameFilter::new(pattern).matches(name),
                expected,
                "{pattern} {name}"
            );
        }
    }

    #[test]
    fn unfiltered_offset_and_revision_share_order_and_remaining_count() {
        let dir = tempfile::tempdir().unwrap();
        fixture(dir.path());
        let reg = registry(dir.path());
        let first = call(&reg, json!({"offset":2,"limit":2})).unwrap();
        assert_eq!(names(&first), ["c.log", "d.log"]);
        assert_eq!(first["total"], 5);
        assert_eq!(first["nextOffset"], 4);
        let last = call(&reg, json!({"revision_cursor":next(&first)})).unwrap();
        assert_eq!(names(&last), ["e.log"]);
        assert_eq!(last["total"], 1);
        assert_eq!(last["truncated"], false);
        let beyond = call(&reg, json!({"offset":99})).unwrap();
        assert!(names(&beyond).is_empty());
        assert_eq!(beyond["total"], 5);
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
            scan_directory(dir.path(), None, || false, 2, 1024),
            Err(SCAN_LIMIT)
        );
        assert!(scan_directory(dir.path(), None, || false, 3, 1024)
            .unwrap()
            .is_empty());
        fixture(dir.path());
        assert_eq!(
            scan_directory(dir.path(), None, || false, 20, 1),
            Err(SCAN_LIMIT)
        );
        let flag = AtomicBool::new(false);
        let polls = AtomicUsize::new(0);
        assert_eq!(
            scan_directory(
                dir.path(),
                None,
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
