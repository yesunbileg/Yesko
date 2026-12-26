//! Bounded, local/Web shared read-only text search. No shell or background worker.
//! This is the synchronous counterpart to `search_start` and `search_results`.
use crate::{
    dispatch::{CallContext, ToolFailure},
    read_capabilities::{resolve_read_target, verified_read_files, workspace_path_denied},
};
use serde_json::{json, Value};
use std::{collections::VecDeque, fs, path::Path};

const MAX_DEPTH: usize = 8;
const MAX_DIRECTORIES: usize = 64;
const MAX_ENTRIES: usize = 1024;
const MAX_FILES: usize = 256;
const MAX_SCANNED_BYTES: usize = 2 * 1024 * 1024;
const MAX_FILE_BYTES: usize = 32 * 1024;
const MAX_LINE_CHARS: usize = 300;

pub(crate) fn search_text(
    root: &Path,
    args: &Value,
    ctx: &CallContext,
    isolated_owner_root: bool,
) -> Result<Value, ToolFailure> {
    let raw = args.get("path").and_then(Value::as_str).unwrap_or(".");
    let start = resolve_read_target(root, raw, true, isolated_owner_root)?;
    if !start.is_dir() {
        return Err(ToolFailure::InvalidParams("path must be a directory."));
    }
    let needle = args["pattern"]
        .as_str()
        .ok_or(ToolFailure::InvalidArguments)?;
    let insensitive = args
        .get("ignore_case")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let needle = if insensitive {
        needle.to_lowercase()
    } else {
        needle.to_owned()
    };
    let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(50) as usize;

    let mut dirs = VecDeque::from([(start, 0usize)]);
    let mut directories = 0usize;
    let mut entries = 0usize;
    let mut scanned_files = 0usize;
    let mut scanned_bytes = 0usize;
    let mut budget_used = 0usize;
    let mut skipped_files = 0usize;
    let mut matches = Vec::new();
    let mut truncated = false;
    let vf = verified_read_files(root.to_owned(), isolated_owner_root);

    'walk: while let Some((dir, depth)) = dirs.pop_front() {
        if ctx.is_cancelled() {
            return Err(ToolFailure::Backend);
        }
        if directories >= MAX_DIRECTORIES {
            truncated = true;
            break;
        }
        directories += 1;
        let remaining = MAX_ENTRIES - entries;
        // Bound enumeration and use the pinned directory, not a re-opened path.
        let (mut children, overflow) =
            vf.with_directory(&dir, |pinned, _| -> Result<_, ToolFailure> {
                let mut children = Vec::new();
                let mut overflow = false;
                for (index, entry) in fs::read_dir(pinned)
                    .map_err(|_| ToolFailure::Backend)?
                    .enumerate()
                {
                    if ctx.is_cancelled() {
                        return Err(ToolFailure::Backend);
                    }
                    if index >= remaining {
                        overflow = true;
                        break;
                    }
                    let entry = entry.map_err(|_| ToolFailure::Backend)?;
                    children.push((
                        entry.file_name(),
                        entry.file_type().map_err(|_| ToolFailure::Backend)?,
                    ));
                }
                Ok((children, overflow))
            })?;
        entries += children.len();
        truncated |= overflow;
        children.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, kind) in children {
            if ctx.is_cancelled() {
                return Err(ToolFailure::Backend);
            }
            let path = dir.join(&name);
            // Do not scan hidden dot files or secret/config/credential paths.
            if name.to_string_lossy().starts_with('.')
                || workspace_path_denied(&path, isolated_owner_root)
            {
                continue;
            }
            // Never follow symlink directories or files.
            if kind.is_symlink() {
                continue;
            }
            if kind.is_dir() {
                if depth < MAX_DEPTH {
                    if let Ok(verified) = resolve_read_target(
                        root,
                        &path.to_string_lossy(),
                        false,
                        isolated_owner_root,
                    ) {
                        if verified == path {
                            dirs.push_back((verified, depth + 1));
                        } else {
                            truncated = true;
                        }
                    } else {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
                continue;
            }
            if !kind.is_file() {
                continue;
            }
            if scanned_files >= MAX_FILES || budget_used >= MAX_SCANNED_BYTES {
                truncated = true;
                break 'walk;
            }
            scanned_files += 1;
            let Ok(verified) =
                resolve_read_target(root, &path.to_string_lossy(), false, isolated_owner_root)
            else {
                truncated = true;
                skipped_files += 1;
                continue;
            };
            if verified != path {
                truncated = true;
                skipped_files += 1;
                continue;
            }
            let allowance = MAX_FILE_BYTES.min(MAX_SCANNED_BYTES - budget_used);
            // Charge failed reads conservatively, including races.
            let bytes = match vf.read_bounded_file(&verified, allowance) {
                Ok(bytes) => bytes,
                Err(_) => {
                    budget_used += allowance;
                    skipped_files += 1;
                    truncated = true;
                    continue;
                }
            };
            budget_used += bytes.len();
            scanned_bytes += bytes.len();
            let Ok(text) = std::str::from_utf8(&bytes) else {
                skipped_files += 1;
                continue;
            };
            if text.contains('\0') {
                skipped_files += 1;
                continue;
            }
            let Some(relative) = verified.strip_prefix(root).ok().and_then(Path::to_str) else {
                continue;
            };
            for (i, line) in text.lines().enumerate() {
                if ctx.is_cancelled() {
                    return Err(ToolFailure::Backend);
                }
                let hit = if insensitive {
                    line.to_lowercase().contains(&needle)
                } else {
                    line.contains(&needle)
                };
                if hit {
                    matches.push(json!({
                        "path": relative,
                        "line": i + 1,
                        "text": line.chars().take(MAX_LINE_CHARS).collect::<String>()
                    }));
                    if matches.len() >= limit {
                        truncated = true;
                        break 'walk;
                    }
                }
            }
        }
    }
    Ok(json!({
        "matches": matches,
        "scannedFiles": scanned_files,
        "scannedBytes": scanned_bytes,
        "skippedFiles": skipped_files,
        "truncated": truncated
    }))
}
