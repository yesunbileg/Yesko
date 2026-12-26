//! Pure rename rules from OMNI/docs/MIGRATION.md, not a client file parser.
//! Only the documented old names are recognized. Runtime owners apply the
//! edits to the actual schema and retain original settings for rollback.
use std::collections::BTreeSet;

/// An exact edit to the documented executable or Python module token. All
/// other arguments must remain unchanged; do not evaluate a shell string.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommandEdit {
    Executable(&'static str),
    Argument {
        index: usize,
        replacement: &'static str,
    },
}

pub fn command_edit(executable: &str, args: &[&str]) -> Option<CommandEdit> {
    match executable {
        "agentic-os-mcp" => Some(CommandEdit::Executable("OmniMCP")),
        "python" if args.starts_with(&["-m", "agentic_os_mcp"]) => Some(CommandEdit::Argument {
            index: 1,
            replacement: "omnimcp",
        }),
        _ => None,
    }
}

/// Exact server-key rewrite, not a substring substitution.
pub fn server_key_edit(key: &str) -> Option<&'static str> {
    (key == "agentic-os-mcp").then_some("omnimcp")
}

/// For clients using the documented `mcp__<server>__<tool>` convention only.
pub fn qualified_tool_edit(name: &str) -> Option<String> {
    let suffix = name.strip_prefix("mcp__agentic-os-mcp__")?;
    if suffix.is_empty() {
        return None;
    }
    Some(format!("mcp__omnimcp__{suffix}"))
}

/// How to handle an old environment variable. Existing new keys win even
/// if their associated value is empty. No value is passed into this module.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnvDisposition {
    MoveOriginal,
    KeepExistingNew,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnvEdit {
    pub old: String,
    pub new: String,
    pub disposition: EnvDisposition,
}

/// Input is the set of names in one original configuration scope. Apply
/// these edits transactionally within that scope, removing the old key in
/// either case. For MoveOriginal, move its original value without logging it.
/// For KeepExistingNew, leave the new value unchanged. Capture original state
/// via the owning runtime before applying; these edits alone are not rollback
/// receipts. Ordering is deterministic and duplicate names are deduplicated.
/// Any migration warning must contain names only, never values.
pub fn environment_edits<'a>(names: impl IntoIterator<Item = &'a str>) -> Vec<EnvEdit> {
    let present: BTreeSet<&str> = names.into_iter().collect();
    present
        .iter()
        .filter_map(|&old| {
            let suffix = old.strip_prefix("AGENTIC_OS_")?;
            let new = format!("OMNIMCP_{suffix}");
            let disposition = if present.contains(new.as_str()) {
                EnvDisposition::KeepExistingNew
            } else {
                EnvDisposition::MoveOriginal
            };
            Some(EnvEdit {
                old: old.to_owned(),
                new,
                disposition,
            })
        })
        .collect()
}
