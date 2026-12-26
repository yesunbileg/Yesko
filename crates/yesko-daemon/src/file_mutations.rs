use crate::{
    dispatch::{CallContext, Registry, Tool, ToolFailure},
    file_backups::BackupStore,
    read_capabilities::{verify_owner_root_path, workspace_path_denied},
};
use serde_json::{json, Value};
use std::{path::Path, sync::Arc};
use yesko_core::contract::mcp::{text_result, tools, validate_tool};
use yesko_core::platform::{
    file_identity::TEXT_BYTES,
    file_ops::{Fault, FaultCode, FileOps, EDIT_BLOCK_BYTES},
};

const TOOLS: [(&str, &str, &str); 5] = [
    ("create_directory", "Create a directory", "Create a directory and up to 64 missing parent directories in the workspace."),
    ("delete_file", "Delete a file", "Permanently delete one regular workspace file."),
    ("edit_block", "Edit a text file", "Replace an exact number of literal text matches in a UTF-8 workspace file. Optionally check its SHA-256 before editing."),
    ("move_file", "Move a file", "Move one regular workspace file on the same filesystem without replacing the destination."),
    ("write_file", "Write a text file", "Write up to 262144 UTF-8 bytes to a workspace file. Existing files require overwrite=true."),
];

pub(crate) fn register(
    registry: &mut Registry,
    root: &Path,
    backups: BackupStore,
    isolated_owner_root: bool,
) -> Result<(), &'static str> {
    let ops = Arc::new(FileOps::new(root).map_err(|_| "cannot pin workspace for file operations")?);
    let backups = Arc::new(backups);
    for (name, title, description) in TOOLS {
        let mut descriptor = tools()[name].clone();
        descriptor["title"] = json!(title);
        descriptor["description"] = json!(description);
        let ops = Arc::clone(&ops);
        let backups = Arc::clone(&backups);
        let root = root.to_owned();
        registry.register(Tool::new(
            descriptor,
            move |args| validate(name, args),
            move |args, context| {
                execute(
                    &ops,
                    &root,
                    &backups,
                    name,
                    &args,
                    context,
                    isolated_owner_root,
                )
            },
        )?)?;
    }
    Ok(())
}

fn validate(name: &str, args: &Value) -> Result<(), ToolFailure> {
    validate_tool(name, args).map_err(|_| ToolFailure::InvalidArguments)?;
    if ["path", "source", "destination"]
        .into_iter()
        .any(|key| args[key].as_str().is_some_and(|path| path.contains('\0')))
        || args["content"]
            .as_str()
            .is_some_and(|content| content.len() > TEXT_BYTES)
    {
        return Err(ToolFailure::InvalidArguments);
    }
    Ok(())
}

fn execute(
    ops: &FileOps,
    root: &Path,
    backups: &BackupStore,
    name: &str,
    args: &Value,
    context: &CallContext,
    isolated_owner_root: bool,
) -> Result<Value, ToolFailure> {
    let checked_path = |key: &str| {
        let path = Path::new(args[key].as_str().expect("validated path"));
        let target = ops
            .target_path(path)
            .map_err(|_| ToolFailure::PermissionRequired)?;
        if workspace_path_denied(&target, isolated_owner_root) {
            return Err(ToolFailure::PermissionRequired);
        }
        if isolated_owner_root {
            verify_owner_root_path(&target)?;
        }
        Ok(path)
    };
    let cancelled = || context.is_cancelled();
    let mut save = |backup: &_| backups.save(backup).map_err(Fault::from);
    let fault = |error| failure(name, error);
    let result = match name {
        "create_directory" => {
            let path = checked_path("path")?;
            let created = ops.create_directory(path, &cancelled).map_err(fault)?;
            json!({"path": args["path"], "created": created}).to_string()
        }
        "delete_file" => {
            let path = ops
                .delete_file(checked_path("path")?, &cancelled)
                .map_err(fault)?;
            format!("Deleted {}.", relative(root, &path))
        }
        "edit_block" => {
            let count = args["expectedReplacements"].as_f64().unwrap_or(1.0) as usize;
            let receipt = ops
                .edit_block(
                    checked_path("path")?,
                    args["oldString"].as_str().expect("validated oldString"),
                    args["newString"].as_str().expect("validated newString"),
                    args["expectedSha256"].as_str(),
                    count,
                    &mut save,
                    &cancelled,
                )
                .map_err(fault)?;
            json!({
                "path": receipt.path, "replacements": count,
                "previousSha256": receipt.previous_revision, "sha256": receipt.revision
            })
            .to_string()
        }
        "move_file" => {
            let receipt = ops
                .move_file_unversioned(
                    checked_path("source")?,
                    checked_path("destination")?,
                    &cancelled,
                )
                .map_err(fault)?;
            json!({"source": receipt.source, "destination": receipt.destination, "moved": receipt.moved}).to_string()
        }
        "write_file" => {
            let content = args["content"].as_str().expect("validated content");
            let receipt = ops
                .write_file(
                    checked_path("path")?,
                    content,
                    args["overwrite"].as_bool().unwrap_or(false),
                    &mut save,
                    &cancelled,
                )
                .map_err(fault)?;
            format!(
                "Wrote {} bytes to {}.",
                content.len(),
                relative(root, &receipt.path)
            )
        }
        _ => unreachable!("registered file mutation"),
    };
    Ok(text_result(&result))
}

fn relative<'a>(root: &Path, path: &'a Path) -> std::path::Display<'a> {
    path.strip_prefix(root).expect("confined path").display()
}

fn failure(name: &str, fault: Fault) -> ToolFailure {
    if fault.mutation_completed {
        return if name == "create_directory" {
            ToolFailure::DirectoriesPartiallyCreated
        } else {
            ToolFailure::PossiblyCompleted
        };
    }
    match (name, fault.code) {
        ("write_file", FaultCode::Conflict) => ToolFailure::External(
            "File already exists. Ask the user before replacing it, then set overwrite=true.",
        ),
        ("move_file", FaultCode::Conflict) => {
            ToolFailure::External("Destination already exists. Nothing was replaced.")
        }
        ("move_file", FaultCode::InvalidParams | FaultCode::Unsupported) => {
            ToolFailure::External("Use exact paths for a regular file on the same filesystem. Directories and symbolic links are not supported.")
        }
        ("edit_block", FaultCode::Conflict) => {
            ToolFailure::External("The literal match count differed from expectedReplacements. The file was not changed.")
        }
        ("edit_block", FaultCode::EditTooLarge) => ToolFailure::FileTooLarge { limit: EDIT_BLOCK_BYTES },
        ("create_directory", FaultCode::InvalidParams) => {
            ToolFailure::External("Use a directory path within the workspace, with at most 64 missing levels.")
        }
        (_, FaultCode::EditTooLarge) => ToolFailure::External("The existing file exceeds the backup size limit."),
        (_, FaultCode::InvalidParams | FaultCode::Unsupported) => {
            ToolFailure::External("The path or file type is not supported for this operation.")
        }
        (_, FaultCode::NotFound) => ToolFailure::NotFound,
        (_, FaultCode::StaleRevision) => {
            ToolFailure::External("The path or file revision changed. Recheck it before retrying.")
        }
        (_, FaultCode::Cancelled) => ToolFailure::External("Cancelled before publication."),
        _ => ToolFailure::Backend,
    }
}
