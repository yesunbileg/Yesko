//! SQLite schema migration for the two independent legacy state databases.
//! No process recovery, credential import, or provider calls are performed.
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use serde_json::{json, Value};
use std::{fs, io, path::Path, time::Duration};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn invalid(message: &'static str) -> Box<dyn std::error::Error + Send + Sync> {
    io::Error::new(io::ErrorKind::InvalidData, message).into()
}

#[derive(Clone, Copy, Debug)]
pub enum DatabaseKind {
    Omni,
    Workspace,
}

/// Open the original filename in a private, current-user-owned directory.
/// The caller must control the directory and its ancestors and coordinate
/// with the existing owner before taking over runtime state operations.
#[cfg(unix)]
pub fn open_private(root: &Path, kind: DatabaseKind) -> Result<Connection> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
    // SAFETY: geteuid has no arguments and does not modify memory.
    let uid = unsafe { libc::geteuid() };
    let check = |metadata: &fs::Metadata, directory: bool| -> Result<()> {
        let correct_type = if directory {
            metadata.is_dir()
        } else {
            metadata.is_file()
        };
        if !correct_type
            || metadata.uid() != uid
            || metadata.mode() & 0o077 != 0
            || (!directory && metadata.nlink() != 1)
        {
            return Err(invalid("unsafe state path permissions or type"));
        }
        Ok(())
    };
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(root)?;
    check(&fs::symlink_metadata(root)?, true)?;
    let name = match kind {
        DatabaseKind::Omni => "state.sqlite3",
        DatabaseKind::Workspace => "state.sqlite",
    };
    let file = root.join(name);
    let handle = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&file)?;
    check(&handle.metadata()?, false)?;
    for suffix in ["-wal", "-shm", "-journal"] {
        match fs::symlink_metadata(root.join(format!("{name}{suffix}"))) {
            Ok(meta) => check(&meta, false)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
    }
    let mut db = Connection::open(&file)?;
    match kind {
        DatabaseKind::Omni => migrate_omni(&mut db)?,
        DatabaseKind::Workspace => migrate_workspace(&mut db)?,
    }
    Ok(db)
}

fn has_table(db: &Connection, name: &str) -> rusqlite::Result<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
        [name],
        |r| r.get(0),
    )
}

fn configure(db: &Connection, workspace: bool) -> Result<()> {
    db.busy_timeout(Duration::from_secs(5))?;
    db.pragma_update(None, "journal_mode", "WAL")?;
    db.pragma_update(None, "synchronous", "FULL")?;
    db.pragma_update(None, "foreign_keys", if workspace { "ON" } else { "OFF" })?;
    Ok(())
}

/// Idempotent, additive migration; legacy process identities are not executed.
pub fn migrate_omni(db: &mut Connection) -> Result<()> {
    if has_table(db, "tasks")? || has_table(db, "workspace_history")? {
        return Err(invalid("workspace database supplied to Omni migration"));
    }
    configure(db, false)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(include_str!("omni.sql"))?;
    let columns: Vec<String> = {
        let mut stmt = tx.prepare("PRAGMA table_info(jobs)")?;
        let rows = stmt.query_map([], |r| r.get(1))?;
        rows.collect::<rusqlite::Result<_>>()?
    };
    for (name, sql) in [
        ("pid", "ALTER TABLE jobs ADD COLUMN pid INTEGER"),
        ("pgid", "ALTER TABLE jobs ADD COLUMN pgid INTEGER"),
        (
            "create_time",
            "ALTER TABLE jobs ADD COLUMN create_time REAL",
        ),
    ] {
        if !columns
            .iter()
            .any(|column| column.eq_ignore_ascii_case(name))
        {
            tx.execute_batch(sql)?;
        }
    }
    tx.execute_batch(include_str!("omni_backfill.sql"))?;
    tx.commit()?;
    Ok(())
}

/// Retain the actual surviving checkpoint, never synthesize earlier revisions.
pub fn migrate_workspace(db: &mut Connection) -> Result<()> {
    if has_table(db, "jobs")? || has_table(db, "auth_blocks")? {
        return Err(invalid("Omni database supplied to workspace migration"));
    }
    configure(db, true)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(include_str!("workspace.sql"))?;
    tx.execute(
        "INSERT OR IGNORE INTO workspace_meta(task_id) SELECT id FROM tasks",
        [],
    )?;
    let legacy: Vec<(String, i64, String, String, String)> = {
        let mut stmt = tx.prepare("SELECT id,revision,checkpoint,state,updated FROM tasks t WHERE NOT EXISTS(SELECT 1 FROM workspace_history h WHERE h.task_id=t.id)")?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })?;
        rows.collect::<rusqlite::Result<_>>()?
    };
    for (task, revision, raw, state, updated) in legacy {
        let checkpoint: Value = serde_json::from_str(&raw)?;
        if !checkpoint.is_object() {
            return Err(invalid("invalid workspace checkpoint"));
        }
        let evidence = match checkpoint.get("evidence") {
            None | Some(Value::Null) => vec![],
            Some(Value::Array(entries)) => entries
                .iter()
                .map(|path| json!({"path": path, "status": "unverified"}))
                .collect(),
            _ => return Err(invalid("invalid legacy evidence")),
        };
        tx.execute(
            "UPDATE workspace_meta SET evidence=?1 WHERE task_id=?2",
            params![serde_json::to_string(&evidence)?, task],
        )?;
        let raw_plan: String = tx.query_row(
            "SELECT plan FROM workspace_meta WHERE task_id=?1",
            [&task],
            |r| r.get(0),
        )?;
        let plan: Value = serde_json::from_str(&raw_plan)?;
        let snapshot =
            json!({"checkpoint": checkpoint, "state": state, "plan": plan, "evidence": evidence});
        tx.execute("INSERT INTO workspace_history(task_id,revision,kind,snapshot,created) VALUES(?1,?2,'legacy_checkpoint',?3,?4)", params![task, revision, serde_json::to_string(&snapshot)?, updated])?;
        let events: Vec<(String, String, String)> = {
            let mut stmt = tx.prepare("SELECT tool,started,details FROM events WHERE task_id=?1 AND status='succeeded' ORDER BY rowid")?;
            let rows = stmt.query_map([&task], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        for (tool, started, raw) in events {
            let details: Value = serde_json::from_str(&raw)?;
            if let Some(observations) = details.get("observations").and_then(Value::as_array) {
                for observation in observations {
                    replay(&tx, &task, &tool, &started, observation)?;
                }
            } else {
                replay(&tx, &task, &tool, &started, &details)?;
            }
        }
    }
    tx.commit()?;
    Ok(())
}

fn exit_code(value: Option<&Value>) -> Option<i64> {
    let number = match value? {
        Value::Number(n) => n.as_f64()?,
        Value::Bool(b) => {
            if *b {
                1.0
            } else {
                0.0
            }
        }
        Value::String(s) if !s.is_empty() => {
            let s = s.trim();
            if s.is_empty() {
                0.0
            } else {
                s.parse::<f64>().ok()?
            }
        }
        _ => return None,
    };
    if number.is_finite()
        && number.fract() == 0.0
        && number >= i64::MIN as f64
        && number < -(i64::MIN as f64)
    {
        Some(number as i64)
    } else {
        None
    }
}

fn replay(tx: &Transaction<'_>, task: &str, tool: &str, started: &str, o: &Value) -> Result<()> {
    let start_kind = match tool {
        "run_long_command" => Some("long_command"),
        "process_start" => Some("process"),
        "search_start" => Some("search"),
        "process_output" | "process_sessions" | "process_stop" | "search_results"
        | "search_stop" => None,
        _ => return Ok(()),
    };
    let running = o.get("running").and_then(Value::as_bool);
    let stopped = o.get("stopped").and_then(Value::as_bool) == Some(true);
    if running.is_none() && !stopped {
        return Ok(());
    }
    let Some(id) = o.get("id").and_then(Value::as_str) else {
        return Ok(());
    };
    let bytes = id.as_bytes();
    if bytes.len() != 21
        || !(id.starts_with("ud-p-") || id.starts_with("ud-s-"))
        || !bytes[5..]
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    {
        return Ok(());
    }
    let old: Option<(String, String, String)> = tx
        .query_row(
            "SELECT kind,state,observed FROM workspace_jobs WHERE task_id=?1 AND id=?2",
            params![task, id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    if old
        .as_ref()
        .is_some_and(|(_, _, observed)| observed.as_str() > started)
    {
        return Ok(());
    }
    let Some(kind) = old
        .as_ref()
        .map(|(kind, _, _)| kind.as_str())
        .or(start_kind)
    else {
        return Ok(());
    };
    let exit = exit_code(o.get("exitCode"));
    let mut state = if running == Some(true) {
        "running"
    } else if stopped {
        "stopped"
    } else {
        "unknown"
    };
    if running == Some(false) {
        state = match (o.get("state").and_then(Value::as_str), kind, exit) {
            (Some("cancelled"), _, _) => "cancelled",
            (Some("failed"), _, _) => "failed",
            (_, "search", Some(0 | 1)) | (_, "long_command", Some(0)) => "completed",
            (_, "search" | "long_command", Some(_)) => "failed",
            (_, "process", _) if state != "stopped" => "exited_unknown",
            _ => state,
        };
    }
    if old.as_ref().is_some_and(|(_, old_state, _)| {
        matches!(
            old_state.as_str(),
            "completed" | "failed" | "cancelled" | "stopped" | "reviewed_unknown"
        )
    }) && matches!(state, "running" | "unknown" | "exited_unknown")
    {
        return Ok(());
    }
    tx.execute("INSERT INTO workspace_jobs(task_id,id,kind,state,exit_code,observed) VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(task_id,id) DO UPDATE SET state=excluded.state,exit_code=excluded.exit_code,observed=excluded.observed", params![task, id, kind, state, exit, started])?;
    Ok(())
}
