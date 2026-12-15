use crate::events_runtime::{artifact_id, now, Fault, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};

pub const BUDGET: usize = 16 * 1024;
pub const DIAGNOSTIC_BUDGET: u64 = 64 * 1024 * 1024;

/// Serialized by the caller/worker; no job or process lifecycle ownership.
pub struct State {
    root: PathBuf,
    db: Connection,
    _worker_lock: File,
}
impl State {
    pub fn open(root: &Path) -> Result<Self> {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700).create(root)?;
        let root = crate::events_runtime::retention::trusted_root(root)?;
        let worker_lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(root.join("worker.lock"))?;
        crate::events_runtime::retention::private_file(&worker_lock.metadata()?)?;
        if unsafe { libc::flock(worker_lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(Fault::new("busy", "Worker state lock unavailable"));
        }
        builder.create(root.join("artifacts"))?;
        crate::events_runtime::retention::private_dir(&root.join("artifacts"))?;
        let path = root.join("state.sqlite3");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)?;
        crate::events_runtime::retention::private_file(&file.metadata()?)?;
        for suffix in ["-wal", "-shm", "-journal"] {
            match fs::symlink_metadata(root.join(format!("state.sqlite3{suffix}"))) {
                Ok(metadata) => crate::events_runtime::retention::private_file(&metadata)?,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                Err(error) => return Err(error.into()),
            }
        }
        let db = Connection::open(path)?;
        db.execute_batch("PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS events(cursor INTEGER PRIMARY KEY AUTOINCREMENT,ts REAL,kind TEXT,data TEXT);
            CREATE TABLE IF NOT EXISTS artifacts(id TEXT PRIMARY KEY,path TEXT,kind TEXT,created REAL);
            CREATE TABLE IF NOT EXISTS diagnostic_output(id TEXT PRIMARY KEY,bytes INTEGER NOT NULL,active INTEGER NOT NULL,job_id TEXT NOT NULL);")?;
        Ok(Self {
            root,
            db,
            _worker_lock: worker_lock,
        })
    }
    pub fn event(&self, kind: &str, data: &Value) -> Result<()> {
        if !data.is_object() {
            return Err(Fault::new("invalid_params", "Event data must be an object"));
        }
        if ["args", "argv", "command_args"]
            .iter()
            .any(|key| data.get(*key).is_some())
        {
            return Err(Fault::new(
                "invalid_params",
                "Command arguments are not event metadata",
            ));
        }
        self.db.execute(
            "INSERT INTO events(ts,kind,data) VALUES(?,?,?)",
            params![now(), kind, serde_json::to_string(data)?],
        )?;
        Ok(())
    }
    pub fn events(&self, since: i64, limit: usize, kind: &str) -> Result<Value> {
        let n = i64::try_from(
            limit
                .checked_add(1)
                .ok_or_else(|| Fault::new("invalid_params", "Invalid event limit"))?,
        )
        .map_err(|_| Fault::new("invalid_params", "Invalid event limit"))?;
        let mut query = self.db.prepare("SELECT cursor,ts,kind,data FROM events WHERE cursor>? AND (?='' OR kind=?) ORDER BY cursor LIMIT ?")?;
        let mut rows = query.query(params![since, kind, kind, n])?;
        let mut items = Vec::new();
        let mut cursor = since;
        while let Some(row) = rows.next()? {
            if items.len() == limit {
                return Ok(json!({"items":items,"cursor":cursor,"more":true}));
            }
            cursor = row.get(0)?;
            let ts: f64 = row.get(1)?;
            let kind: String = row.get(2)?;
            let data: String = row.get(3)?;
            let data: Value = serde_json::from_str(&data)?;
            let mut item = data
                .as_object()
                .cloned()
                .ok_or_else(|| Fault::new("backend_error", "Invalid event object"))?;
            item.insert("cursor".into(), json!(cursor));
            item.insert("time".into(), json!(ts));
            item.insert("kind".into(), json!(kind));
            items.push(Value::Object(item));
        }
        Ok(json!({"items":items,"cursor":cursor,"more":false}))
    }
    fn new_artifact(&self) -> Result<(String, PathBuf, File)> {
        let id = format!("a{}", &uuid::Uuid::new_v4().simple().to_string()[..16]);
        let path = self.root.join("artifacts").join(&id);
        let f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        Ok((id, path, f))
    }
    pub fn artifact_path(&mut self, kind: &str) -> Result<(String, PathBuf)> {
        let (id, path, _) = self.new_artifact()?;
        if let Err(e) = self.db.execute(
            "INSERT INTO artifacts VALUES(?,?,?,?)",
            params![id, path.to_string_lossy(), kind, now()],
        ) {
            let _ = fs::remove_file(&path);
            return Err(e.into());
        }
        Ok((id, path))
    }
    pub fn put(&mut self, data: &[u8], kind: &str) -> Result<String> {
        let (id, path, mut f) = self.new_artifact()?;
        let result = (|| -> Result<()> {
            f.write_all(data)?;
            f.sync_all()?;
            self.db.execute(
                "INSERT INTO artifacts VALUES(?,?,?,?)",
                params![id, path.to_string_lossy(), kind, now()],
            )?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&path);
        }
        result?;
        Ok(id)
    }
    pub fn path(&self, id: &str) -> Result<PathBuf> {
        let stored: String = self
            .db
            .query_row("SELECT path FROM artifacts WHERE id=?", [id], |r| r.get(0))
            .optional()?
            .ok_or_else(|| Fault::new("not_found", "Unknown artifact"))?;
        let path = self.root.join("artifacts").join(id);
        if !artifact_id(id) || Path::new(&stored) != path {
            return Err(Fault::new("permission_required", "Unsafe artifact path"));
        }
        Ok(path)
    }
    fn open_artifact(&self, id: &str) -> Result<File> {
        let path = self.path(id)?;
        let f = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    Fault::new("expired_artifact", "Artifact was removed or expired")
                } else {
                    e.into()
                }
            })?;
        crate::events_runtime::retention::private_file(&f.metadata()?)?;
        Ok(f)
    }
    pub(crate) fn read_complete(&self, id: &str) -> Result<Vec<u8>> {
        let f = self.open_artifact(id)?;
        let mut bytes = Vec::new();
        f.take((crate::events_runtime::output::MAX_BYTES + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() > crate::events_runtime::output::MAX_BYTES {
            return Err(Fault::new(
                "output_limit",
                "Retained output exceeds capture limit",
            ));
        }
        Ok(bytes)
    }
    pub fn read(&self, id: &str, offset: u64, length: usize, binary: bool) -> Result<Value> {
        let mut f = self.open_artifact(id)?;
        f.seek(SeekFrom::Start(offset))?;
        let mut bytes = Vec::new();
        (&mut f).take(length as u64).read_to_end(&mut bytes)?;
        let size = f.metadata()?.len();
        let end = offset.saturating_add(bytes.len() as u64);
        let data = if binary {
            STANDARD.encode(&bytes)
        } else {
            String::from_utf8_lossy(&bytes).into_owned()
        };
        Ok(
            json!({"artifact":id,"offset":offset,"size":size,"next":(end < size).then_some(end),"encoding":if binary {"base64"} else {"utf-8"},"data":data}),
        )
    }
    /// Run a foreground action while the exclusive worker lock remains held.
    /// Unlike the Python store, this store cannot evict artifacts online: only
    /// offline retention can remove retained bytes. The exclusive borrow also
    /// prevents closing the store during the action. Explicit discard is still
    /// permitted, as in the reference implementation.
    pub fn hold_outputs<T>(&mut self, action: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        action(self)
    }
    pub fn reserve_output(
        &mut self,
        kind: &str,
        size: u64,
        job_id: &str,
    ) -> Result<(String, PathBuf)> {
        if size > DIAGNOSTIC_BUDGET {
            return Err(Fault::new(
                "output_limit",
                "Output exceeds total diagnostic storage budget",
            ));
        }
        let (id, path, _) = self.new_artifact()?;
        let result = (|| -> Result<()> {
            let tx = self
                .db
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let stale = {
                let mut stmt = tx.prepare("SELECT id FROM diagnostic_output WHERE NOT active")?;
                let ids = stmt
                    .query_map([], |r| r.get::<_, String>(0))?
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                ids
            };
            for key in stale {
                if artifact_id(&key)
                    && matches!(fs::symlink_metadata(self.root.join("artifacts").join(&key)), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
                {
                    tx.execute("DELETE FROM diagnostic_output WHERE id=?", [&key])?;
                }
            }
            let used: i64 = tx.query_row(
                "SELECT COALESCE(SUM(bytes),0) FROM diagnostic_output",
                [],
                |r| r.get(0),
            )?;
            let used = u64::try_from(used).map_err(|_| {
                Fault::new("backend_error", "Invalid diagnostic storage accounting")
            })?;
            if used.saturating_add(size) > DIAGNOSTIC_BUDGET {
                return Err(Fault::new("output_limit", "Diagnostic storage budget reached; stop the worker and run worker prune --apply"));
            }
            tx.execute(
                "INSERT INTO artifacts VALUES(?,?,?,?)",
                params![id, path.to_string_lossy(), kind, now()],
            )?;
            tx.execute(
                "INSERT INTO diagnostic_output VALUES(?,?,1,?)",
                params![
                    id,
                    i64::try_from(size)
                        .map_err(|_| Fault::new("output_limit", "Output size is too large"))?,
                    job_id
                ],
            )?;
            tx.commit()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&path);
        }
        result?;
        Ok((id, path))
    }
    pub fn finish_output(&mut self, id: &str, discard: bool) -> Result<()> {
        let path = self.path(id)?;
        if discard {
            if let Err(e) = fs::remove_file(&path) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    return Err(e.into());
                }
            }
        }
        match fs::symlink_metadata(path) {
            Ok(m) => {
                crate::events_runtime::retention::private_file(&m)?;
                self.db.execute(
                    "UPDATE diagnostic_output SET bytes=?,active=0 WHERE id=?",
                    params![
                        i64::try_from(m.len()).map_err(|_| Fault::new(
                            "output_limit",
                            "Diagnostic output is too large"
                        ))?,
                        id
                    ],
                )?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.db
                    .execute("DELETE FROM diagnostic_output WHERE id=?", [id])?;
            }
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }
    /// Settle interrupted captures after the worker has recovered producers.
    /// The exclusive worker lock is held for this State's lifetime.
    pub fn recover_diagnostics(&mut self) -> Result<usize> {
        let ids = {
            let mut stmt = self
                .db
                .prepare("SELECT id FROM diagnostic_output WHERE active ORDER BY id")?;
            let ids = stmt
                .query_map([], |r| r.get::<_, String>(0))?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            ids
        };
        for id in &ids {
            self.finish_output(id, false)?;
        }
        Ok(ids.len())
    }
    pub fn put_output(&mut self, data: &[u8], kind: &str, job_id: &str) -> Result<String> {
        let (id, path) = self.reserve_output(kind, data.len() as u64, job_id)?;
        let result = (|| -> std::io::Result<()> {
            let mut f = OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)?;
            f.write_all(data)?;
            f.sync_all()
        })();
        if let Err(e) = result {
            self.finish_output(&id, true)?;
            return Err(e.into());
        }
        self.finish_output(&id, false)?;
        Ok(id)
    }
    pub fn bound(&mut self, value: &Value, job_id: &str) -> Result<Value> {
        let raw = serde_json::to_vec(value)?;
        if raw.len() <= BUDGET {
            return Ok(value.clone());
        }
        let mut out = json!({"status":value.get("status").cloned().unwrap_or(json!("ok")),"bytes":raw.len(),"preview":String::from_utf8_lossy(&raw[..2048]),"complete":false});
        // Treat a malformed/oversized status as untrusted summary metadata.
        // The original value is still retained in the full JSON artifact.
        if serde_json::to_vec(&out)?.len() > BUDGET - 160 {
            out["status"] = json!("unknown");
        }
        for key in [
            "id",
            "job_id",
            "action",
            "stopped_at",
            "completed_steps",
            "truncated",
            "output",
        ] {
            if let Some(v) = value.get(key) {
                out[key] = v.clone();
                if serde_json::to_vec(&out)?.len() > BUDGET - 160 {
                    out.as_object_mut().unwrap().remove(key);
                }
            }
        }
        match self.put_output(&raw, "application/json", job_id) {
            Ok(id) => out["artifact"] = json!(id),
            Err(e) if e.code == "output_limit" => out["artifact_status"] = json!("output_limit"),
            Err(e) => return Err(e),
        }
        Ok(out)
    }
    pub fn job_previews(&self, value: &Value, restore: bool) -> Result<Value> {
        if let Some(items) = value.as_array() {
            return Ok(Value::Array(
                items
                    .iter()
                    .map(|v| self.job_previews(v, restore))
                    .collect::<Result<Vec<_>>>()?,
            ));
        }
        let Some(obj) = value.as_object() else {
            return Ok(value.clone());
        };
        let mut out = serde_json::Map::new();
        for (k, v) in obj {
            out.insert(k.clone(), self.job_previews(v, restore)?);
        }
        let marker = json!({"$omnimcp_diagnostic_preview":true});
        for (key, ref_key, kind, length) in [
            ("text", "output", "command-output", 8192),
            ("answer", "answer_artifact", "opencode-answer", 8192),
            ("preview", "artifact", "application/json", 2048),
        ] {
            let Some(id) = out.get(ref_key).and_then(Value::as_str).map(str::to_owned) else {
                continue;
            };
            if restore && out.get(key) == Some(&marker) {
                match self.read(&id, 0, length, false) {
                    Ok(v) => {
                        out.insert(key.into(), v["data"].clone());
                    }
                    Err(e) if e.code == "expired_artifact" => {
                        out.insert(key.into(), json!(""));
                        let list = out
                            .entry("expired_previews".to_owned())
                            .or_insert(json!([]));
                        list.as_array_mut()
                            .ok_or_else(|| Fault::new("backend_error", "Invalid expired previews"))?
                            .push(json!(key));
                    }
                    Err(e) => return Err(e),
                }
            } else if !restore && out.get(key).is_some_and(Value::is_string) {
                let found = self.db.query_row("SELECT 1 FROM diagnostic_output d JOIN artifacts a ON a.id=d.id WHERE d.id=? AND a.kind=?", params![id,kind], |r| r.get::<_,i64>(0)).optional()?.is_some();
                if found {
                    out.insert(key.into(), marker.clone());
                }
            }
        }
        Ok(Value::Object(out))
    }
}
