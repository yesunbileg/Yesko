//! Linux SQLite storage adapter for the reference workspace schema. Raw JSON is
//! accepted only at the adapter boundary; the caller must validate/redact domain
//! inputs and authorize paths before mutation. No MCP transport is implemented.
use std::{
    ffi::{c_char, c_int, c_void, CStr, CString},
    fs::{self, OpenOptions},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    ptr,
};

#[link(name = "sqlite3")]
extern "C" {
    fn sqlite3_open_v2(
        path: *const c_char,
        db: *mut *mut c_void,
        flags: c_int,
        vfs: *const c_char,
    ) -> c_int;
    fn sqlite3_close(db: *mut c_void) -> c_int;
    fn sqlite3_errmsg(db: *mut c_void) -> *const c_char;
    fn sqlite3_exec(
        db: *mut c_void,
        sql: *const c_char,
        callback: Option<
            unsafe extern "C" fn(*mut c_void, c_int, *mut *mut c_char, *mut *mut c_char) -> c_int,
        >,
        arg: *mut c_void,
        err: *mut *mut c_char,
    ) -> c_int;
    fn getuid() -> u32;
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    UnsafePath,
    InvalidInput,
    NotFound,
    StaleOrComplete,
    Rejected(&'static str),
    Sql(String),
    Io(String),
}
impl From<std::io::Error> for StoreError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.to_string())
    }
}
type Result<T> = std::result::Result<T, StoreError>;
type Rows = Vec<Vec<Option<String>>>;
struct Db(*mut c_void);
impl Drop for Db {
    fn drop(&mut self) {
        unsafe {
            sqlite3_close(self.0);
        }
    }
}
unsafe extern "C" fn collect(
    arg: *mut c_void,
    n: c_int,
    values: *mut *mut c_char,
    _names: *mut *mut c_char,
) -> c_int {
    let rows = &mut *(arg as *mut Rows);
    let row = (0..n as usize)
        .map(|i| {
            let p = *values.add(i);
            if p.is_null() {
                None
            } else {
                Some(CStr::from_ptr(p).to_string_lossy().into_owned())
            }
        })
        .collect();
    rows.push(row);
    0
}
impl Db {
    fn open(directory: &Path) -> Result<Self> {
        let dir = fs::symlink_metadata(directory)?;
        let uid = unsafe { getuid() };
        if !dir.is_dir() || dir.uid() != uid || dir.mode() & 0o077 != 0 {
            return Err(StoreError::UnsafePath);
        }
        let path = directory.join("state.sqlite");
        // Linux O_NOFOLLOW; a private directory excludes unrelated users from replacement.
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(if cfg!(target_arch = "aarch64") {
                0o100000
            } else {
                0o400000
            })
            .open(&path)?;
        let check_private = |st: &fs::Metadata| -> Result<()> {
            if !st.is_file() || st.uid() != uid || st.mode() & 0o077 != 0 || st.nlink() != 1 {
                return Err(StoreError::UnsafePath);
            }
            Ok(())
        };
        check_private(&file.metadata()?)?;
        for suffix in ["-wal", "-shm", "-journal"] {
            match fs::symlink_metadata(directory.join(format!("state.sqlite{suffix}"))) {
                Ok(st) => check_private(&st)?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(e) => return Err(e.into()),
            }
        }
        let name = CString::new(path.as_os_str().as_encoded_bytes())
            .map_err(|_| StoreError::InvalidInput)?;
        let mut raw = ptr::null_mut();
        let code = unsafe { sqlite3_open_v2(name.as_ptr(), &mut raw, 2, ptr::null()) };
        if code != 0 {
            if raw.is_null() {
                return Err(StoreError::Sql(format!("open code {code}")));
            }
            let db = Self(raw);
            return Err(db.error());
        }
        Ok(Self(raw))
    }
    fn error(&self) -> StoreError {
        unsafe {
            StoreError::Sql(
                CStr::from_ptr(sqlite3_errmsg(self.0))
                    .to_string_lossy()
                    .into_owned(),
            )
        }
    }
    fn query(&self, sql: &str) -> Result<Rows> {
        let sql = CString::new(sql).map_err(|_| StoreError::InvalidInput)?;
        let mut rows = Rows::new();
        let code = unsafe {
            sqlite3_exec(
                self.0,
                sql.as_ptr(),
                Some(collect),
                (&mut rows as *mut Rows).cast(),
                ptr::null_mut(),
            )
        };
        if code != 0 {
            Err(self.error())
        } else {
            Ok(rows)
        }
    }
    fn exec(&self, sql: &str) -> Result<()> {
        self.query(sql).map(|_| ())
    }
    fn scalar(&self, sql: &str) -> Result<Option<String>> {
        Ok(self
            .query(sql)?
            .into_iter()
            .next()
            .and_then(|r| r.into_iter().next().flatten()))
    }
    fn txn<T>(&self, f: impl FnOnce() -> Result<T>) -> Result<T> {
        self.exec("BEGIN IMMEDIATE")?;
        match f().and_then(|v| {
            self.exec("COMMIT")?;
            Ok(v)
        }) {
            Ok(v) => Ok(v),
            Err(e) => {
                let _ = self.exec("ROLLBACK");
                Err(e)
            }
        }
    }
}
// SQLite SQL string literal: apostrophes are doubled, NUL is rejected by query.
fn q(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}
const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS tasks(id TEXT PRIMARY KEY,goal TEXT NOT NULL,root TEXT NOT NULL,state TEXT NOT NULL,revision INTEGER NOT NULL DEFAULT 0,checkpoint TEXT NOT NULL DEFAULT '{}',created TEXT NOT NULL,updated TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY,task_id TEXT NOT NULL REFERENCES tasks(id),tool TEXT NOT NULL,status TEXT NOT NULL,started TEXT NOT NULL,finished TEXT,details TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS event_task ON events(task_id,started DESC);
CREATE TABLE IF NOT EXISTS workspace_specs(task_id TEXT PRIMARY KEY REFERENCES tasks(id),body TEXT NOT NULL,source TEXT NOT NULL,created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS workspace_meta(task_id TEXT PRIMARY KEY REFERENCES tasks(id),plan TEXT NOT NULL DEFAULT '[]',evidence TEXT NOT NULL DEFAULT '[]');
CREATE TABLE IF NOT EXISTS workspace_history(task_id TEXT NOT NULL REFERENCES tasks(id),revision INTEGER NOT NULL,kind TEXT NOT NULL,snapshot TEXT NOT NULL,created TEXT NOT NULL,PRIMARY KEY(task_id,revision));
CREATE TABLE IF NOT EXISTS workspace_jobs(task_id TEXT NOT NULL REFERENCES tasks(id),id TEXT NOT NULL,kind TEXT NOT NULL,state TEXT NOT NULL,exit_code INTEGER,observed TEXT NOT NULL,PRIMARY KEY(task_id,id));
"#;
fn record(db: &Db, id: &str, kind: &str) -> Result<()> {
    db.exec(&format!("INSERT INTO workspace_history SELECT t.id,t.revision,{},json_object('checkpoint',json(t.checkpoint),'state',t.state,'plan',json(m.plan),'evidence',json(m.evidence)),t.updated FROM tasks t JOIN workspace_meta m ON t.id=m.task_id WHERE t.id={}",q(kind),q(id)))
}
fn migrate(db: &Db) -> Result<()> {
    db.txn(||{
  db.exec(SCHEMA)?;
  db.exec("INSERT OR IGNORE INTO workspace_meta(task_id) SELECT id FROM tasks")?;
  let legacy=db.query("SELECT id FROM tasks t WHERE NOT EXISTS(SELECT 1 FROM workspace_history h WHERE h.task_id=t.id)")?;
  for row in legacy {let id=row[0].as_deref().ok_or(StoreError::InvalidInput)?;let key=q(id);
   db.exec(&format!("UPDATE workspace_meta SET evidence=(SELECT COALESCE(json_group_array(json_object('path',j.value,'status','unverified')),'[]') FROM tasks t,json_each(t.checkpoint,'$.evidence') j WHERE t.id={key}) WHERE task_id={key}"))?;
   record(db,id,"legacy_checkpoint")?;
   // Replay successful legacy events in insertion order, including session observations.
   let sql=format!("SELECT e.tool,e.started,json_extract(o.value,'$.id'),json_type(o.value,'$.running'),json_extract(o.value,'$.running'),json_extract(o.value,'$.stopped'),json_extract(o.value,'$.state'),json_extract(o.value,'$.exitCode') FROM events e,json_each(CASE WHEN json_type(e.details,'$.observations')='array' THEN json_extract(e.details,'$.observations') ELSE json_array(json(e.details)) END) o WHERE e.task_id={key} AND e.status='succeeded' ORDER BY e.rowid,o.key");
   for obs in db.query(&sql)? {replay(db,id,&obs)?;}
  }Ok(())
 })
}
fn replay(db: &Db, task: &str, obs: &[Option<String>]) -> Result<()> {
    use crate::workspace::{job_outcome, JobKind, JobState};
    let val = |i: usize| obs[i].as_deref().unwrap_or("");
    let tool = val(0);
    let at = val(1);
    let id = val(2);
    let suffix = id
        .strip_prefix("ud-p-")
        .or_else(|| id.strip_prefix("ud-s-"));
    if !suffix.is_some_and(|s| {
        s.len() == 16
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }) {
        return Ok(());
    }
    let start = match tool {
        "run_long_command" => Some("long_command"),
        "process_start" => Some("process"),
        "search_start" => Some("search"),
        "process_output" | "process_sessions" | "process_stop" | "search_results"
        | "search_stop" => None,
        _ => return Ok(()),
    };
    let running = match val(3) {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    };
    let stopped = val(5) == "1";
    if running.is_none() && !stopped {
        return Ok(());
    }
    let key = format!("task_id={} AND id={}", q(task), q(id));
    let old = db.query(&format!(
        "SELECT kind,state,observed FROM workspace_jobs WHERE {key}"
    ))?;
    let kind = if let Some(row) = old.first() {
        if row[2].as_deref().unwrap_or("") > at {
            return Ok(());
        }
        row[0].as_deref().ok_or(StoreError::InvalidInput)?
    } else if let Some(k) = start {
        k
    } else {
        return Ok(());
    };
    let kind_enum = match kind {
        "long_command" => JobKind::LongCommand,
        "process" => JobKind::Process,
        "search" => JobKind::Search,
        _ => return Err(StoreError::InvalidInput),
    };
    let exit = val(7).parse::<i32>().ok();
    let state = match job_outcome(kind_enum, running, stopped, Some(val(6)), exit) {
        JobState::Running => "running",
        JobState::Unknown => "unknown",
        JobState::ExitedUnknown => "exited_unknown",
        JobState::Completed => "completed",
        JobState::Failed => "failed",
        JobState::Cancelled => "cancelled",
        JobState::Stopped => "stopped",
        JobState::ReviewedUnknown => "reviewed_unknown",
    };
    if old.first().is_some_and(|r| {
        matches!(
            r[1].as_deref(),
            Some("completed" | "failed" | "cancelled" | "stopped" | "reviewed_unknown")
        )
    }) && matches!(state, "running" | "unknown" | "exited_unknown")
    {
        return Ok(());
    }
    db.exec(&format!("INSERT INTO workspace_jobs VALUES({},{},{},{},{},{}) ON CONFLICT(task_id,id) DO UPDATE SET state=excluded.state,exit_code=excluded.exit_code,observed=excluded.observed",q(task),q(id),q(kind),q(state),exit.map_or("NULL".into(),|e|e.to_string()),q(at)))
}
/// Persistent, additive-schema workspace adapter. Domain validation and the
/// authorized host callbacks must be wired at the service boundary.
pub struct Store {
    db: Db,
}
impl Store {
    pub fn open(directory: &Path) -> Result<Self> {
        let db = Db::open(directory)?;
        db.exec("PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;")?;
        migrate(&db)?;
        Ok(Self { db })
    }
    pub fn start(
        &mut self,
        id: &str,
        goal: &str,
        root: &str,
        body: &str,
        plan: &str,
        now: &str,
    ) -> Result<()> {
        crate::workspace::Task::start(id, goal, root, body, vec![])
            .map_err(|_| StoreError::InvalidInput)?;
        self.db.txn(||{if self.db.scalar(&format!("SELECT json_type({})",q(plan)))?.as_deref()!=Some("array"){return Err(StoreError::InvalidInput);}
   self.db.exec(&format!("INSERT INTO tasks(id,goal,root,state,created,updated) VALUES({},{},{},'active',{},{})",q(id),q(goal),q(root),q(now),q(now)))?;
   self.db.exec(&format!("INSERT INTO workspace_meta(task_id,plan) VALUES({},{})",q(id),q(plan)))?;
   self.db.exec(&format!("INSERT INTO workspace_specs VALUES({}, {}, 'original_start', {})",q(id),q(body),q(now)))?;record(&self.db,id,"start")})
    }
    pub fn checkpoint(
        &mut self,
        id: &str,
        revision: u64,
        checkpoint: &str,
        plan: &str,
        evidence: &str,
        now: &str,
    ) -> Result<()> {
        if revision >= i64::MAX as u64 {
            return Err(StoreError::InvalidInput);
        }
        self.db.txn(||{for (s,t) in [(checkpoint,"object"),(plan,"array"),(evidence,"array")]{if self.db.scalar(&format!("SELECT json_type({})",q(s)))?.as_deref()!=Some(t){return Err(StoreError::InvalidInput);}}
   let key=q(id);self.db.exec(&format!("UPDATE tasks SET checkpoint={},revision=revision+1,updated={} WHERE id={key} AND revision={revision} AND state='active'",q(checkpoint),q(now)))?;
   if self.db.scalar("SELECT changes()")?.as_deref()!=Some("1"){return Err(StoreError::StaleOrComplete);}
   self.db.exec(&format!("UPDATE workspace_meta SET plan={},evidence={} WHERE task_id={key}",q(plan),q(evidence)))?;record(&self.db,id,"checkpoint")})
    }
    pub fn revision(&self, id: &str) -> Result<u64> {
        self.db
            .scalar(&format!("SELECT revision FROM tasks WHERE id={}", q(id)))?
            .ok_or(StoreError::NotFound)?
            .parse()
            .map_err(|_| StoreError::InvalidInput)
    }
    pub fn spec(&self, id: &str) -> Result<Option<String>> {
        self.db.scalar(&format!(
            "SELECT body FROM workspace_specs WHERE task_id={}",
            q(id)
        ))
    }
    pub fn history(&self, id: &str) -> Result<Vec<(u64, String)>> {
        self.db.query(&format!("SELECT revision,kind FROM workspace_history WHERE task_id={} ORDER BY revision DESC",q(id)))?.into_iter().map(|r|Ok((r[0].as_deref().ok_or(StoreError::InvalidInput)?.parse().map_err(|_|StoreError::InvalidInput)?,r[1].clone().ok_or(StoreError::InvalidInput)?))).collect()
    }
    pub fn job_state(&self, task: &str, id: &str) -> Result<Option<String>> {
        self.db.scalar(&format!(
            "SELECT state FROM workspace_jobs WHERE task_id={} AND id={}",
            q(task),
            q(id)
        ))
    }
    pub fn evidence_json(&self, id: &str) -> Result<String> {
        self.db
            .scalar(&format!(
                "SELECT evidence FROM workspace_meta WHERE task_id={}",
                q(id)
            ))?
            .ok_or(StoreError::NotFound)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;
    #[test]
    fn legacy_db_migrates_without_fabricated_history() {
        let dir = std::env::temp_dir().join(format!("yesko-state-legacy-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let id = "ud-task-0123456789abcdef0123456789abcdef";
        let db = Db::open(&dir).unwrap();
        db.exec("CREATE TABLE tasks(id TEXT PRIMARY KEY,goal TEXT,root TEXT,state TEXT,revision INTEGER,checkpoint TEXT,created TEXT,updated TEXT); CREATE TABLE events(id TEXT PRIMARY KEY,task_id TEXT,tool TEXT,status TEXT,started TEXT,finished TEXT,details TEXT)").unwrap();
        db.exec(&format!("INSERT INTO tasks VALUES({},'Legacy','/fixture','active',4,'{{\"summary\":\"Old\",\"evidence\":[\"file\"]}}','2026','2026'); INSERT INTO events VALUES('event',{},'run_long_command','succeeded','2026','2026','{{\"id\":\"ud-p-1234567890abcdef\",\"running\":true}}')",q(id),q(id))).unwrap();
        drop(db);
        let s = Store::open(&dir).unwrap();
        assert_eq!(s.revision(id).unwrap(), 4);
        assert_eq!(s.spec(id).unwrap(), None);
        assert_eq!(
            s.history(id).unwrap(),
            vec![(4, "legacy_checkpoint".into())]
        );
        assert_eq!(
            s.job_state(id, "ud-p-1234567890abcdef").unwrap().as_deref(),
            Some("running")
        );
        assert!(s.evidence_json(id).unwrap().contains("unverified"));
        drop(s);
        assert_eq!(Store::open(&dir).unwrap().history(id).unwrap().len(), 1);
        fs::remove_dir_all(dir).unwrap();
    }
}
mod actions;

mod read;

mod mutation;
pub use mutation::{EvidenceSummary, MutationReceipt};
mod service;
pub use service::{
    CheckpointRequest, MutationAction, MutationRequest, ReadAction, StartReceipt, StartRequest,
    WorkspaceHost, WorkspaceService,
};
