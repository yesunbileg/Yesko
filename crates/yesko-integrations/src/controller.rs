//! Durable StatusSA ledger. Remote I/O is supplied by an authorized host and is
//! never performed while a SQLite write transaction is held.
use crate::statussa::{
    self, ChatStatus, Observation, OperationKind, Page, Result, SchedulerHost, Submission,
    TaskSnapshot,
};
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use serde_json::{json, Value};
use std::{
    fs::{self, OpenOptions},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub trait ControllerHost {
    fn authorize(&mut self, action: &str, spec: &Value) -> bool;
    fn capabilities(&mut self) -> Result<Value>;
    fn read(&mut self, spec: &Value) -> Result<Page>;
    fn submit(&mut self, spec: &Value, prompt: &str) -> Result<Submission>;
    fn observe(&mut self, spec: &Value, job: Option<&str>) -> Result<Observation>;
    fn verify(&mut self, spec: &Value, receipt: &Value, report_hash: &str) -> Result<Value>;
}
fn db<T>(r: rusqlite::Result<T>) -> Result<T> {
    r.map_err(|_| "ledger_io_failed")
}
fn parse(s: String) -> Result<Value> {
    serde_json::from_str(&s).map_err(|_| "invalid_ledger_data")
}
fn ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
}
fn private_file(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m)
            if m.is_file()
                && m.uid() == unsafe { libc::geteuid() }
                && m.mode() & 0o777 == 0o600
                && m.nlink() == 1 =>
        {
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => Err("unsafe_database"),
    }
}
fn load(c: &Connection, key: &str) -> Result<Option<Value>> {
    let row: Option<String> = db(c
        .query_row("SELECT data FROM tasks WHERE key=?1", [key], |r| r.get(0))
        .optional())?;
    row.map(parse).transpose()
}
fn must(c: &Connection, key: &str) -> Result<Value> {
    load(c, key)?.ok_or("task_not_found")
}
fn list(c: &Connection) -> Result<Vec<Value>> {
    let mut stmt = db(c.prepare("SELECT data FROM tasks ORDER BY rowid"))?;
    let rows = db(stmt.query_map([], |r| r.get::<_, String>(0)))?;
    rows.map(|r| parse(db(r)?)).collect()
}
fn event(c: &Connection, key: &str, kind: &str, details: &Value) -> Result<()> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "clock_error")?
        .as_millis();
    let at = i64::try_from(now).map_err(|_| "clock_error")?;
    db(c.execute(
        "INSERT INTO events(task_key,kind,at,details) VALUES(?1,?2,?3,?4)",
        params![key, kind, at, details.to_string()],
    ))?;
    Ok(())
}
fn save(c: &Connection, t: Value, kind: &str, details: Value) -> Result<Value> {
    let key = t["spec"]["taskKey"].as_str().ok_or("invalid_ledger_data")?;
    if db(c.execute(
        "UPDATE tasks SET data=?1 WHERE key=?2",
        params![t.to_string(), key],
    ))? != 1
    {
        return Err("task_not_found");
    }
    event(c, key, kind, &details)?;
    Ok(t)
}
fn allowed(h: &mut impl ControllerHost, action: &str, s: &Value) -> Result<()> {
    if h.authorize(action, s) {
        Ok(())
    } else {
        Err("owner_policy_denied")
    }
}
fn read(h: &mut impl ControllerHost, s: &Value) -> Result<Page> {
    let p = h.read(s)?;
    statussa::validate_page(s, &p)?;
    Ok(p)
}
// JS goal.replace(/[\r\n]+/g, ' '): retain one space for every
// run, including a leading or trailing run. Leave all other bytes unchanged.
fn single_line_goal(goal: &str) -> String {
    let mut out = String::with_capacity(goal.len());
    let mut in_break = false;
    for ch in goal.chars() {
        if matches!(ch, '\r' | '\n') {
            if !in_break {
                out.push(' ');
            }
            in_break = true;
        } else {
            in_break = false;
            out.push(ch);
        }
    }
    out
}
fn unsent(t: &Value) -> bool {
    t["taskStatus"] == "ASSIGNED" && t["dispatchStatus"] == "NOT_SENT"
}
fn step(v: &Value) -> u8 {
    match v.as_str() {
        Some("ACCEPTED") => 1,
        Some("WORKING") => 2,
        Some("BLOCKED") => 3,
        Some("READY_FOR_REVIEW") => 4,
        _ => 0,
    }
}
#[derive(Debug, PartialEq, Eq)]
pub struct Reservation {
    pub spec: Value,
    pub prompt: String,
    pub request_id: String,
}
pub struct Controller {
    conn: Connection,
    max_active: usize,
}
impl Controller {
    pub fn open(directory: &Path, max_active: usize) -> Result<Self> {
        if !(1..=20).contains(&max_active) {
            return Err("invalid_max_active");
        }
        if !directory.is_absolute() {
            return Err("absolute_directory_required");
        }
        let m = fs::symlink_metadata(directory).map_err(|_| "unsafe_directory")?;
        if !m.is_dir()
            || m.uid() != unsafe { libc::geteuid() }
            || m.mode() & 0o777 != 0o700
            || fs::canonicalize(directory).map_err(|_| "unsafe_directory")? != directory
        {
            return Err("unsafe_directory");
        }
        let path = directory.join("tasks.sqlite");
        for suffix in ["", "-journal", "-wal", "-shm"] {
            private_file(&directory.join(format!("tasks.sqlite{suffix}")))?;
        }
        OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .map_err(|_| "unsafe_database")?;
        private_file(&path)?;
        let conn = db(Connection::open(&path))?;
        db(conn.busy_timeout(Duration::from_secs(5)))?;
        db(conn.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS tasks(key TEXT PRIMARY KEY, request_id TEXT UNIQUE NOT NULL, agent_id TEXT NOT NULL, page_id TEXT NOT NULL, data TEXT NOT NULL); CREATE INDEX IF NOT EXISTS task_agent ON tasks(agent_id); CREATE INDEX IF NOT EXISTS task_page ON tasks(page_id); CREATE TABLE IF NOT EXISTS controller_settings(key TEXT PRIMARY KEY,value INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY,task_key TEXT NOT NULL,kind TEXT NOT NULL,at INTEGER NOT NULL,details TEXT NOT NULL);"))?;
        let mut c = Self { conn, max_active };
        c.tx(|tx| {
            db(tx.execute(
                "INSERT OR IGNORE INTO controller_settings VALUES('maxActive',?1)",
                [max_active as i64],
            ))?;
            let n: i64 = db(tx.query_row(
                "SELECT value FROM controller_settings WHERE key='maxActive'",
                [],
                |r| r.get(0),
            ))?;
            if n != max_active as i64 {
                return Err("ledger_capacity_mismatch");
            }
            Ok(())
        })?;
        Ok(c)
    }
    fn tx<T>(&mut self, f: impl FnOnce(&Transaction<'_>) -> Result<T>) -> Result<T> {
        let tx = db(self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate))?;
        let v = f(&tx)?;
        db(tx.commit())?;
        Ok(v)
    }
    pub fn get(&self, key: &str) -> Result<Option<Value>> {
        load(&self.conn, key)
    }
    pub fn list(&self) -> Result<Vec<Value>> {
        list(&self.conn)
    }
    pub fn events(&self, key: &str) -> Result<Vec<Value>> {
        let mut stmt = db(self
            .conn
            .prepare("SELECT kind,at,details FROM events WHERE task_key=?1 ORDER BY seq"))?;
        let rows = db(stmt.query_map([key], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
            ))
        }))?;
        rows.map(|r| {
            let (k, a, d) = db(r)?;
            Ok(json!({"kind":k,"at":a,"details":parse(d)?}))
        })
        .collect()
    }
    pub fn assign(&mut self, input: &Value) -> Result<Value> {
        let s = statussa::normalize_assignment(input)?;
        let key = s["taskKey"].as_str().ok_or("invalid_assignment")?;
        self.tx(|tx|{
            if let Some(old)=load(tx,key)?{return if old["spec"]==s{Ok(old)}else{Err("revision_conflict")};}
            for dep in s["dependsOn"].as_array().ok_or("invalid_assignment")?{if load(tx,dep.as_str().ok_or("invalid_assignment")?)?.is_none(){return Err("dependency_not_found");}}
            for p in list(tx)?{let prior=&p["spec"];if prior["agentId"]!=s["agentId"]&&prior["pageId"]!=s["pageId"]{continue;}
            if prior["agentId"]!=s["agentId"]||prior["pageId"]!=s["pageId"]{return Err("agent_page_binding_conflict");}
            if !matches!(p["taskStatus"].as_str(),Some("VERIFIED_DONE"|"CANCELLED"))||!matches!(p["chatStatus"].as_str(),Some("IDLE"|"NOT_SENT")){return Err("agent_not_reusable");}
            if prior["taskId"]==s["taskId"]&&prior["revision"].as_u64()>=s["revision"].as_u64(){return Err("stale_revision");}}
            let t=json!({"spec":s,"taskStatus":"ASSIGNED","dispatchStatus":"NOT_SENT","chatStatus":"NOT_SENT","jobRef":null,"receipt":null,"reportHash":null,"review":null});
            db(tx.execute("INSERT INTO tasks VALUES(?1,?2,?3,?4,?5)",params![key,s["requestId"].as_str(),s["agentId"].as_str(),s["pageId"].as_str(),t.to_string()]))?;event(tx,key,"ASSIGNED",&json!({}))?;Ok(t)
        })
    }
    pub fn reserve(
        &mut self,
        key: &str,
        h: &mut impl ControllerHost,
    ) -> Result<Option<Reservation>> {
        let t = must(&self.conn, key)?;
        if !unsent(&t) {
            return Ok(None);
        }
        let s = t["spec"].clone();
        allowed(h, "dispatch", &s)?;
        let cap = h.capabilities()?;
        if !cap["environments"]
            .as_array()
            .is_some_and(|a| a.contains(&s["environment"]))
        {
            return Err("transport_unsupported");
        }
        if s["environment"] != "local" && cap["localReportRequired"] != false {
            return Err("environment_report_conflict");
        }
        read(h, &s)?;
        let limit = self.max_active;
        let reserved = self.tx(|tx| {
            let mut cur = must(tx, key)?;
            if !unsent(&cur) {
                return Ok(false);
            }
            for dep in s["dependsOn"].as_array().ok_or("invalid_ledger_data")? {
                if must(tx, dep.as_str().ok_or("invalid_ledger_data")?)?["taskStatus"]
                    != "VERIFIED_DONE"
                {
                    return Err("dependency_pending");
                }
            }
            if list(tx)?
                .iter()
                .filter(|t| t["dispatchStatus"] != "NOT_SENT" && t["chatStatus"] != "IDLE")
                .count()
                >= limit
            {
                return Err("capacity_pending");
            }
            cur["dispatchStatus"] = json!("ATTEMPTED");
            cur["chatStatus"] = json!("UNKNOWN");
            cur["taskStatus"] = json!("DISPATCHING");
            save(tx, cur, "DISPATCH_RESERVED", json!({}))?;
            Ok(true)
        })?;
        if !reserved {
            return Ok(None);
        }
        let val = |k: &str| s[k].as_str().unwrap_or_default();
        let goal = single_line_goal(val("goal"));
        let prompt = format!(
            "@StatusSA\nTask: {} r{} — {}\nEnvironment: {}\nPage: https://chatgpt.com/space/{}",
            val("taskId"),
            s["revision"],
            goal,
            val("environment"),
            val("pageId")
        );
        let request_id = val("requestId").into();
        Ok(Some(Reservation {
            spec: s,
            prompt,
            request_id,
        }))
    }
    pub fn settle(
        &mut self,
        key: &str,
        r: Option<Submission>,
        h: &mut impl ControllerHost,
    ) -> Result<Value> {
        let s = must(&self.conn, key)?["spec"].clone();
        allowed(h, "dispatch", &s)?;
        self.tx(|tx| {
            let mut cur = must(tx, key)?;
            if cur["dispatchStatus"] != "ATTEMPTED" {
                return Ok(cur);
            }
            let Some(r) = r.filter(|r| {
                s["requestId"].as_str() == Some(r.request_id.as_str())
                    && ident(&r.job_ref)
                    && (r.submitted || r.queue_accepted)
            }) else {
                cur["dispatchStatus"] = json!("UNKNOWN");
                if cur["taskStatus"] == "DISPATCHING" {
                    cur["taskStatus"] = json!("UNKNOWN");
                }
                return save(tx, cur, "SUBMISSION_UNKNOWN", json!({}));
            };
            if !cur["jobRef"].is_null() && cur["jobRef"] != r.job_ref {
                return Err("job_ref_conflict");
            }
            cur["jobRef"] = json!(r.job_ref);
            cur["dispatchStatus"] = json!(if r.submitted { "SUBMITTED" } else { "QUEUED" });
            if cur["taskStatus"] == "DISPATCHING" && r.submitted {
                cur["taskStatus"] = json!("DISPATCHED");
            }
            save(
                tx,
                cur,
                if r.submitted {
                    "SUBMISSION_OBSERVED"
                } else {
                    "QUEUE_ACCEPTED"
                },
                json!({"jobRef":r.job_ref}),
            )
        })
    }
    pub fn dispatch(&mut self, key: &str, h: &mut impl ControllerHost) -> Result<Value> {
        let Some(r) = self.reserve(key, h)? else {
            return must(&self.conn, key);
        };
        let result = h.submit(&r.spec, &r.prompt).ok();
        self.settle(key, result, h)
    }
    pub fn refresh_page(&mut self, key: &str, h: &mut impl ControllerHost) -> Result<Value> {
        let s = must(&self.conn, key)?["spec"].clone();
        allowed(h, "read_page", &s)?;
        let p = read(h, &s)?;
        let receipt = p
            .receipt
            .as_ref()
            .map(|r| statussa::validated_receipt(&s, r))
            .transpose()?;
        self.tx(|tx| {
            let mut cur = must(tx, key)?;
            let Some((r, hash)) = receipt else {
                if !cur["reportHash"].is_null() {
                    return Err("final_receipt_missing");
                }
                return Ok(cur);
            };
            if cur["dispatchStatus"] == "NOT_SENT" {
                return Err("unsent_receipt");
            }
            if cur["taskStatus"] == "CANCELLED" {
                return Err("cancelled_receipt");
            }
            if !cur["reportHash"].is_null() {
                return if cur["reportHash"] == hash {
                    Ok(cur)
                } else {
                    Err("immutable_report_conflict")
                };
            }
            if cur["receipt"] == r {
                return Ok(cur);
            }
            if step(&cur["taskStatus"]) > step(&r["status"]) && cur["taskStatus"] != "BLOCKED" {
                return Err("stale_receipt");
            }
            cur["taskStatus"] = r["status"].clone();
            cur["receipt"] = r;
            cur["pageRevision"] = json!(p.page_revision);
            if cur["taskStatus"] == "READY_FOR_REVIEW" {
                cur["reportHash"] = json!(hash);
            }
            let details = json!({"status":cur["taskStatus"],"pageRevision":cur["pageRevision"]});
            save(tx, cur, "PAGE_RECEIPT", details)
        })
    }
    pub fn observe_chat(&mut self, key: &str, h: &mut impl ControllerHost) -> Result<Value> {
        let t = must(&self.conn, key)?;
        if t["dispatchStatus"] == "NOT_SENT" || t["chatStatus"] == "IDLE" {
            return Ok(t);
        }
        let s = &t["spec"];
        allowed(h, "observe_chat", s)?;
        let r = h.observe(s, t["jobRef"].as_str())?;
        if s["requestId"].as_str() != Some(r.request_id.as_str())
            || !ident(&r.job_ref)
            || t["jobRef"].as_str().is_some_and(|j| j != r.job_ref)
        {
            return Err("chat_observation_mismatch");
        }
        self.tx(|tx| {
            let mut cur = must(tx, key)?;
            if cur["chatStatus"] == "IDLE" {
                return Ok(cur);
            }
            if cur["jobRef"].as_str().is_some_and(|j| j != r.job_ref) {
                return Err("job_ref_conflict");
            }
            cur["jobRef"] = json!(r.job_ref);
            let chat = match r.chat_status {
                ChatStatus::Idle => "IDLE",
                ChatStatus::Busy => "BUSY",
                ChatStatus::Unknown => "UNKNOWN",
            };
            cur["chatStatus"] = json!(chat);
            if r.submitted {
                cur["dispatchStatus"] = json!("SUBMITTED");
                if matches!(cur["taskStatus"].as_str(), Some("DISPATCHING" | "UNKNOWN")) {
                    cur["taskStatus"] = json!("DISPATCHED");
                }
            }
            save(tx, cur, "CHAT_OBSERVED", json!({"chatStatus":chat}))
        })
    }
    pub fn review(&mut self, key: &str, h: &mut impl ControllerHost) -> Result<Value> {
        let t = must(&self.conn, key)?;
        if t["taskStatus"] == "VERIFIED_DONE" {
            return Ok(t);
        }
        if t["taskStatus"] != "READY_FOR_REVIEW" {
            return Err("report_required");
        }
        let hash = t["reportHash"].as_str().ok_or("report_required")?;
        let s = &t["spec"];
        allowed(h, "review", s)?;
        self.refresh_page(key, h)?;
        let v = h.verify(s, &t["receipt"], hash)?;
        statussa::validate_review(s, hash, &v)?;
        self.refresh_page(key, h)?;
        self.tx(|tx|{let mut cur=must(tx,key)?;if cur["reportHash"]!=hash{return Err("report_changed");}
            if cur["taskStatus"]=="VERIFIED_DONE"{return Ok(cur);}
            if cur["taskStatus"]!="READY_FOR_REVIEW"{return Err("review_state_changed");}let review=json!({"reviewerId":v["reviewerId"],"artifactHash":v["artifactHash"],"reportHash":hash});cur["review"]=review.clone();cur["taskStatus"]=json!("VERIFIED_DONE");save(tx,cur,"VERIFIED_DONE",review)})
    }
    pub fn cancel_unsent(&mut self, key: &str) -> Result<Value> {
        self.tx(|tx| {
            let mut cur = must(tx, key)?;
            if !unsent(&cur) {
                return Err("remote_cancel_not_supported");
            }
            cur["taskStatus"] = json!("CANCELLED");
            save(tx, cur, "CANCELLED_UNSENT", json!({}))
        })
    }
}
/// The existing scheduler cannot report a failed list operation. Fail closed:
/// an unreadable ledger produces no eligible tasks; the error is retained for
/// the caller rather than silently interpreted as an empty successful tick.
pub struct ControllerScheduler<'a, H> {
    pub controller: &'a mut Controller,
    pub host: &'a mut H,
    pub read_error: std::cell::Cell<Option<&'static str>>,
}
impl<H: ControllerHost> SchedulerHost for ControllerScheduler<'_, H> {
    fn read_error(&self) -> Option<&'static str> {
        self.read_error.get()
    }
    fn list(&self) -> Vec<TaskSnapshot> {
        match self.controller.list() {
            Ok(ts) => ts
                .into_iter()
                .map(|t| {
                    let v = |k: &str| t[k].as_str().unwrap_or_default().to_owned();
                    TaskSnapshot {
                        key: t["spec"]["taskKey"].as_str().unwrap_or_default().into(),
                        task_status: v("taskStatus"),
                        dispatch_status: v("dispatchStatus"),
                        chat_status: v("chatStatus"),
                        depends_on: t["spec"]["dependsOn"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter_map(|v| v.as_str().map(str::to_owned))
                            .collect(),
                    }
                })
                .collect(),
            Err(e) => {
                self.read_error.set(Some(e));
                vec![]
            }
        }
    }
    fn perform(&mut self, key: &str, op: OperationKind) -> Result<()> {
        if let Some(e) = self.read_error.get() {
            return Err(e);
        }
        match op {
            OperationKind::RefreshPage => self.controller.refresh_page(key, self.host),
            OperationKind::Review => self.controller.review(key, self.host),
            OperationKind::ObserveChat => self.controller.observe_chat(key, self.host),
            OperationKind::Dispatch => self.controller.dispatch(key, self.host),
        }
        .map(|_| ())
    }
}
