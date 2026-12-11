//! Durable workspace actions, deliberately independent of MCP framing.
use super::{q, record, replay, Db, Result, Store, StoreError};
use crate::workspace::{bounded_rows, clip, RESUME_BYTES, SPEC_LIMIT};

fn active(db: &Db, id: &str, revision: Option<u64>) -> Result<()> {
    let row = db.query(&format!(
        "SELECT state,revision FROM tasks WHERE id={}",
        q(id)
    ))?;
    let row = row.first().ok_or(StoreError::NotFound)?;
    if row[0].as_deref() != Some("active")
        || revision.is_some_and(|r| {
            r >= i64::MAX as u64 || row[1].as_deref().and_then(|s| s.parse().ok()) != Some(r)
        })
    {
        return Err(StoreError::StaleOrComplete);
    }
    Ok(())
}
fn valid_json(db: &Db, body: &str, kind: &str) -> Result<()> {
    if db
        .scalar(&format!("SELECT json_type({})", q(body)))?
        .as_deref()
        != Some(kind)
    {
        return Err(StoreError::InvalidInput);
    }
    Ok(())
}
fn exists(db: &Db, sql: &str) -> Result<bool> {
    Ok(db.scalar(sql)?.is_some())
}
fn bump(db: &Db, id: &str, now: &str, kind: &str) -> Result<()> {
    db.exec(&format!(
        "UPDATE tasks SET revision=revision+1,updated={} WHERE id={}",
        q(now),
        q(id)
    ))?;
    record(db, id, kind)
}
// Only explicit metadata keys are retained. Values must already be scrubbed by
// the shared redactor; no file bodies, raw arguments, prompts or stdout are stored.
pub(super) fn metadata(db: &Db, body: &str, owner: bool) -> Result<String> {
    valid_json(db, body, "object")?;
    let keys="'path','source','destination','cwd','directory','id','job_id','request_id','requestId','command','audit_id','pathCount','readCount','failedCount','outcome','code','exitCode','signal','timedOut','requestInterrupted','mayHavePartiallyCompleted','truncated','running','state','stopped','error','errorCode','reason','toolStatus','observedJobs','review'";
    let extra = if owner { ",'owner'" } else { "" };
    let basic=db.scalar(&format!("SELECT COALESCE(json_group_object(key,CASE WHEN type='true' THEN json('true') WHEN type='false' THEN json('false') WHEN type='null' THEN json('null') WHEN type='object' THEN json(value) ELSE value END),'{{}}') FROM json_each({}) WHERE key IN ({keys}{extra}) AND (type IN ('text','integer','real','true','false','null') OR (key='owner' AND type='object'))",q(body)))?.ok_or(StoreError::InvalidInput)?;
    // Project error records explicitly, never retain arbitrary nested objects.
    let errors=db.scalar(&format!("SELECT COALESCE(json_group_array(json_object('path',substr(COALESCE(json_extract(value,'$.path'),''),1,512),'error',substr(COALESCE(json_extract(value,'$.error'),''),1,256))),'[]') FROM (SELECT value FROM json_each({},'$.errors') WHERE type='object' LIMIT 10)",q(body)))?.ok_or(StoreError::InvalidInput)?;
    if errors == "[]" {
        Ok(basic)
    } else {
        db.scalar(&format!(
            "SELECT json_set({},'$.errors',json({}))",
            q(&basic),
            q(&errors)
        ))?
        .ok_or(StoreError::InvalidInput)
    }
}
impl Store {
    pub fn recover_requirements(
        &mut self,
        id: &str,
        revision: u64,
        body: &str,
        provenance: &str,
        now: &str,
    ) -> Result<()> {
        if body.is_empty() || body.len() > SPEC_LIMIT || provenance.trim().is_empty() {
            return Err(StoreError::InvalidInput);
        }
        self.db.txn(|| {
            active(&self.db, id, Some(revision))?;
            self.db.exec(&format!(
                "INSERT INTO workspace_specs VALUES({},{},{},{})",
                q(id),
                q(body),
                q(&clip(provenance, 240)),
                q(now)
            ))?;
            bump(&self.db, id, now, "set_requirements")
        })
    }
    pub fn set_plan(&mut self, id: &str, revision: u64, plan: &str, now: &str) -> Result<()> {
        self.db.txn(|| {
            active(&self.db, id, Some(revision))?;
            valid_json(&self.db, plan, "array")?;
            self.db.exec(&format!(
                "UPDATE workspace_meta SET plan={} WHERE task_id={}",
                q(plan),
                q(id)
            ))?;
            bump(&self.db, id, now, "plan")
        })
    }
    pub fn begin_event(
        &mut self,
        task: &str,
        id: &str,
        tool: &str,
        started: &str,
        details: &str,
    ) -> Result<()> {
        self.db.txn(||{active(&self.db,task,None)?;let details=metadata(&self.db,details,true)?;self.db.exec(&format!("INSERT INTO events(id,task_id,tool,status,started,details) VALUES({},{},{},'pending',{},{})",q(id),q(task),q(tool),q(started),q(&details)))})
    }
    pub fn finish_event(
        &mut self,
        task: &str,
        id: &str,
        status: &str,
        finished: &str,
        details: &str,
    ) -> Result<()> {
        self.finish_event_receipt(task, id, status, finished, details)
            .map(|_| ())
    }
    /// Returns the checkpoint-due receipt in the same transaction as the event update.
    pub fn finish_event_receipt(
        &mut self,
        task: &str,
        id: &str,
        status: &str,
        finished: &str,
        details: &str,
    ) -> Result<bool> {
        if !matches!(
            status,
            "succeeded" | "failed" | "partial" | "cancelled" | "interrupted"
        ) {
            return Err(StoreError::InvalidInput);
        }
        self.db.txn(||{
   let key=format!("task_id={} AND id={} AND status='pending'",q(task),q(id));
   let row=self.db.query(&format!("SELECT tool,started FROM events WHERE {key}"))?;let row=row.first().ok_or(StoreError::NotFound)?;valid_json(&self.db,details,"object")?;
   if status=="succeeded"{
    let sql=format!("SELECT {},{},json_extract(o.value,'$.id'),json_type(o.value,'$.running'),json_extract(o.value,'$.running'),json_extract(o.value,'$.stopped'),json_extract(o.value,'$.state'),json_extract(o.value,'$.exitCode') FROM json_each(CASE WHEN json_type({d},'$.observations')='array' THEN json_extract({d},'$.observations') ELSE json_array(json({d})) END) o",q(row[0].as_deref().ok_or(StoreError::InvalidInput)?),q(row[1].as_deref().ok_or(StoreError::InvalidInput)?),d=q(details));
    for observation in self.db.query(&sql)?{replay(&self.db,task,&observation)?;}
   }
   let mut stored=metadata(&self.db,details,false)?;
   if self.db.scalar(&format!("SELECT json_type({},'$.observations')",q(details)))?.as_deref()==Some("array"){
    let n=self.db.scalar(&format!("SELECT count(*) FROM json_each({},'$.observations') j JOIN workspace_jobs w ON w.task_id={} AND w.id=json_extract(j.value,'$.id')",q(details),q(task)))?.ok_or(StoreError::InvalidInput)?;
    stored=self.db.scalar(&format!("SELECT json_set({},'$.observedJobs',{n})",q(&stored)))?.ok_or(StoreError::InvalidInput)?;
   }
   let outcome=self.db.scalar(&format!("SELECT json_extract({},'$.outcome')",q(&stored)))?;
   let final_status=if status=="succeeded"&&matches!(outcome.as_deref(),Some("failed"|"partial")){outcome.as_deref().unwrap_or(status)}else{status};
   if final_status!=status{stored=self.db.scalar(&format!("SELECT json_set({},'$.toolStatus',{})",q(&stored),q(status)))?.ok_or(StoreError::InvalidInput)?;}
   self.db.exec(&format!("UPDATE events SET status={},finished={},details={} WHERE {key}",q(final_status),q(finished),q(&stored)))?;
   let task=q(task);
   let count=self.db.scalar(&format!("SELECT count(*) FROM events e CROSS JOIN (SELECT COALESCE(MAX(created),(SELECT created FROM tasks WHERE id={task})) at FROM workspace_history WHERE task_id={task} AND kind IN ('start','checkpoint','complete','legacy_checkpoint')) h WHERE e.task_id={task} AND e.finished>h.at"))?.ok_or(StoreError::InvalidInput)?.parse::<u64>().map_err(|_|StoreError::InvalidInput)?;
   Ok(count>=8&&count%8==0)
  })
    }
    pub fn review_event(
        &mut self,
        task: &str,
        revision: u64,
        id: &str,
        owner_alive: bool,
        note: &str,
        now: &str,
    ) -> Result<()> {
        if owner_alive {
            return Err(StoreError::InvalidInput);
        }
        self.db.txn(||{active(&self.db,task,Some(revision))?;self.db.exec(&format!("UPDATE events SET status='reviewed',finished={},details=json_set(json_remove(details,'$.owner'),'$.review',{}) WHERE task_id={} AND id={} AND status='pending'",q(now),q(&clip(note,1000)),q(task),q(id)))?;if self.db.scalar("SELECT changes()")?.as_deref()!=Some("1"){return Err(StoreError::NotFound);}bump(&self.db,task,now,"resolve_interrupted")})
    }
    pub fn resolve_job(
        &mut self,
        task: &str,
        revision: u64,
        id: &str,
        note: &str,
        now: &str,
    ) -> Result<()> {
        self.db.txn(||{active(&self.db,task,Some(revision))?;self.db.exec(&format!("UPDATE workspace_jobs SET state='reviewed_unknown',observed={} WHERE task_id={} AND id={} AND state IN ('unknown','exited_unknown')",q(now),q(task),q(id)))?;if self.db.scalar("SELECT changes()")?.as_deref()!=Some("1"){return Err(StoreError::InvalidInput);}bump(&self.db,task,now,"resolve_job")?;self.db.exec(&format!("UPDATE workspace_history SET snapshot=json_set(snapshot,'$.jobReview',json_object('id',{},'note',{})) WHERE task_id={} AND revision={}",q(id),q(&clip(note,1000)),q(task),revision+1))})
    }
    /// `evidence` must be freshly inspected by the authorized host callback. All
    /// previously recorded paths/hashes must be retained; stale or missing fails closed.
    pub fn complete(
        &mut self,
        id: &str,
        revision: u64,
        summary: &str,
        evidence: &str,
        now: &str,
    ) -> Result<()> {
        self.db.txn(||{active(&self.db,id,Some(revision))?;valid_json(&self.db,evidence,"array")?;let key=q(id);let e=q(evidence);
   for sql in [format!("SELECT 1 FROM events WHERE task_id={key} AND status='pending' LIMIT 1"),format!("SELECT 1 FROM workspace_jobs WHERE task_id={key} AND state IN ('running','unknown','exited_unknown') LIMIT 1"),format!("SELECT 1 WHERE NOT EXISTS(SELECT 1 FROM workspace_specs WHERE task_id={key})"),format!("SELECT 1 FROM workspace_meta m,json_each(m.plan) j WHERE task_id={key} AND COALESCE(json_extract(j.value,'$.state'),'') NOT IN ('done','skipped') LIMIT 1"),format!("SELECT 1 FROM workspace_meta WHERE task_id={key} AND json_array_length(evidence)<>json_array_length({e})"),format!("SELECT 1 FROM workspace_meta m,json_each(m.evidence) old LEFT JOIN json_each({e}) cur ON old.key=cur.key WHERE task_id={key} AND (COALESCE(json_extract(cur.value,'$.path'),'')<>COALESCE(json_extract(old.value,'$.path'),'') OR COALESCE(json_extract(cur.value,'$.status'),'')<>'verified' OR length(COALESCE(json_extract(cur.value,'$.sha256'),''))<>64 OR json_extract(cur.value,'$.sha256') GLOB '*[^0-9a-f]*' OR (json_extract(old.value,'$.sha256') IS NOT NULL AND json_extract(old.value,'$.sha256')<>json_extract(cur.value,'$.sha256'))) LIMIT 1")]{if exists(&self.db,&sql)?{return Err(StoreError::InvalidInput);}}
   self.db.exec(&format!("UPDATE workspace_meta SET evidence={e} WHERE task_id={key}; UPDATE tasks SET state='complete',checkpoint=json_set(checkpoint,'$.summary',{},'$.evidence',json((SELECT json_group_array(json_extract(value,'$.path')) FROM json_each({e})))) WHERE id={key}",q(&clip(summary,6000))))?;bump(&self.db,id,now,"complete")
  })
    }
    pub fn event_detail_json(&self, task: &str, id: &str) -> Result<String> {
        let raw = self
            .db
            .scalar(&format!(
                "SELECT details FROM events WHERE task_id={} AND id={}",
                q(task),
                q(id)
            ))?
            .ok_or(StoreError::NotFound)?;
        metadata(&self.db, &raw, false)
    }
    /// Returns serialized compact event rows and an exclusive rowid cursor. Reserve
    /// 300 bytes for caller envelope; a too-large single row fails, never loops.
    pub fn event_page(
        &self,
        task: &str,
        cursor: Option<i64>,
        limit: usize,
    ) -> Result<(Vec<String>, Option<i64>)> {
        let limit = limit.min(50);
        if limit == 0 {
            return Err(StoreError::InvalidInput);
        }
        let rows = super::read::compact_event_rows(&self.db, task, cursor, 0, limit + 1, true)?;
        let values = rows
            .iter()
            .map(|r| r[1].clone().ok_or(StoreError::InvalidInput))
            .collect::<Result<Vec<_>>>()?;
        let n = bounded_rows(&values, limit, 300, RESUME_BYTES)
            .map_err(|_| StoreError::InvalidInput)?;
        let next = if n < rows.len() {
            Some(
                rows[n - 1][0]
                    .as_deref()
                    .ok_or(StoreError::InvalidInput)?
                    .parse()
                    .map_err(|_| StoreError::InvalidInput)?,
            )
        } else {
            None
        };
        Ok((values.into_iter().take(n).collect(), next))
    }
}

impl Store {
    /// Returns a compact JSON resume response with a hard UTF-8 byte ceiling.
    /// Full spec/root/history and event pages are available independently.
    pub fn resume_json(&self, id: &str, limit: usize) -> Result<String> {
        let key = q(id);
        let sql = |goal: u32, summary: u32, next: u32, include_root: bool| {
            format!("SELECT json_object('mode','resumable','task',json_object('id',t.id,'goal',substr(t.goal,1,{goal}),{root}'state',t.state,'revision',t.revision,'checkpoint',json_object('summary',substr(COALESCE(json_extract(t.checkpoint,'$.summary'),''),1,{summary}),'next',substr(COALESCE(json_extract(t.checkpoint,'$.next'),''),1,{next}),'more','checkpoint_detail'),'updated',t.updated),'requirements',json(CASE WHEN s.task_id IS NULL THEN json_object('available',json('false'),'warning','Recover original requirements explicitly') ELSE json_object('available',json('true'),'source',substr(s.source,1,90),'readWith','spec') END),'progress',json_object('counts',json((SELECT COALESCE(json_group_object(status,n),'{{}}') FROM (SELECT status,count(*) n FROM events WHERE task_id={key} GROUP BY status))),'lastEvent',(SELECT MAX(COALESCE(finished,started)) FROM events WHERE task_id={key}),'checkpointAt',h.at,'eventsSinceCheckpoint',(SELECT count(*) FROM events WHERE task_id={key} AND (started>h.at OR finished>h.at)),'checkpointDue',json(CASE WHEN t.state='active' AND (SELECT count(*) FROM events WHERE task_id={key} AND (started>h.at OR finished>h.at))>=8 THEN 'true' ELSE 'false' END)),'plan',json_object('counts',json((SELECT COALESCE(json_group_object(state,n),'{{}}') FROM (SELECT json_extract(value,'$.state') state,count(*) n FROM json_each(m.plan) GROUP BY state))),'next',json('[]')),'evidence',json_object('count',json_array_length(m.evidence),'verified',(SELECT count(*) FROM json_each(m.evidence) WHERE json_extract(value,'$.status')='verified'),'missing',(SELECT count(*) FROM json_each(m.evidence) WHERE json_extract(value,'$.status')='missing'),'changed',(SELECT count(*) FROM json_each(m.evidence) WHERE json_extract(value,'$.status')='changed'),'unverified',(SELECT count(*) FROM json_each(m.evidence) WHERE COALESCE(json_extract(value,'$.status'),'') NOT IN ('verified','missing','changed')),'asOf','last_checkpoint','readWith','evidence'),'unresolvedJobs',(SELECT count(*) FROM workspace_jobs WHERE task_id={key} AND state IN ('running','unknown','exited_unknown')),'pendingCount',(SELECT count(*) FROM events WHERE task_id={key} AND status='pending'),'pending',json('[]'),'jobs',json('[]'),'events',json('[]')) FROM tasks t JOIN workspace_meta m ON t.id=m.task_id LEFT JOIN workspace_specs s ON t.id=s.task_id CROSS JOIN (SELECT COALESCE(MAX(created),(SELECT created FROM tasks WHERE id={key})) at FROM workspace_history WHERE task_id={key} AND kind IN ('start','checkpoint','complete','legacy_checkpoint')) h WHERE t.id={key}",root=if include_root{"'root',t.root,"}else{"'rootFrom','root',"})
        };
        let mut base = self
            .db
            .scalar(&sql(360, 700, 420, true))?
            .ok_or(StoreError::NotFound)?;
        if base.len() > RESUME_BYTES - 300 {
            base = self
                .db
                .scalar(&sql(100, 160, 100, false))?
                .ok_or(StoreError::NotFound)?;
        }
        if base.len() > RESUME_BYTES - 40 {
            return Err(StoreError::InvalidInput);
        }
        // Add bounded pending/plan/job previews only when there is room. Counts
        // and exact root/detail retrieval remain available even without previews.
        let previews=[
   ("$.pending",format!("SELECT json_object('id',id,'tool',tool,'started',started) FROM events WHERE task_id={key} AND status='pending' ORDER BY rowid LIMIT 3")),
   ("$.plan.next",format!("SELECT json_object('id',json_extract(j.value,'$.id'),'title',substr(json_extract(j.value,'$.title'),1,100),'state',json_extract(j.value,'$.state')) FROM workspace_meta m,json_each(m.plan) j WHERE m.task_id={key} AND json_extract(j.value,'$.state') IN ('pending','active','blocked') ORDER BY j.key LIMIT 2")),
   ("$.jobs",format!("SELECT json_object('id',id,'kind',kind,'state',state) FROM workspace_jobs WHERE task_id={key} AND state IN ('running','unknown','exited_unknown') ORDER BY observed DESC,id LIMIT 2"))
  ];
        if self
            .db
            .scalar(&format!(
                "SELECT 1 FROM events WHERE task_id={key} AND status='pending' LIMIT 1"
            ))?
            .is_some()
        {
            let candidate=self.db.scalar(&format!("SELECT json_set({},'$.warning','Inspect pending calls before retrying; effects may be partial.')",q(&base)))?.ok_or(StoreError::InvalidInput)?;
            if candidate.len() <= RESUME_BYTES - 40 {
                base = candidate;
            }
        }
        for (path, sql) in previews {
            let rows = self.db.query(&sql)?;
            let items = rows
                .into_iter()
                .map(|r| r[0].clone().ok_or(StoreError::InvalidInput))
                .collect::<Result<Vec<_>>>()?;
            let arr = format!("[{}]", items.join(","));
            let candidate = self
                .db
                .scalar(&format!(
                    "SELECT json_set({},{},json({}))",
                    q(&base),
                    q(path),
                    q(&arr)
                ))?
                .ok_or(StoreError::InvalidInput)?;
            if candidate.len() <= RESUME_BYTES - 300 {
                base = candidate;
            }
        }
        let rows = super::read::compact_event_rows(&self.db, id, None, 0, limit.min(5) + 1, false)?;
        let mut items = Vec::new();
        for r in rows.iter().take(limit.min(5)) {
            let item = r[1].as_deref().ok_or(StoreError::InvalidInput)?;
            let mut next = items.clone();
            next.push(item);
            let arr = format!("[{}]", next.join(","));
            let out = self
                .db
                .scalar(&format!(
                    "SELECT json_set({},'$.events',json({}),'$.moreEvents',json('true'))",
                    q(&base),
                    q(&arr)
                ))?
                .ok_or(StoreError::InvalidInput)?;
            if out.len() > RESUME_BYTES {
                break;
            }
            items = next;
        }
        let arr = format!("[{}]", items.join(","));
        let more = if rows.len() > items.len() {
            ",'$.moreEvents',json('true')"
        } else {
            ""
        };
        let out = self
            .db
            .scalar(&format!(
                "SELECT json_set({},'$.events',json({}){more})",
                q(&base),
                q(&arr)
            ))?
            .ok_or(StoreError::InvalidInput)?;
        if out.len() > RESUME_BYTES {
            return Err(StoreError::InvalidInput);
        }
        Ok(out)
    }
}
