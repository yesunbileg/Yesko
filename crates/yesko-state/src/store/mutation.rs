//! Atomic mutation implementation for the actions defined in workspace.mjs.
//! Only the typed service prepares these inputs; MCP dispatch is not defined here.
use super::{q, record, Db, Result, Store, StoreError};

pub(super) enum Action<'a> {
    Checkpoint,
    Complete,
    Plan,
    Recover {
        body: &'a str,
        provenance: &'a str,
    },
    Review {
        event: &'a str,
        owner_alive: bool,
        kind: &'a str,
    },
    ResolveJob {
        job: &'a str,
    },
}
pub(super) struct Prepared<'a> {
    pub id: &'a str,
    pub revision: u64,
    pub now: &'a str,
    pub action: Action<'a>,
    pub summary: &'a str,
    pub next: Option<&'a str>,
    pub plan: Option<&'a str>,
    pub evidence: Option<&'a str>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceSummary {
    pub count: u64,
    pub verified: u64,
    pub missing: u64,
    pub changed: u64,
    pub unverified: u64,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutationReceipt {
    pub task_id: String,
    pub revision: u64,
    pub state: &'static str,
    pub evidence: Option<EvidenceSummary>,
}

fn exists(db: &Db, sql: &str) -> Result<bool> {
    Ok(db.scalar(sql)?.is_some())
}
fn array(db: &Db, value: &str) -> Result<()> {
    if db
        .scalar(&format!("SELECT json_type({})", q(value)))?
        .as_deref()
        != Some("array")
    {
        return Err(StoreError::InvalidInput);
    }
    Ok(())
}
fn summary(db: &Db, evidence: &str) -> Result<EvidenceSummary> {
    let e = q(evidence);
    let rows = db.query(&format!("SELECT json_array_length({e}),count(CASE WHEN json_extract(value,'$.status')='verified' THEN 1 END),count(CASE WHEN json_extract(value,'$.status')='missing' THEN 1 END),count(CASE WHEN json_extract(value,'$.status')='changed' THEN 1 END),count(CASE WHEN COALESCE(json_extract(value,'$.status'),'') NOT IN ('verified','missing','changed') THEN 1 END) FROM json_each({e})"))?;
    let r = rows.first().ok_or(StoreError::InvalidInput)?;
    let n = |i: usize| {
        r.get(i)
            .and_then(|v| v.as_deref())
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or(StoreError::InvalidInput)
    };
    Ok(EvidenceSummary {
        count: n(0)?,
        verified: n(1)?,
        missing: n(2)?,
        changed: n(3)?,
        unverified: n(4)?,
    })
}
impl Store {
    pub(super) fn mutate_prepared(&mut self, r: Prepared<'_>) -> Result<MutationReceipt> {
        if r.revision >= i64::MAX as u64 {
            return Err(StoreError::InvalidInput);
        }
        self.db.txn(|| {
            let db = &self.db;
            let key = q(r.id);
            let row = db.query(&format!("SELECT state,revision FROM tasks WHERE id={key}"))?;
            let row = row.first().ok_or(StoreError::NotFound)?;
            if row[0].as_deref() != Some("active") || row[1].as_deref().and_then(|s| s.parse::<u64>().ok()) != Some(r.revision) { return Err(StoreError::StaleOrComplete); }
            let meta = db.query(&format!("SELECT plan,evidence FROM workspace_meta WHERE task_id={key}"))?;
            let meta = meta.first().ok_or(StoreError::NotFound)?;
            let old_evidence = meta[1].as_deref().ok_or(StoreError::InvalidInput)?;
            let plan = r.plan.unwrap_or(meta[0].as_deref().ok_or(StoreError::InvalidInput)?);
            let evidence = r.evidence.unwrap_or(old_evidence);
            array(db, plan)?; array(db, evidence)?;
            let p = q(plan); let e = q(evidence); let old = q(old_evidence);
            let mut complete = false;
            let mut job_review = None;
            let kind = match r.action {
                Action::Checkpoint => "checkpoint",
                Action::Plan => "plan",
                Action::Complete => {
                    // Keep the existing candidate's fail-closed evidence baseline:
                    // completion cannot drop, rename or silently replace recorded evidence.
                    if r.evidence.is_none() { return Err(StoreError::InvalidInput); }
                    let gates = [
                        (format!("SELECT 1 FROM events WHERE task_id={key} AND status='pending' LIMIT 1"),"Pending calls require resolve_interrupted before completion"),
                        (format!("SELECT 1 FROM workspace_jobs WHERE task_id={key} AND state IN ('running','unknown','exited_unknown') LIMIT 1"),"Tracked job outcome unresolved; use jobs and poll the actual job before completion"),
                        (format!("SELECT 1 WHERE NOT EXISTS(SELECT 1 FROM workspace_specs WHERE task_id={key})"),"Recover original requirements before completing a legacy task"),
                        (format!("SELECT 1 FROM json_each({p}) WHERE COALESCE(json_extract(value,'$.state'),'') NOT IN ('done','skipped') LIMIT 1"),"Plan has incomplete steps; finish or explicitly skip them"),
                        (format!("SELECT 1 FROM json_each({e}) WHERE COALESCE(json_extract(value,'$.status'),'')<>'verified' OR length(COALESCE(json_extract(value,'$.sha256'),''))<>64 OR json_extract(value,'$.sha256') GLOB '*[^0-9a-f]*' LIMIT 1"),"Evidence is missing or unverified; inspect evidence and checkpoint again"),
                        (format!("SELECT 1 FROM json_each({old}) a WHERE NOT EXISTS(SELECT 1 FROM json_each({e}) b WHERE json_extract(b.value,'$.path')=json_extract(a.value,'$.path') AND (json_extract(a.value,'$.sha256') IS NULL OR json_extract(a.value,'$.sha256')=json_extract(b.value,'$.sha256'))) LIMIT 1"),"Evidence is missing or unverified; inspect evidence and checkpoint again"),
                    ];
                    for (gate,message) in gates { if exists(db, &gate)? { return Err(StoreError::Rejected(message)); } }
                    complete = true; "complete"
                }
                Action::Recover { body, provenance } => {
                    if body.is_empty() || body.len() > crate::workspace::SPEC_LIMIT || provenance.trim().is_empty() { return Err(StoreError::InvalidInput); }
                    if exists(db, &format!("SELECT 1 FROM workspace_specs WHERE task_id={key}"))? { return Err(StoreError::Rejected("Original requirements already saved and immutable")); }
                    db.exec(&format!("INSERT INTO workspace_specs VALUES({key},{},{},{})",q(body),q(provenance),q(r.now)))?;
                    "set_requirements"
                }
                Action::Review { event, owner_alive, kind } => {
                    if owner_alive { return Err(StoreError::Rejected("The original tool process is still alive; do not mark an active call reviewed")); }
                    if !matches!(kind,"review"|"resolve_interrupted") { return Err(StoreError::InvalidInput); }
                    db.exec(&format!("UPDATE events SET status='reviewed',finished={},details=json_set(json_remove(details,'$.owner'),'$.review',{}) WHERE task_id={key} AND id={} AND status='pending'",q(r.now),q(r.summary),q(event)))?;
                    if db.scalar("SELECT changes()")?.as_deref()!=Some("1") { return Err(StoreError::NotFound); }
                    kind
                }
                Action::ResolveJob { job } => {
                    db.exec(&format!("UPDATE workspace_jobs SET state='reviewed_unknown',observed={} WHERE task_id={key} AND id={} AND state IN ('unknown','exited_unknown')",q(r.now),q(job)))?;
                    if db.scalar("SELECT changes()")?.as_deref()!=Some("1") { return Err(StoreError::Rejected("Only unknown job outcomes can be reviewed; poll or stop running jobs first")); }
                    job_review=Some(job); "resolve_job"
                }
            };
            db.exec(&format!("UPDATE workspace_meta SET plan={p},evidence={e} WHERE task_id={key}"))?;
            if matches!(kind,"checkpoint"|"complete") {
                let next = r.next.map(q).unwrap_or_else(||"COALESCE(json_extract(checkpoint,'$.next'),'')".into());
                db.exec(&format!("UPDATE tasks SET checkpoint=json_object('summary',{},'next',{next},'evidence',json((SELECT COALESCE(json_group_array(json_extract(value,'$.path')),'[]') FROM json_each({e})))) WHERE id={key}",q(r.summary)))?;
            }
            let state=if complete {"complete"} else {"active"};
            db.exec(&format!("UPDATE tasks SET state={},revision=revision+1,updated={} WHERE id={key}",q(state),q(r.now)))?;
            record(db,r.id,kind)?;
            if let Some(job)=job_review { db.exec(&format!("UPDATE workspace_history SET snapshot=json_set(snapshot,'$.jobReview',json_object('id',{},'note',{})) WHERE task_id={key} AND revision={}",q(job),q(r.summary),r.revision+1))?; }
            Ok(MutationReceipt{task_id:r.id.into(),revision:r.revision+1,state,evidence:r.evidence.map(|v|summary(db,v)).transpose()?})
        })
    }
}
