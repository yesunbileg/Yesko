//! Bounded workspace read actions, independent of MCP transport.
use super::{actions::metadata, q, Db, Result, Store, StoreError};
use crate::workspace::{bounded_rows, page_text, RESUME_BYTES};
use std::fmt::Write;

pub(super) fn quote(value: &str) -> String {
    let mut out = String::from("\"");
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\0'..='\u{1f}' => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

fn cap(limit: usize, max: usize) -> Result<usize> {
    if limit == 0 {
        return Err(StoreError::InvalidInput);
    }
    Ok(limit.min(max))
}
fn rows(db: &Db, sql: &str) -> Result<Vec<String>> {
    db.query(sql)?
        .into_iter()
        .map(|mut row| row.pop().flatten().ok_or(StoreError::InvalidInput))
        .collect()
}
fn budget(output: String) -> Result<String> {
    if output.len() > RESUME_BYTES {
        return Err(StoreError::InvalidInput);
    }
    Ok(output)
}
// Prefix contains the opening brace and optional fixed fields, ending in comma.
fn list_page(
    prefix: &str,
    field: &str,
    items: &[String],
    offset: usize,
    limit: usize,
) -> Result<String> {
    let reserved = prefix.len() + field.len() + 64;
    let count =
        bounded_rows(items, limit, reserved, RESUME_BYTES).map_err(|_| StoreError::InvalidInput)?;
    let more = if items.len() > count {
        format!(
            ",\"nextOffset\":{}",
            offset.checked_add(count).ok_or(StoreError::InvalidInput)?
        )
    } else {
        String::new()
    };
    budget(format!(
        "{prefix}\"{field}\":[{}]{more}}}",
        items[..count].join(",")
    ))
}
fn text_page(prefix: &str, text: &str, offset: usize, limit: usize) -> Result<String> {
    let available = RESUME_BYTES
        .checked_sub(prefix.len() + 96)
        .ok_or(StoreError::InvalidInput)?;
    let page = page_text(text, offset, limit, available).map_err(|_| StoreError::InvalidInput)?;
    let more = page
        .next_offset
        .map_or_else(String::new, |n| format!(",\"nextOffset\":{n}"));
    budget(format!(
        "{prefix}\"text\":{},\"length\":{}{more}}}",
        quote(&page.text),
        page.length
    ))
}
fn task_prefix(id: &str) -> String {
    format!("{{\"task_id\":{},", quote(id))
}

/// Same compact projection for resume, cursor pages and legacy adapter reads.
/// Only reference metadata is included; owner and raw tool bodies are excluded.
pub(super) fn compact_event_rows(
    db: &Db,
    id: &str,
    cursor: Option<i64>,
    offset: usize,
    count: usize,
    include_seq: bool,
) -> Result<super::Rows> {
    let seq = if include_seq { "'seq',rowid," } else { "" };
    let sql=format!("SELECT rowid,json_object({seq}'id',id,'tool',tool,'status',status,'started',started,'details',json(json_patch((SELECT COALESCE(json_group_object(j.key,CASE WHEN j.type='text' THEN substr(j.value,1,120) WHEN j.type='true' THEN json('true') WHEN j.type='false' THEN json('false') WHEN j.type='null' THEN json('null') ELSE j.value END),'{{}}') FROM json_each(e.details) j WHERE j.type IN ('text','true','false','null','integer','real') AND j.key IN ('path','source','destination','cwd','directory','id','job_id','request_id','requestId','command','audit_id','pathCount','readCount','failedCount','outcome','code','exitCode','signal','timedOut','requestInterrupted','mayHavePartiallyCompleted','truncated','running','state','stopped','error','errorCode','reason','toolStatus','observedJobs','review')),CASE WHEN json_type(e.details,'$.errors')='array' THEN json_object('errors',json((SELECT json_group_array(json_object('path',substr(COALESCE(json_extract(value,'$.path'),''),1,100),'error',substr(COALESCE(json_extract(value,'$.error'),''),1,100))) FROM (SELECT value FROM json_each(e.details,'$.errors') WHERE type='object' LIMIT 2)))) ELSE '{{}}' END))) FROM events e WHERE task_id={} AND rowid<{} ORDER BY rowid DESC LIMIT {} OFFSET {offset}",q(id),cursor.unwrap_or(i64::MAX),count);
    db.query(&sql)
}

impl Store {
    pub fn root(&self, id: &str) -> Result<String> {
        self.db
            .scalar(&format!("SELECT root FROM tasks WHERE id={}", q(id)))?
            .ok_or(StoreError::NotFound)
    }
    pub fn list_json(&self, offset: usize, limit: usize) -> Result<String> {
        self.list_json_authorized(offset, limit, |_| Ok(()))
    }
    pub(super) fn list_json_authorized(
        &self,
        offset: usize,
        limit: usize,
        authorize: impl Fn(&str) -> Result<()>,
    ) -> Result<String> {
        let limit = cap(limit, 50)?;
        let rows=self.db.query(&format!("SELECT root,CASE WHEN length(root)>180 THEN json_object('id',id,'goal',substr(goal,1,200),'root',substr(root,1,180),'rootFrom','root','state',state,'revision',revision,'updated',updated) ELSE json_object('id',id,'goal',substr(goal,1,200),'root',root,'state',state,'revision',revision,'updated',updated) END FROM tasks ORDER BY updated DESC,id DESC LIMIT {} OFFSET {offset}",limit+1))?;
        let items = rows
            .into_iter()
            .map(|r| {
                authorize(r[0].as_deref().ok_or(StoreError::InvalidInput)?)?;
                r[1].clone().ok_or(StoreError::InvalidInput)
            })
            .collect::<Result<Vec<_>>>()?;
        list_page("{", "tasks", &items, offset, limit)
    }
    pub fn root_json(&self, id: &str, offset: usize) -> Result<String> {
        text_page(&task_prefix(id), &self.root(id)?, offset, 1200)
    }
    pub fn spec_json(&self, id: &str, offset: usize) -> Result<String> {
        let row = self.db.query(&format!("SELECT t.root,COALESCE(s.body,t.goal),s.source FROM tasks t LEFT JOIN workspace_specs s ON s.task_id=t.id WHERE t.id={}",q(id)))?;
        let row = row.first().ok_or(StoreError::NotFound)?;
        let root = row[0].as_deref().ok_or(StoreError::InvalidInput)?;
        let body = row[1].as_deref().ok_or(StoreError::InvalidInput)?;
        let mut prefix = format!(
            "{}\"available\":{},\"source\":{},",
            task_prefix(id),
            row[2].is_some(),
            quote(row[2].as_deref().unwrap_or("legacy_goal_only"))
        );
        let root_field = format!("\"root\":{},", quote(root));
        if prefix.len() + root_field.len() <= 1200 {
            prefix.push_str(&root_field);
        } else {
            prefix.push_str("\"rootFrom\":\"root\",");
        }
        text_page(&prefix, body, offset, 800)
    }
    pub fn plan_json(&self, id: &str, offset: usize, limit: usize) -> Result<String> {
        let limit = cap(limit, 50)?;
        let rev = self.revision(id)?;
        let items=rows(&self.db,&format!("SELECT json(j.value) FROM workspace_meta m,json_each(m.plan) j WHERE m.task_id={} ORDER BY j.key LIMIT {} OFFSET {offset}",q(id),limit+1))?;
        list_page(
            &format!("{}\"revision\":{rev},", task_prefix(id)),
            "items",
            &items,
            offset,
            limit,
        )
    }
    pub fn history_json(&self, id: &str, offset: usize, limit: usize) -> Result<String> {
        self.revision(id)?;
        let limit = cap(limit, 50)?;
        let items=rows(&self.db,&format!("SELECT json_object('revision',revision,'kind',kind,'created',created) FROM workspace_history WHERE task_id={} ORDER BY revision DESC LIMIT {} OFFSET {offset}",q(id),limit+1))?;
        list_page(&task_prefix(id), "items", &items, offset, limit)
    }
    pub fn checkpoint_detail_json(
        &self,
        id: &str,
        revision: Option<u64>,
        field: &str,
        offset: usize,
    ) -> Result<String> {
        let rev = match revision {
            Some(r) => r,
            None => self.revision(id)?,
        };
        let path = match field {
            "summary" => "$.checkpoint.summary",
            "next" => "$.checkpoint.next",
            "plan" => "$.plan",
            "evidence" => "$.evidence",
            "jobReview" => "$.jobReview",
            _ => return Err(StoreError::InvalidInput),
        };
        let row=self.db.query(&format!("SELECT kind,json_extract(snapshot,{}) FROM workspace_history WHERE task_id={} AND revision={rev}",q(path),q(id)))?;
        let row = row.first().ok_or(StoreError::NotFound)?;
        let prefix = format!(
            "{}\"revision\":{rev},\"kind\":{},\"field\":{},",
            task_prefix(id),
            quote(row[0].as_deref().ok_or(StoreError::InvalidInput)?),
            quote(field)
        );
        text_page(
            &prefix,
            row[1]
                .as_deref()
                .unwrap_or(if matches!(field, "summary" | "next") {
                    ""
                } else {
                    "[]"
                }),
            offset,
            1200,
        )
    }
    pub fn jobs_json(&self, id: &str, offset: usize, limit: usize) -> Result<String> {
        self.revision(id)?;
        let limit = cap(limit, 50)?;
        let items=rows(&self.db,&format!("SELECT json_object('id',id,'kind',kind,'state',state,'exitCode',exit_code,'observed',observed) FROM workspace_jobs WHERE task_id={} ORDER BY observed DESC,id LIMIT {} OFFSET {offset}",q(id),limit+1))?;
        list_page(&task_prefix(id), "items", &items, offset, limit)
    }
    pub fn event_detail_page_json(&self, id: &str, event: &str, offset: usize) -> Result<String> {
        let row=self.db.query(&format!("SELECT tool,status,json_remove(details,'$.owner') FROM events WHERE task_id={} AND id={}",q(id),q(event)))?;
        let row = row.first().ok_or(StoreError::NotFound)?;
        let prefix = format!(
            "{}\"event_id\":{},\"tool\":{},\"status\":{},",
            task_prefix(id),
            quote(event),
            quote(row[0].as_deref().ok_or(StoreError::InvalidInput)?),
            quote(row[1].as_deref().ok_or(StoreError::InvalidInput)?)
        );
        let details = metadata(
            &self.db,
            row[2].as_deref().ok_or(StoreError::InvalidInput)?,
            false,
        )?;
        text_page(&prefix, &details, offset, 1200)
    }
    /// Cursor is exclusive. Offset is only used without a cursor, as in the reference.
    pub fn events_json(
        &self,
        id: &str,
        cursor: Option<i64>,
        offset: usize,
        limit: usize,
    ) -> Result<String> {
        self.revision(id)?;
        let limit = cap(limit, 50)?;
        let offset = if cursor.is_some() { 0 } else { offset };
        let rows = compact_event_rows(&self.db, id, cursor, offset, limit + 1, true)?;
        let items = rows
            .iter()
            .map(|r| r[1].clone().ok_or(StoreError::InvalidInput))
            .collect::<Result<Vec<_>>>()?;
        let prefix = task_prefix(id);
        let count = bounded_rows(&items, limit, prefix.len() + 128, RESUME_BYTES)
            .map_err(|_| StoreError::InvalidInput)?;
        let more = if rows.len() > count {
            let seq = rows[count - 1][0]
                .as_deref()
                .ok_or(StoreError::InvalidInput)?
                .parse::<i64>()
                .map_err(|_| StoreError::InvalidInput)?;
            format!(
                ",\"nextCursor\":{seq},\"nextOffset\":{}",
                offset.checked_add(count).ok_or(StoreError::InvalidInput)?
            )
        } else {
            String::new()
        };
        budget(format!(
            "{prefix}\"events\":[{}]{more}}}",
            items[..count].join(",")
        ))
    }
}

pub(super) fn evidence_page(
    id: &str,
    items: &[String],
    offset: usize,
    limit: usize,
    total: usize,
) -> Result<String> {
    let prefix = task_prefix(id);
    let count = bounded_rows(items, limit, prefix.len() + 80, RESUME_BYTES)
        .map_err(|_| StoreError::InvalidInput)?;
    let end = offset.checked_add(count).ok_or(StoreError::InvalidInput)?;
    let more = if end < total {
        format!(",\"nextOffset\":{end}")
    } else {
        String::new()
    };
    budget(format!(
        "{prefix}\"items\":[{}]{more}}}",
        items[..count].join(",")
    ))
}
