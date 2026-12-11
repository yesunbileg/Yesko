//! Typed boundary for workspace state. Host callbacks implement authorization,
//! shared redaction and byte hashing; no implicit filesystem scanning occurs.
use super::{
    mutation::{Action, MutationReceipt, Prepared},
    q,
    read::{evidence_page, quote},
    Result, Store, StoreError,
};
use crate::workspace::{self, Evidence, EvidenceStatus, OwnerIdentity, SpecFile, Step, StepState};
use std::path::Path;

pub trait WorkspaceHost {
    fn authorize_root(&self, root: &str) -> Result<()>;
    fn scrub(&self, text: &str) -> String;
    fn snapshot_spec(
        &self,
        root: &str,
        input: &str,
    ) -> std::result::Result<SpecFile, workspace::Error>;
    fn inspect_evidence(
        &self,
        root: &str,
        input: &str,
    ) -> std::result::Result<Evidence, workspace::Error>;
}

/// Callers must supply a real host implementation; absence is not treated as
/// permission or proof. The underlying store is kept private in this facade.
pub struct WorkspaceService<H> {
    store: Store,
    host: H,
}

pub struct StartRequest<'a> {
    pub id: &'a str,
    pub goal: &'a str,
    pub root: &'a str,
    pub requirements: Option<&'a str>,
    pub spec_files: &'a [String],
    pub steps: Vec<Step>,
    pub now: &'a str,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartReceipt {
    pub mode: &'static str,
    pub task_id: String,
    pub revision: u64,
    pub root: Option<String>,
    pub root_from: Option<&'static str>,
}
pub struct CheckpointRequest<'a> {
    pub id: &'a str,
    pub revision: u64,
    pub summary: &'a str,
    pub next: Option<&'a str>,
    pub steps: Option<Vec<Step>>,
    pub evidence: Option<&'a [String]>,
    pub now: &'a str,
}
/// Local typed representation of the reference workspace mutation actions.
/// A leader-owned transport must map its actual request schema to these values.
pub enum MutationAction<'a> {
    Checkpoint,
    Complete,
    Plan,
    SetRequirements {
        requirements: Option<&'a str>,
        files: &'a [String],
        provenance: &'a str,
    },
    Review {
        event: &'a str,
    },
    ResolveInterrupted {
        event: &'a str,
    },
    ResolveJob {
        job: &'a str,
    },
}
pub struct MutationRequest<'a> {
    pub id: &'a str,
    pub revision: u64,
    pub action: MutationAction<'a>,
    pub summary: &'a str,
    pub next: Option<&'a str>,
    pub steps: Option<Vec<Step>>,
    pub evidence: Option<&'a [String]>,
    pub now: &'a str,
}
pub enum ReadAction<'a> {
    List {
        offset: usize,
        limit: usize,
    },
    Root {
        offset: usize,
    },
    Spec {
        offset: usize,
    },
    Plan {
        offset: usize,
        limit: usize,
    },
    History {
        offset: usize,
        limit: usize,
    },
    Checkpoint {
        revision: Option<u64>,
        field: &'a str,
        offset: usize,
    },
    Jobs {
        offset: usize,
        limit: usize,
    },
    Evidence {
        offset: usize,
        limit: usize,
    },
    Events {
        cursor: Option<i64>,
        offset: usize,
        limit: usize,
    },
    EventDetail {
        event: &'a str,
        offset: usize,
    },
    Resume {
        limit: usize,
    },
    /// Both reference status and resume route offset/cursor requests to events.
    Status {
        cursor: Option<i64>,
        offset: usize,
        limit: usize,
    },
}
fn invalid(_: workspace::Error) -> StoreError {
    StoreError::InvalidInput
}
fn array(items: impl IntoIterator<Item = String>) -> String {
    format!("[{}]", items.into_iter().collect::<Vec<_>>().join(","))
}
fn step_json(s: Step) -> String {
    let state = match s.state {
        StepState::Pending => "pending",
        StepState::Active => "active",
        StepState::Done => "done",
        StepState::Blocked => "blocked",
        StepState::Skipped => "skipped",
    };
    let note = s
        .note
        .map_or_else(String::new, |n| format!(",\"note\":{}", quote(&n)));
    format!(
        "{{\"id\":{},\"title\":{},\"state\":{}{note}}}",
        quote(&s.id),
        quote(&s.title),
        quote(state)
    )
}
fn evidence_json(e: &Evidence) -> String {
    let status = match e.status {
        EvidenceStatus::Verified => "verified",
        EvidenceStatus::Missing => "missing",
        EvidenceStatus::Changed => "changed",
        EvidenceStatus::Unverified => "unverified",
    };
    let hash = e
        .sha256
        .as_ref()
        .map_or_else(String::new, |h| format!(",\"sha256\":{}", quote(h)));
    format!(
        "{{\"path\":{},\"status\":{}{hash}}}",
        quote(&e.path),
        quote(status)
    )
}
impl<H: WorkspaceHost> WorkspaceService<H> {
    pub fn open(directory: &Path, host: H) -> Result<Self> {
        Ok(Self {
            store: Store::open(directory)?,
            host,
        })
    }
    fn root(&self, id: &str) -> Result<String> {
        let root = self.store.root(id)?;
        if self.host.scrub(&root) != root {
            return Err(StoreError::InvalidInput);
        }
        self.host.authorize_root(&root)?;
        Ok(root)
    }
    fn clean(&self, s: &str, n: usize) -> String {
        workspace::clip(&self.host.scrub(s), n)
    }
    fn plan(&self, steps: Vec<Step>) -> Result<String> {
        let mut steps = steps;
        for step in &mut steps {
            if self.host.scrub(&step.id) != step.id {
                return Err(StoreError::InvalidInput);
            }
            step.title = self.clean(&step.title, 240);
            step.note = step.note.as_ref().map(|v| self.clean(v, 400));
        }
        Ok(array(
            workspace::normalize_plan(steps)
                .map_err(invalid)?
                .into_iter()
                .map(step_json),
        ))
    }
    fn previous_evidence(&self, id: &str) -> Result<Vec<Evidence>> {
        self.evidence_rows(id, None)
    }
    fn evidence_rows(&self, id: &str, page: Option<(usize, usize)>) -> Result<Vec<Evidence>> {
        self.store.revision(id)?;
        let suffix = page.map_or_else(String::new, |(offset, limit)| {
            format!(" LIMIT {limit} OFFSET {offset}")
        });
        self.store.db.query(&format!("SELECT json_extract(j.value,'$.path'),json_extract(j.value,'$.status'),json_extract(j.value,'$.sha256') FROM workspace_meta m,json_each(m.evidence) j WHERE task_id={} ORDER BY j.key{suffix}",q(id)))?.into_iter().map(|r|{
            let status=match r[1].as_deref(){Some("verified")=>EvidenceStatus::Verified,Some("missing")=>EvidenceStatus::Missing,Some("changed")=>EvidenceStatus::Changed,_=>EvidenceStatus::Unverified};
            Ok(Evidence{path:r[0].clone().ok_or(StoreError::InvalidInput)?,status,sha256:r[2].clone()})
        }).collect()
    }
    fn inspect(&self, root: &str, inputs: &[String], previous: &[Evidence]) -> Vec<Evidence> {
        workspace::reinspect_evidence(
            inputs,
            previous,
            |p| {
                if p.is_empty() || self.host.scrub(p) != p {
                    return Err(workspace::Error::UnverifiedEvidence);
                }
                self.host.inspect_evidence(root, p)
            },
            |s| self.host.scrub(s),
        )
        .into_iter()
        .map(|mut e| {
            // Never retain a non-digest field masquerading as a hash.
            if e.sha256.as_ref().is_some_and(|h| {
                h.len() != 64
                    || !h
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            }) {
                e.sha256 = None;
                e.status = EvidenceStatus::Unverified;
            }
            e
        })
        .collect()
    }
    pub fn start(&mut self, r: StartRequest<'_>) -> Result<()> {
        self.start_receipt(r).map(|_| ())
    }
    pub fn start_receipt(&mut self, r: StartRequest<'_>) -> Result<StartReceipt> {
        if self.host.scrub(r.root) != r.root || self.host.scrub(r.id) != r.id {
            return Err(StoreError::InvalidInput);
        }
        self.host.authorize_root(r.root)?;
        let body = workspace::build_spec(
            r.goal,
            r.requirements,
            r.spec_files,
            |p| self.host.snapshot_spec(r.root, p),
            |s| self.host.scrub(s),
        )
        .map_err(invalid)?;
        let plan = self.plan(r.steps)?;
        let goal = self.clean(r.goal, 4000);
        self.store.start(r.id, &goal, r.root, &body, &plan, r.now)?;
        let exact = workspace::json_string_bytes(r.root) < 2000;
        Ok(StartReceipt {
            mode: "resumable",
            task_id: r.id.into(),
            revision: 0,
            root: exact.then(|| r.root.to_owned()),
            root_from: (!exact).then_some("root"),
        })
    }
    /// Prepare authorized inputs outside the write transaction; the store rechecks
    /// the revision inside the transaction before applying all changes together.
    pub fn mutate(&mut self, r: MutationRequest<'_>) -> Result<MutationReceipt> {
        let root = self.root(r.id)?;
        if self.store.revision(r.id)? != r.revision {
            return Err(StoreError::StaleOrComplete);
        }
        let plan = r.steps.map(|steps| self.plan(steps)).transpose()?;
        let complete = matches!(&r.action, MutationAction::Complete);
        let old = if complete {
            self.previous_evidence(r.id)?
        } else {
            vec![]
        };
        let evidence = match r.evidence {
            Some(paths) => Some(self.inspect(&root, paths, &old)),
            None if complete => Some(self.inspect(
                &root,
                &old.iter().map(|e| e.path.clone()).collect::<Vec<_>>(),
                &old,
            )),
            None => None,
        };
        let evidence = evidence
            .as_ref()
            .map(|rows| array(rows.iter().map(evidence_json)));
        let note = matches!(
            &r.action,
            MutationAction::Review { .. }
                | MutationAction::ResolveInterrupted { .. }
                | MutationAction::ResolveJob { .. }
        );
        let summary = self.clean(r.summary, if note { 1000 } else { 6000 });
        let next = r.next.map(|s| self.clean(s, 3000));
        let (body, provenance) = if let MutationAction::SetRequirements {
            requirements,
            files,
            provenance,
        } = &r.action
        {
            if requirements.map_or(true, str::is_empty) && files.is_empty() {
                return Err(StoreError::InvalidInput);
            }
            if self.store.spec(r.id)?.is_some() {
                return Err(StoreError::Rejected(
                    "Original requirements already saved and immutable",
                ));
            }
            let goal = self
                .store
                .db
                .scalar(&format!("SELECT goal FROM tasks WHERE id={}", q(r.id)))?
                .ok_or(StoreError::NotFound)?;
            (
                workspace::build_spec(
                    &goal,
                    *requirements,
                    files,
                    |p| self.host.snapshot_spec(&root, p),
                    |s| self.host.scrub(s),
                )
                .map_err(invalid)?,
                self.clean(provenance, 240),
            )
        } else {
            (String::new(), String::new())
        };
        let action = match r.action {
            MutationAction::Checkpoint => Action::Checkpoint,
            MutationAction::Complete => Action::Complete,
            MutationAction::Plan => Action::Plan,
            MutationAction::SetRequirements { .. } => Action::Recover {
                body: &body,
                provenance: &provenance,
            },
            MutationAction::Review { event } => Action::Review {
                event,
                owner_alive: self.event_owner_alive(r.id, event)?,
                kind: "review",
            },
            MutationAction::ResolveInterrupted { event } => Action::Review {
                event,
                owner_alive: self.event_owner_alive(r.id, event)?,
                kind: "resolve_interrupted",
            },
            MutationAction::ResolveJob { job } => Action::ResolveJob { job },
        };
        self.store.mutate_prepared(Prepared {
            id: r.id,
            revision: r.revision,
            now: r.now,
            action,
            summary: &summary,
            next: next.as_deref(),
            plan: plan.as_deref(),
            evidence: evidence.as_deref(),
        })
    }
    pub fn recover_requirements(
        &mut self,
        id: &str,
        revision: u64,
        requirements: Option<&str>,
        files: &[String],
        provenance: &str,
        now: &str,
    ) -> Result<()> {
        self.mutate(MutationRequest {
            id,
            revision,
            action: MutationAction::SetRequirements {
                requirements,
                files,
                provenance,
            },
            summary: "",
            next: None,
            steps: None,
            evidence: None,
            now,
        })
        .map(|_| ())
    }
    pub fn set_plan(&mut self, id: &str, revision: u64, steps: Vec<Step>, now: &str) -> Result<()> {
        self.mutate(MutationRequest {
            id,
            revision,
            action: MutationAction::Plan,
            summary: "",
            next: None,
            steps: Some(steps),
            evidence: None,
            now,
        })
        .map(|_| ())
    }
    pub fn checkpoint(&mut self, r: CheckpointRequest<'_>) -> Result<()> {
        self.mutate(MutationRequest {
            id: r.id,
            revision: r.revision,
            action: MutationAction::Checkpoint,
            summary: r.summary,
            next: r.next,
            steps: r.steps,
            evidence: r.evidence,
            now: r.now,
        })
        .map(|_| ())
    }
    pub fn complete(&mut self, id: &str, revision: u64, summary: &str, now: &str) -> Result<()> {
        self.mutate(MutationRequest {
            id,
            revision,
            action: MutationAction::Complete,
            summary,
            next: None,
            steps: None,
            evidence: None,
            now,
        })
        .map(|_| ())
    }
    pub fn resolve_job(
        &mut self,
        id: &str,
        revision: u64,
        job: &str,
        note: &str,
        now: &str,
    ) -> Result<()> {
        self.mutate(MutationRequest {
            id,
            revision,
            action: MutationAction::ResolveJob { job },
            summary: note,
            next: None,
            steps: None,
            evidence: None,
            now,
        })
        .map(|_| ())
    }
    pub fn review_event(
        &mut self,
        id: &str,
        revision: u64,
        event: &str,
        note: &str,
        now: &str,
    ) -> Result<()> {
        self.mutate(MutationRequest {
            id,
            revision,
            action: MutationAction::ResolveInterrupted { event },
            summary: note,
            next: None,
            steps: None,
            evidence: None,
            now,
        })
        .map(|_| ())
    }
    fn event_owner_alive(&self, id: &str, event: &str) -> Result<bool> {
        let row=self.store.db.query(&format!("SELECT json_extract(details,'$.owner.pid'),json_extract(details,'$.owner.boot'),json_extract(details,'$.owner.start'),json_extract(details,'$.owner.state') FROM events WHERE task_id={} AND id={} AND status='pending'",q(id),q(event)))?;
        let r = row.first().ok_or(StoreError::NotFound)?;
        let owner = match (&r[0], &r[1], &r[2]) {
            (Some(pid), Some(boot), Some(start)) => pid.parse().ok().map(|pid| OwnerIdentity {
                pid,
                boot: boot.clone(),
                start: start.clone(),
                state: r[3]
                    .as_deref()
                    .and_then(|s| s.chars().next())
                    .unwrap_or('?'),
            }),
            _ => None,
        };
        Ok(workspace::owner_alive(owner.as_ref())?)
    }
    /// Use for authorized calls. Caller-supplied owner fields are ignored.
    pub fn begin_event(
        &mut self,
        id: &str,
        event: &str,
        tool: &str,
        started: &str,
        metadata: &str,
    ) -> Result<()> {
        self.root(id)?;
        if self.host.scrub(event) != event || self.host.scrub(tool) != tool {
            return Err(StoreError::InvalidInput);
        }
        let owner = workspace::process_identity(std::process::id())?;
        let metadata = self.clean_metadata(metadata)?;
        let with_owner=self.store.db.scalar(&format!("SELECT json_set({},'$.owner',json_object('pid',{},'boot',{},'start',{},'state',{}))",q(&metadata),owner.pid,q(&owner.boot),q(&owner.start),q(&owner.state.to_string())))?.ok_or(StoreError::InvalidInput)?;
        self.store
            .begin_event(id, event, tool, started, &with_owner)
    }
    pub fn finish_event(
        &mut self,
        id: &str,
        event: &str,
        status: &str,
        finished: &str,
        metadata: &str,
    ) -> Result<bool> {
        self.root(id)?;
        let metadata = self.clean_metadata(metadata)?;
        let tool = self
            .store
            .db
            .scalar(&format!(
                "SELECT tool FROM events WHERE task_id={} AND id={} AND status='pending'",
                q(id),
                q(event)
            ))?
            .ok_or(StoreError::NotFound)?;
        let body = q(&metadata);
        let row=self.store.db.query(&format!("SELECT json_type({body},'$.running'),json_type({body},'$.exitCode'),json_extract({body},'$.exitCode'),json_extract({body},'$.readCount'),json_extract({body},'$.failedCount')"))?;
        let r = row.first().ok_or(StoreError::InvalidInput)?;
        let exit = r[2].as_deref().and_then(|v| v.parse::<i32>().ok());
        let read = r[3].as_deref().and_then(|v| v.parse::<u64>().ok());
        let failed = r[4].as_deref().and_then(|v| v.parse::<u64>().ok());
        let outcome = if r[0].as_deref() == Some("true") {
            Some("running")
        } else if r[0].as_deref() == Some("false")
            && matches!(
                tool.as_str(),
                "process_output" | "run_long_command" | "search_results"
            )
        {
            exit.map(|e| {
                if e == 0 || (tool == "search_results" && e == 1) {
                    "completed"
                } else {
                    "failed"
                }
            })
        } else if tool == "read_multiple_files" {
            match (read, failed) {
                (Some(_), Some(0)) => Some("completed"),
                (Some(0), Some(_)) => Some("failed"),
                (Some(_), Some(_)) => Some("partial"),
                _ => None,
            }
        } else {
            None
        };
        let metadata = if let Some(o) = outcome {
            self.store
                .db
                .scalar(&format!("SELECT json_set({body},'$.outcome',{})", q(o)))?
                .ok_or(StoreError::InvalidInput)?
        } else {
            metadata
        };
        self.store
            .finish_event_receipt(id, event, status, finished, &metadata)
    }
    fn clean_metadata(&self, body: &str) -> Result<String> {
        // Allowlist metadata keys, scrub all text before persistence. Nested arrays
        // are projected field-by-field; unknown fields (including stdout) vanish.
        let db = &self.store.db;
        if db
            .scalar(&format!("SELECT json_type({})", q(body)))?
            .as_deref()
            != Some("object")
        {
            return Err(StoreError::InvalidInput);
        }
        let mut fields = Vec::new();
        let allowed="'path','source','destination','cwd','directory','id','job_id','request_id','requestId','command','audit_id','pathCount','readCount','failedCount','outcome','code','exitCode','signal','timedOut','requestInterrupted','mayHavePartiallyCompleted','truncated','running','state','stopped','error','errorCode','reason','toolStatus'";
        for row in db.query(&format!(
            "SELECT key,type,value FROM json_each({}) WHERE key IN ({allowed})",
            q(body)
        ))? {
            let k = row[0].as_deref().ok_or(StoreError::InvalidInput)?;
            let v = match row[1].as_deref() {
                Some("text") => quote(&self.clean(row[2].as_deref().unwrap_or(""), 512)),
                Some("integer" | "real") => row[2].clone().ok_or(StoreError::InvalidInput)?,
                Some("true") => "true".into(),
                Some("false") => "false".into(),
                Some("null") => "null".into(),
                _ => continue,
            };
            fields.push(format!("{}:{v}", quote(k)));
        }
        let b = q(body);
        let errors=db.query(&format!("SELECT json_extract(j.value,'$.path'),json_extract(j.value,'$.error') FROM json_each({b},'$.errors') j WHERE j.type='object' LIMIT 10"))?;
        if !errors.is_empty() {
            let items = errors.iter().map(|r| {
                let path = self.clean(r[0].as_deref().unwrap_or(""), 512);
                let error = self.clean(r[1].as_deref().unwrap_or(""), 256);
                format!("{{\"path\":{},\"error\":{}}}", quote(&path), quote(&error))
            });
            fields.push(format!("\"errors\":{}", array(items)));
        }
        let observations=db.query(&format!("SELECT json_extract(j.value,'$.id'),json_type(j.value,'$.running'),json_extract(j.value,'$.state'),json_type(j.value,'$.exitCode'),json_extract(j.value,'$.exitCode'),json_type(j.value,'$.stopped') FROM json_each({b},'$.observations') j WHERE j.type='object'"))?;
        if !observations.is_empty() {
            let projected=observations.iter().filter_map(|r|{
                let id=r[0].as_deref()?;if self.host.scrub(id)!=id{return None;}
                let running=match r[1].as_deref(){Some("true")=>"true",Some("false")=>"false",_=>"null"};
                let exit=if r[3].as_deref()==Some("integer"){r[4].as_deref().and_then(|v|v.parse::<i32>().ok()).map_or("null".into(),|v|v.to_string())}else{"null".into()};
                Some(format!("{{\"id\":{},\"running\":{running},\"state\":{},\"exitCode\":{exit},\"stopped\":{}}}",quote(id),quote(&self.clean(r[2].as_deref().unwrap_or(""),80)),r[5].as_deref()==Some("true")))
            });
            fields.push(format!("\"observations\":{}", array(projected)));
        }
        Ok(format!("{{{}}}", fields.join(",")))
    }
    pub fn read_json(&self, id: Option<&str>, action: ReadAction<'_>) -> Result<String> {
        if let ReadAction::List { offset, limit } = &action {
            let output = self.store.list_json_authorized(*offset, *limit, |root| {
                if self.host.scrub(root) != root {
                    return Err(StoreError::InvalidInput);
                }
                self.host.authorize_root(root)
            })?;
            return self.checked_output(output);
        }
        let id = id.ok_or(StoreError::InvalidInput)?;
        let root = self.root(id)?;
        let output = match action {
            ReadAction::List { .. } => unreachable!(),
            ReadAction::Root { offset } => self.store.root_json(id, offset),
            ReadAction::Spec { offset } => self.store.spec_json(id, offset),
            ReadAction::Plan { offset, limit } => self.store.plan_json(id, offset, limit),
            ReadAction::History { offset, limit } => self.store.history_json(id, offset, limit),
            ReadAction::Checkpoint {
                revision,
                field,
                offset,
            } => self
                .store
                .checkpoint_detail_json(id, revision, field, offset),
            ReadAction::Jobs { offset, limit } => self.store.jobs_json(id, offset, limit),
            ReadAction::Events {
                cursor,
                offset,
                limit,
            } => self.store.events_json(id, cursor, offset, limit),
            ReadAction::EventDetail { event, offset } => {
                self.store.event_detail_page_json(id, event, offset)
            }
            ReadAction::Resume { limit } => self.store.resume_json(id, limit),
            ReadAction::Status {
                cursor,
                offset,
                limit,
            } => {
                if cursor.is_some() || offset != 0 {
                    self.store.events_json(id, cursor, offset, limit)
                } else {
                    self.store.resume_json(id, limit)
                }
            }
            ReadAction::Evidence { offset, limit } => {
                if limit == 0 {
                    return Err(StoreError::InvalidInput);
                }
                let limit = limit.min(5);
                let total = self
                    .store
                    .db
                    .scalar(&format!(
                        "SELECT json_array_length(evidence) FROM workspace_meta WHERE task_id={}",
                        q(id)
                    ))?
                    .ok_or(StoreError::NotFound)?
                    .parse::<usize>()
                    .map_err(|_| StoreError::InvalidInput)?;
                let selected = self.evidence_rows(id, Some((offset, limit)))?;
                let inputs = selected.iter().map(|e| e.path.clone()).collect::<Vec<_>>();
                let current = self.inspect(&root, &inputs, &selected);
                let items = current
                    .iter()
                    .zip(inputs.iter())
                    .map(|(e, input)| {
                        let mut item = evidence_json(e);
                        if e.status == EvidenceStatus::Changed {
                            if let Some(old) = selected
                                .iter()
                                .find(|old| old.path == e.path || old.path == *input)
                                .and_then(|old| old.sha256.as_deref())
                                .filter(|h| {
                                    h.len() == 64
                                        && h.bytes().all(|b| {
                                            b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
                                        })
                                })
                            {
                                item.pop();
                                item.push_str(&format!(",\"previousSha256\":{}}}", quote(old)));
                            }
                        }
                        item
                    })
                    .collect::<Vec<_>>();
                evidence_page(id, &items, offset, limit, total)
            }
        }?;
        self.checked_output(output)
    }
    // Fail closed on a redactor hit rather than corrupting serialized JSON.
    // Existing legacy rows still require the shared migration/privacy review.
    fn checked_output(&self, output: String) -> Result<String> {
        if self.host.scrub(&output) != output {
            return Err(StoreError::InvalidInput);
        }
        Ok(output)
    }
}
