//! Owner-local aggregate and bounded activity receipts for the cross-UID worker.
//! Never a tool, wire route, command log, or observation of provider health.
use crate::{
    activity::{Ledger, Outcome},
    server::isolated_web_tool_ids,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read},
    os::unix::fs::MetadataExt,
    path::Path,
    sync::Arc,
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use yesko_core::auth::private_paths::{
    atomic_write_private, open_private_file, verify_private_parent,
};
use yesko_core::platform::hyprland::process_birth;

const FILE: &str = "secure-activity.json";
const MAX_BYTES: u64 = 8192;
const INTERVAL: Duration = Duration::from_secs(3);
const MAX_AGE_SECS: u64 = 10;
const MAX_RECENT: usize = 8;
const MAX_RECENT_DURATION_MS: u64 = 24 * 60 * 60 * 1000;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Recent {
    tool: String,
    status: Outcome,
    duration_ms: u64,
    age_seconds: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Aggregate {
    requests: u64,
    succeeded: u64,
    blocked: u64,
    failed: u64,
    interrupted: u64,
    active: u64,
    average_duration_ms: Option<u64>,
    uptime_seconds: u64,
    tool_calls: BTreeMap<String, u64>,
    // A worker built before recent receipts contributed counts only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    events: Vec<Recent>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    pid: u32,
    start_ticks: u64,
    observed_unix: u64,
    counts: Aggregate,
}

fn unavailable() -> io::Error {
    io::Error::other("secure worker activity unavailable")
}

fn now() -> io::Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| unavailable())
}

fn birth(pid: u32) -> io::Result<u64> {
    // Caller already observed the exact configured systemd worker unit.
    if pid == 0 || fs::metadata(format!("/proc/{pid}"))?.uid() != unsafe { libc::geteuid() } {
        return Err(unavailable());
    }
    process_birth(pid.into())
        .filter(|ticks| *ticks != 0)
        .ok_or_else(unavailable)
}

fn valid_counts(value: &Aggregate) -> bool {
    let totals = [
        value.succeeded,
        value.blocked,
        value.failed,
        value.interrupted,
    ];
    if totals
        .iter()
        .try_fold(value.active, |total, count| total.checked_add(*count))
        != Some(value.requests)
        || value.tool_calls.len() > isolated_web_tool_ids().len()
        || value
            .tool_calls
            .iter()
            .any(|(key, count)| *count == 0 || !isolated_web_tool_ids().contains(&key.as_str()))
        || value
            .tool_calls
            .values()
            .try_fold(0_u64, |total, count| total.checked_add(*count))
            != Some(value.requests)
        || value.events.len() > MAX_RECENT
    {
        return false;
    }
    let mut remaining = totals;
    let mut by_tool = BTreeMap::<&str, u64>::new();
    value.events.iter().all(|event| {
        let count = by_tool.entry(&event.tool).or_default();
        *count += 1;
        let index = match event.status {
            Outcome::Succeeded => 0,
            Outcome::Blocked => 1,
            Outcome::Failed => 2,
            Outcome::Interrupted => 3,
        };
        let Some(left) = remaining[index].checked_sub(1) else {
            return false;
        };
        remaining[index] = left;
        event.duration_ms <= MAX_RECENT_DURATION_MS
            && event.age_seconds <= value.uptime_seconds
            && event.duration_ms <= event.age_seconds.saturating_mul(1000).saturating_add(999)
            && value
                .tool_calls
                .get(&event.tool)
                .is_some_and(|total| *count <= *total)
    })
}

fn report(path: &Path, ledger: &Ledger, pid: u32, start_ticks: u64) -> io::Result<()> {
    let state = ledger.snapshot().ok_or_else(unavailable)?;
    let counts = Aggregate {
        requests: state.requests,
        succeeded: state.succeeded,
        blocked: state.blocked,
        failed: state.failed,
        interrupted: state.interrupted,
        active: state.active,
        average_duration_ms: state.average_duration_ms,
        uptime_seconds: state.uptime_seconds,
        tool_calls: state
            .tool_calls
            .into_iter()
            .map(|(name, count)| (name.to_owned(), count))
            .collect(),
        events: state
            .events
            .into_iter()
            .filter(|event| event.duration_ms <= MAX_RECENT_DURATION_MS)
            .take(MAX_RECENT)
            .map(|event| Recent {
                tool: event.tool.into(),
                status: event.status,
                duration_ms: event.duration_ms,
                age_seconds: event.age_seconds,
            })
            .collect(),
    };
    if !valid_counts(&counts) {
        return Err(unavailable());
    }
    let bytes = serde_json::to_vec(&Receipt {
        pid,
        start_ticks,
        observed_unix: now()?,
        counts,
    })
    .map_err(io::Error::other)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(unavailable());
    }
    atomic_write_private(path, &bytes)
}

/// Publish bounded owner-local evidence after the cross-UID route admits a session.
pub(crate) fn publish(state: &Path, ledger: &Arc<Ledger>) -> io::Result<()> {
    let path = state.join(FILE);
    verify_private_parent(&path)?;
    let pid = std::process::id();
    let start_ticks = birth(pid)?;
    report(&path, ledger, pid, start_ticks)?;
    let ledger = Arc::downgrade(ledger);
    thread::Builder::new()
        .name("yesko-secure-activity".into())
        .spawn(move || loop {
            thread::sleep(INTERVAL);
            let Some(ledger) = ledger.upgrade() else {
                break;
            };
            // A missing or unwritable receipt cannot alter tool execution.
            let _ = report(&path, &ledger, pid, start_ticks);
        })?;
    Ok(())
}

/// Called only by the owner-local TUI, which independently verifies the worker PID.
pub fn secure_activity_snapshot(state: &Path, expected_pid: u32) -> io::Result<serde_json::Value> {
    let path = state.join(FILE);
    verify_private_parent(&path)?;
    let f = open_private_file(&path, libc::O_RDONLY, 0o600)?;
    let metadata = f.metadata()?;
    if metadata.nlink() != 1 || metadata.len() > MAX_BYTES {
        return Err(unavailable());
    }
    let mut bytes = Vec::new();
    f.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(unavailable());
    }
    let mut record: Receipt = serde_json::from_slice(&bytes).map_err(|_| unavailable())?;
    let age = now()?
        .checked_sub(record.observed_unix)
        .filter(|age| *age <= MAX_AGE_SECS)
        .ok_or_else(unavailable)?;
    if record.pid != expected_pid
        || birth(expected_pid)? != record.start_ticks
        || !valid_counts(&record.counts)
    {
        return Err(unavailable());
    }
    // Snapshot age is already checked. Advance only relative ages; the TUI
    // needs no timestamp or process identity to display these rows.
    for event in &mut record.counts.events {
        event.age_seconds = event.age_seconds.saturating_add(age);
    }
    serde_json::to_value(record.counts).map_err(io::Error::other)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::activity::Route;
    use serde_json::{json, Value};
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn only_scoped_telemetry_is_accepted_and_stale_process_is_rejected() {
        let state = tempfile::tempdir().unwrap();
        fs::set_permissions(state.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let ledger = Ledger::default();
        ledger
            .begin("list_files", Route::Secure)
            .unwrap()
            .finish(Outcome::Succeeded);
        ledger
            .begin("run_command", Route::Secure)
            .unwrap()
            .finish(Outcome::Blocked);
        let pid = std::process::id();
        let start_ticks = birth(pid).unwrap();
        let path = state.path().join(FILE);
        report(&path, &ledger, pid, start_ticks).unwrap();
        let result = secure_activity_snapshot(state.path(), pid).unwrap();
        assert_eq!(result["requests"], 2);
        assert_eq!(result["toolCalls"]["run_command"], 1);
        let latest = &result["events"][0];
        assert_eq!(latest["tool"], "run_command");
        assert_eq!(latest["status"], "blocked");
        assert!(latest["durationMs"].as_u64().is_some());
        assert!(latest["ageSeconds"].as_u64().is_some());
        assert_eq!(latest.as_object().unwrap().len(), 4);
        assert!(secure_activity_snapshot(state.path(), 0).is_err());
        let mut receipt: Receipt = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        receipt.start_ticks += 1;
        atomic_write_private(&path, &serde_json::to_vec(&receipt).unwrap()).unwrap();
        assert!(secure_activity_snapshot(state.path(), pid).is_err());
        receipt.start_ticks = start_ticks;
        receipt.observed_unix = now().unwrap() - MAX_AGE_SECS - 1;
        atomic_write_private(&path, &serde_json::to_vec(&receipt).unwrap()).unwrap();
        assert!(secure_activity_snapshot(state.path(), pid).is_err());
    }

    #[test]
    fn receipt_keeps_eight_real_completed_events_and_accepts_legacy_counts() {
        let state = tempfile::tempdir().unwrap();
        fs::set_permissions(state.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let ledger = Ledger::default();
        for _ in 0..10 {
            ledger
                .begin("list_files", Route::Secure)
                .unwrap()
                .finish(Outcome::Succeeded);
        }
        // A still-active call is counted but cannot generate a recent row.
        let _active = ledger.begin("run_command", Route::Secure).unwrap();
        ledger
            .begin("read_file", Route::Secure)
            .unwrap()
            .finish(Outcome::Blocked);
        let pid = std::process::id();
        let path = state.path().join(FILE);
        report(&path, &ledger, pid, birth(pid).unwrap()).unwrap();
        let record = secure_activity_snapshot(state.path(), pid).unwrap();
        assert_eq!(record["requests"], 12);
        assert_eq!(record["active"], 1);
        let events = record["events"].as_array().unwrap();
        assert_eq!(events.len(), MAX_RECENT);
        assert_eq!(events[0]["tool"], "read_file");
        assert_eq!(events[0]["status"], "blocked");
        assert!(events[1..].iter().all(|event| {
            event["tool"] == "list_files"
                && event["status"] == "succeeded"
                && event.as_object().is_some_and(|fields| fields.len() == 4)
        }));
        let mut legacy: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        legacy["counts"].as_object_mut().unwrap().remove("events");
        atomic_write_private(&path, &serde_json::to_vec(&legacy).unwrap()).unwrap();
        let old = secure_activity_snapshot(state.path(), pid).unwrap();
        assert_eq!(old["requests"], 12);
        assert!(old.get("events").is_none());
    }

    #[test]
    fn rejects_private_or_unsubstantiated_recent_rows() {
        let state = tempfile::tempdir().unwrap();
        fs::set_permissions(state.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let ledger = Ledger::default();
        ledger
            .begin("list_files", Route::Secure)
            .unwrap()
            .finish(Outcome::Succeeded);
        let pid = std::process::id();
        let path = state.path().join(FILE);
        report(&path, &ledger, pid, birth(pid).unwrap()).unwrap();
        let original: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        for (key, data) in [
            ("arguments", json!("synthetic do not display")),
            ("result", json!("synthetic do not display")),
            ("tool", json!("desktop_snapshot")),
            ("tool", json!("read_file")),
            ("status", json!("invented")),
            ("status", json!("failed")),
            ("durationMs", json!(MAX_RECENT_DURATION_MS + 1)),
            ("ageSeconds", json!(u64::MAX)),
        ] {
            let mut bad = original.clone();
            bad["counts"]["events"][0][key] = data;
            atomic_write_private(&path, &serde_json::to_vec(&bad).unwrap()).unwrap();
            assert!(
                secure_activity_snapshot(state.path(), pid).is_err(),
                "{key}"
            );
        }
        let mut duplicated = original.clone();
        duplicated["counts"]["events"] = json!([
            original["counts"]["events"][0].clone(),
            original["counts"]["events"][0].clone()
        ]);
        atomic_write_private(&path, &serde_json::to_vec(&duplicated).unwrap()).unwrap();
        assert!(secure_activity_snapshot(state.path(), pid).is_err());

        let mut older = original;
        older["observed_unix"] = json!(now().unwrap() - 2);
        atomic_write_private(&path, &serde_json::to_vec(&older).unwrap()).unwrap();
        let fresh = secure_activity_snapshot(state.path(), pid).unwrap();
        assert!(fresh["events"][0]["ageSeconds"].as_u64().unwrap() >= 2);
    }
}
