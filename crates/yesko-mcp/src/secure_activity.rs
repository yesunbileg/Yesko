//! Owner-local aggregate receipts for the separate cross-UID worker.
//! Never a tool, wire route, command log, or observation of provider health.
use crate::{activity::Ledger, server::web_tool_ids};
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
use yesko_auth::private_paths::{atomic_write_private, open_private_file, verify_private_parent};
use yesko_platform::hyprland::process_birth;

const FILE: &str = "secure-activity.json";
const MAX_BYTES: u64 = 8192;
const INTERVAL: Duration = Duration::from_secs(3);
const MAX_AGE_SECS: u64 = 10;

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
    let sum = |items: &[u64]| items.iter().fold(0_u64, |n, i| n.saturating_add(*i));
    value.requests
        == sum(&[
            value.succeeded,
            value.blocked,
            value.failed,
            value.interrupted,
            value.active,
        ])
        && value.tool_calls.len() <= web_tool_ids().len()
        && value
            .tool_calls
            .keys()
            .all(|key| web_tool_ids().contains(&key.as_str()))
        && value.requests
            == value
                .tool_calls
                .values()
                .fold(0_u64, |n, i| n.saturating_add(*i))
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
    atomic_write_private(path, &bytes)
}

/// Publish count-only evidence after the cross-UID route actually admits a session.
pub(crate) fn publish(state: &Path, ledger: &Arc<Ledger>) -> io::Result<()> {
    let path = state.join(FILE);
    verify_private_parent(&path)?;
    let pid = std::process::id();
    let start_ticks = birth(pid)?;
    report(&path, ledger, pid, start_ticks)?;
    let ledger = Arc::downgrade(ledger);
    thread::Builder::new()
        .name("yesko-secure-counts".into())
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
    let record: Receipt = serde_json::from_slice(&bytes).map_err(|_| unavailable())?;
    if record.pid != expected_pid
        || birth(expected_pid)? != record.start_ticks
        || now()?
            .checked_sub(record.observed_unix)
            .is_none_or(|age| age > MAX_AGE_SECS)
        || !valid_counts(&record.counts)
    {
        return Err(unavailable());
    }
    serde_json::to_value(record.counts).map_err(io::Error::other)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::activity::Outcome;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn only_count_telemetry_is_accepted_and_stale_process_is_rejected() {
        let state = tempfile::tempdir().unwrap();
        fs::set_permissions(state.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let ledger = Ledger::default();
        ledger
            .begin("list_files")
            .unwrap()
            .finish(Outcome::Succeeded);
        ledger
            .begin("run_command")
            .unwrap()
            .finish(Outcome::Blocked);
        let pid = std::process::id();
        let start_ticks = birth(pid).unwrap();
        let path = state.path().join(FILE);
        report(&path, &ledger, pid, start_ticks).unwrap();
        let result = secure_activity_snapshot(state.path(), pid).unwrap();
        assert_eq!(result["requests"], 2);
        assert_eq!(result["toolCalls"]["run_command"], 1);
        assert!(result.get("events").is_none());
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
}
