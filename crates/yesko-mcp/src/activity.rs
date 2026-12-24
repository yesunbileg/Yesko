//! Per-daemon, memory-only tool dispatch counters. Never an MCP tool or HTTP route.
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, VecDeque},
    fmt,
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
    time::{Duration, Instant},
};

const MAX_RECENT: usize = 16;

/// Only built-in static names can enter the ledger, even if a future registry
/// accepts external descriptors or a client sends arbitrary request strings.
fn tool_name(name: &str) -> Option<&'static str> {
    #[cfg(feature = "native-clipboard")]
    if name == crate::desktop_clipboard::ID {
        return Some(crate::desktop_clipboard::ID);
    }
    crate::desktop_tools::LOCAL_TOOL_IDS
        .into_iter()
        .chain(crate::read_capabilities::WEB_TOOL_IDS)
        .chain(crate::private_modules::IDS)
        .find(|id| *id == name)
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum Outcome {
    Succeeded,
    Blocked,
    Failed,
    Interrupted,
}

/// Configured ingress assigned by the registry builder, never by a client.
#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum Route {
    Local,
    Tailscale,
    Secure,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Event {
    pub(crate) tool: &'static str,
    pub(crate) route: Route,
    pub(crate) status: Outcome,
    pub(crate) duration_ms: u64,
    #[serde(skip)]
    started: Instant,
    pub(crate) age_seconds: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Snapshot {
    pub(crate) uptime_seconds: u64,
    web_listening: bool,
    pub(crate) requests: u64,
    pub(crate) succeeded: u64,
    pub(crate) blocked: u64,
    pub(crate) failed: u64,
    pub(crate) interrupted: u64,
    pub(crate) active: u64,
    pub(crate) average_duration_ms: Option<u64>,
    pub(crate) tool_calls: BTreeMap<&'static str, u64>,
    pub(crate) events: Vec<Event>,
}

#[derive(Default)]
struct State {
    requests: u64,
    succeeded: u64,
    blocked: u64,
    failed: u64,
    interrupted: u64,
    active: u64,
    elapsed_ns: u128,
    tool_calls: BTreeMap<&'static str, u64>,
    recent: VecDeque<Event>,
}

/// Snapshot access is reserved for the verified owner-local control flow.
/// A poisoned accounting lock must not affect tool execution.
pub(crate) struct Ledger {
    state: Mutex<State>,
    started: Instant,
    web_listening: AtomicBool,
}

impl Default for Ledger {
    fn default() -> Self {
        Self {
            state: Mutex::new(State::default()),
            started: Instant::now(),
            web_listening: AtomicBool::new(false),
        }
    }
}

impl fmt::Debug for Ledger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ledger").finish_non_exhaustive()
    }
}

impl Ledger {
    pub(crate) fn set_web_listening(&self) {
        self.web_listening.store(true, Ordering::Relaxed);
    }

    pub(crate) fn snapshot(&self) -> Option<Snapshot> {
        let state = self.state.lock().ok()?;
        let completed = state.requests.saturating_sub(state.active);
        let now = Instant::now();
        Some(Snapshot {
            uptime_seconds: self.started.elapsed().as_secs(),
            web_listening: self.web_listening.load(Ordering::Relaxed),
            requests: state.requests,
            succeeded: state.succeeded,
            blocked: state.blocked,
            failed: state.failed,
            interrupted: state.interrupted,
            active: state.active,
            average_duration_ms: state
                .elapsed_ns
                .checked_div(u128::from(completed))
                .map(|ns| cap_u64(ns / 1_000_000)),
            tool_calls: state.tool_calls.clone(),
            events: state
                .recent
                .iter()
                .copied()
                .map(|mut event| {
                    event.age_seconds = now.saturating_duration_since(event.started).as_secs();
                    event
                })
                .collect(),
        })
    }

    pub(crate) fn begin(&self, name: &str, route: Route) -> Option<Invocation<'_>> {
        self.begin_at(name, route, Instant::now())
    }

    fn begin_at(&self, name: &str, route: Route, started: Instant) -> Option<Invocation<'_>> {
        let tool = tool_name(name)?;
        let mut state = self.state.lock().ok()?;
        state.requests = state.requests.saturating_add(1);
        state.active = state.active.saturating_add(1);
        let count = state.tool_calls.entry(tool).or_default();
        *count = count.saturating_add(1);
        Some(Invocation {
            ledger: self,
            tool,
            route,
            started,
            finished: false,
        })
    }

    fn complete(
        &self,
        tool: &'static str,
        route: Route,
        status: Outcome,
        started: Instant,
        elapsed: Duration,
    ) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        state.active = state.active.saturating_sub(1);
        let count = match status {
            Outcome::Succeeded => &mut state.succeeded,
            Outcome::Blocked => &mut state.blocked,
            Outcome::Failed => &mut state.failed,
            Outcome::Interrupted => &mut state.interrupted,
        };
        *count = count.saturating_add(1);
        state.elapsed_ns = state.elapsed_ns.saturating_add(elapsed.as_nanos());
        if state.recent.len() == MAX_RECENT {
            state.recent.pop_back();
        }
        state.recent.push_front(Event {
            tool,
            route,
            status,
            duration_ms: cap_u64(elapsed.as_millis()),
            started,
            age_seconds: 0,
        });
    }
}

fn cap_u64(value: u128) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

pub(crate) struct Invocation<'a> {
    ledger: &'a Ledger,
    tool: &'static str,
    route: Route,
    started: Instant,
    finished: bool,
}

impl Invocation<'_> {
    pub(crate) fn finish(self, status: Outcome) {
        self.finish_at(status, Instant::now());
    }

    fn finish_at(mut self, status: Outcome, ended: Instant) {
        self.finished = true;
        self.ledger.complete(
            self.tool,
            self.route,
            status,
            self.started,
            ended.saturating_duration_since(self.started),
        );
    }
}

impl Drop for Invocation<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.ledger.complete(
                self.tool,
                self.route,
                Outcome::Interrupted,
                self.started,
                self.started.elapsed(),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, to_value, Value};

    #[test]
    fn aggregate_tracks_inflight_calls_and_only_averages_finished_ones() {
        let ledger = Ledger::default();
        let start = Instant::now();
        assert_eq!(
            to_value(ledger.snapshot().unwrap()).unwrap()["averageDurationMs"],
            Value::Null
        );
        let read = ledger
            .begin_at("read_file", Route::Tailscale, start)
            .unwrap();
        let shot = ledger
            .begin_at("capture_screenshot", Route::Local, start)
            .unwrap();
        read.finish_at(Outcome::Succeeded, start + Duration::from_millis(7));
        let during = to_value(ledger.snapshot().unwrap()).unwrap();
        assert_eq!(during["requests"], 2);
        assert_eq!(during["active"], 1);
        assert_eq!(during["averageDurationMs"], 7);
        assert_eq!(
            during["toolCalls"],
            json!({"capture_screenshot": 1, "read_file": 1})
        );
        let events = during["events"].as_array().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["tool"], "read_file");
        assert_eq!(events[0]["route"], "tailscale");
        assert_eq!(events[0]["status"], "succeeded");
        assert_eq!(events[0]["durationMs"], 7);
        assert!(events[0]["ageSeconds"].as_u64().is_some());

        shot.finish_at(Outcome::Blocked, start + Duration::from_millis(9));
        let complete = to_value(ledger.snapshot().unwrap()).unwrap();
        assert_eq!(complete["active"], 0);
        assert_eq!(complete["blocked"], 1);
        assert_eq!(complete["events"][0]["route"], "local");
        assert_eq!(complete["succeeded"], 1);
        assert_eq!(complete["averageDurationMs"], 8);
    }

    #[test]
    fn recent_calls_are_newest_first_and_bounded_without_resetting_totals() {
        let ledger = Ledger::default();
        let start = Instant::now();
        for ms in 1..=20 {
            ledger
                .begin_at("list_files", Route::Tailscale, start)
                .unwrap()
                .finish_at(Outcome::Succeeded, start + Duration::from_millis(ms));
        }
        let snapshot = to_value(ledger.snapshot().unwrap()).unwrap();
        assert_eq!(snapshot["requests"], 20);
        assert_eq!(snapshot["succeeded"], 20);
        assert_eq!(snapshot["toolCalls"]["list_files"], 20);
        let events = snapshot["events"].as_array().unwrap();
        assert_eq!(events.len(), 16);
        assert_eq!(events[0]["durationMs"], 20);
        assert_eq!(events[15]["durationMs"], 5);
    }

    #[test]
    fn unrecognized_names_are_never_retained_and_dropped_calls_are_interrupted() {
        let ledger = Ledger::default();
        assert!(ledger
            .begin("user-controlled name\x1b[31m", Route::Secure)
            .is_none());
        drop(ledger.begin("desktop_snapshot", Route::Secure).unwrap());

        let snapshot = to_value(ledger.snapshot().unwrap()).unwrap();
        assert_eq!(snapshot["requests"], 1);
        assert_eq!(snapshot["active"], 0);
        assert_eq!(snapshot["interrupted"], 1);
        assert_eq!(snapshot["toolCalls"], json!({"desktop_snapshot": 1}));
        assert_eq!(snapshot["events"][0]["status"], "interrupted");
        assert_eq!(snapshot["events"][0]["route"], "secure");
        assert!(!format!("{ledger:?}").contains("desktop_snapshot"));
    }
}
