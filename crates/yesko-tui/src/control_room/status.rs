//! The control room's verified engine state. JSON is only the terminal layout's
//! read-only projection. It must never determine whether a command is authorized.
use super::{
    lifecycle::{ManagedDaemon, SecureServices},
    tunnel::FunnelObservation,
};
use serde_json::{json, Value};
use std::time::{Duration, Instant};
use yesko_daemon::server::isolated_web_tool_ids;

pub(super) const SECURE_SNAPSHOT_TTL: Duration = Duration::from_secs(8);

/// Parse the verified peer response once. Only the typed listener flag can
/// enable Web actions. The remaining fields are display-only aggregates.
pub(super) struct LocalActivity {
    pub(super) web_listening: bool,
    metrics: serde_json::Map<String, Value>,
}

impl From<Value> for LocalActivity {
    fn from(mut data: Value) -> Self {
        let mut metrics = serde_json::Map::new();
        for key in [
            "requests",
            "succeeded",
            "blocked",
            "failed",
            "interrupted",
            "active",
            "averageDurationMs",
            "toolCalls",
            "events",
        ] {
            if let Some(field) = data.get_mut(key) {
                metrics.insert(key.into(), field.take());
            }
        }
        metrics.insert(
            "engineUptimeSeconds".into(),
            json!(data["uptimeSeconds"].as_u64()),
        );
        Self {
            web_listening: data["webListening"] == true,
            metrics,
        }
    }
}

#[derive(Default)]
pub(super) enum Engine {
    #[default]
    Checking,
    Online {
        daemon: ManagedDaemon,
        activity: Option<LocalActivity>,
        tunnel: FunnelObservation,
    },
    // Pin the exact generation selected before an outstanding read completes.
    RestartQueued(ManagedDaemon),
    Restarting,
    // The restart worker verified the new socket, but has no activity receipt.
    RestartVerified,
    Unverified,
    Unreachable,
    Stale,
}

impl Engine {
    pub(super) fn restart_pending(&self) -> bool {
        matches!(self, Self::RestartQueued(_) | Self::Restarting)
    }

    pub(super) fn can_restart(&self) -> bool {
        matches!(self, Self::Online { .. })
    }

    pub(super) fn web_ready(&self) -> bool {
        matches!(self, Self::Online { activity: Some(a), .. } if a.web_listening)
    }

    pub(super) fn project(&self, view: &mut Value) {
        view["engineProbeStale"] = json!(matches!(self, Self::Stale));
        view["canRestartEngine"] = json!(self.can_restart());
        let (daemon, funnel) = match self {
            Self::Checking => return,
            Self::Online {
                activity, tunnel, ..
            } => {
                if let Some(activity) = activity {
                    view["webListening"] = json!(activity.web_listening);
                    for (key, value) in &activity.metrics {
                        view[key] = value.clone();
                    }
                }
                (
                    "connected",
                    Some(match tunnel {
                        FunnelObservation::Ready => "ready",
                        FunnelObservation::NotVerified => "unverified",
                        FunnelObservation::DiagnosticsUnavailable => "unavailable",
                    }),
                )
            }
            Self::RestartQueued(_) | Self::RestartVerified => ("connected", None),
            Self::Restarting => ("starting", None),
            Self::Unverified | Self::Stale => ("unverified", Some("unverified")),
            Self::Unreachable => ("unreachable", None),
        };
        view["daemonStatus"] = json!(daemon);
        view["tunnelStatus"] = json!(funnel);
    }
}

#[derive(Default)]
pub(super) struct SecureObservation {
    pub(super) services: SecureServices,
    pub(super) recent_poll_timeout: Option<(u64, Instant)>,
    pub(super) activity: Option<(Value, Instant)>,
}

impl SecureObservation {
    pub(super) fn project(&self, view: &mut Value) {
        let mode = match self.services {
            SecureServices::Unverified => None,
            SecureServices::Canary => Some("canary"),
            SecureServices::Isolated { .. } => Some("isolated"),
        };
        let worker_active = matches!(
            self.services,
            SecureServices::Isolated {
                worker_pid: Some(_)
            }
        );
        view["secureTunnelServiceActive"] = json!(mode.is_some());
        view["secureTunnelMode"] = json!(mode);
        view["secureTunnelWorkerActive"] = json!(worker_active);
        if matches!(self.services, SecureServices::Isolated { .. }) {
            let age = self
                .recent_poll_timeout
                .map(|(age, since)| age.saturating_add(since.elapsed().as_secs()))
                .filter(|&age| age <= 300);
            view["securePollTimeoutAgeSeconds"] = json!(age);
        }
        if let Some((activity, _)) = self
            .activity
            .as_ref()
            .filter(|(_, at)| worker_active && at.elapsed() <= SECURE_SNAPSHOT_TTL)
        {
            view["secureActivity"] = secure_activity_fields(activity).unwrap_or(Value::Null);
        }
    }
}

fn secure_activity_fields(input: &Value) -> Option<Value> {
    let mut fields = serde_json::Map::new();
    for key in [
        "requests",
        "succeeded",
        "failed",
        "blocked",
        "interrupted",
        "active",
    ] {
        fields.insert(key.into(), json!(input[key].as_u64()?));
    }
    fields.insert(
        "averageDurationMs".into(),
        json!(input["averageDurationMs"].as_u64()),
    );
    if let Some(calls) = input["toolCalls"].as_object().filter(|calls| {
        calls.len() <= isolated_web_tool_ids().len()
            && calls.iter().all(|(tool, count)| {
                isolated_web_tool_ids().contains(&tool.as_str()) && count.as_u64().is_some()
            })
    }) {
        fields.insert("toolCalls".into(), Value::Object(calls.clone()));
    }
    if let Some(events) = input["events"]
        .as_array()
        .filter(|events| events.len() <= 8)
    {
        let events = events
            .iter()
            .filter_map(|event| {
                let tool = event["tool"].as_str()?;
                let status = event["status"].as_str()?;
                if event.as_object()?.len() != 4
                    || !isolated_web_tool_ids().contains(&tool)
                    || !matches!(status, "succeeded" | "blocked" | "failed" | "interrupted")
                {
                    return None;
                }
                Some(json!({
                    "tool": tool,
                    "status": status,
                    "durationMs": event["durationMs"].as_u64()?,
                    "ageSeconds": event["ageSeconds"].as_u64()?,
                }))
            })
            .collect();
        fields.insert("events".into(), Value::Array(events));
    }
    Some(Value::Object(fields))
}
