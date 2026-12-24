use serde_json::{json, Value};
use yesko_cli::terminal::render;
use yesko_cli::tui::State;

const MODES: [(usize, usize); 2] = [(80, 24), (132, 30)];

fn snapshot_with_three_routes() -> Value {
    json!({
        "host": "route-fixture",
        "platform": "linux/x86_64",
        "daemonStatus": "connected",
        "tunnelStatus": "ready",
        "engineProbeStale": false,
        "requests": 2,
        "succeeded": 2,
        "blocked": 0,
        "failed": 0,
        "interrupted": 0,
        "active": 0,
        "events": [
            {"tool": "app_list", "route": "local", "status": "succeeded", "durationMs": 5, "ageSeconds": 4},
            {"tool": "app_list", "route": "tailscale", "status": "succeeded", "durationMs": 7, "ageSeconds": 6}
        ],
        "secureTunnelServiceActive": true,
        "secureTunnelMode": "isolated",
        "secureTunnelWorkerActive": true,
        "secureActivity": {
            "requests": 1, "succeeded": 1, "blocked": 0, "failed": 0,
            "interrupted": 0, "active": 0,
            "events": [{"tool": "list_files", "status": "succeeded", "durationMs": 8, "ageSeconds": 2}]
        }
    })
}

fn screen(snapshot: &Value, width: usize, height: usize) -> String {
    let frame = render(&State::default(), snapshot, width, height);
    assert_eq!(frame.rows.len(), height);
    assert!(frame
        .rows
        .iter()
        .all(|row| row.chars().count() <= width && !row.chars().any(char::is_control)));
    frame.rows.join("\n")
}

#[test]
fn secure_poll_timeout_does_not_relabel_healthy_local_or_tailscale() {
    let mut snapshot = snapshot_with_three_routes();
    snapshot["securePollTimeoutAgeSeconds"] = json!(37);

    for (width, height) in MODES {
        let text = screen(&snapshot, width, height);
        for marker in ["LOCAL CONNECTED", "TAILSCALE LOCAL OK", "SEC POLL TIMEOUT"] {
            assert!(
                text.contains(marker),
                "missing {marker} at {width}x{height}\n{text}"
            );
        }
        assert!(!text.contains("CHATGPT CONNECTED"), "{text}");
    }
}

#[test]
fn stale_probe_cannot_republish_cached_route_badges_or_secure_worker_activity() {
    let fresh = snapshot_with_three_routes();
    let mut stale = fresh.clone();
    stale["engineProbeStale"] = json!(true);

    for (width, height) in MODES {
        let before = screen(&fresh, width, height);
        assert!(before.contains("SEC List files"), "{before}");

        let after = screen(&stale, width, height);
        for stale_claim in [
            "LOCAL CONNECTED",
            "CONNECTED DEVICE",
            "TAILSCALE LOCAL OK",
            "FUNNEL LOCAL OK",
            "SECURE REQ",
            "SEC List files",
        ] {
            assert!(
                !after.contains(stale_claim),
                "cached claim {stale_claim} at {width}x{height}\n{after}"
            );
        }
    }
}

#[test]
fn unverified_tailscale_probe_leaves_local_connected() {
    let mut snapshot = snapshot_with_three_routes();
    snapshot["tunnelStatus"] = json!("unverified");

    for (width, height) in MODES {
        let text = screen(&snapshot, width, height);
        assert!(text.contains("LOCAL CONNECTED"), "{text}");
        assert!(text.contains("FUNNEL NOT VERIFIED"), "{text}");
        assert!(!text.contains("FUNNEL LOCAL OK"), "{text}");
        assert!(!text.contains("TAILSCALE LOCAL OK"), "{text}");
    }
}

#[test]
fn unverified_local_probe_does_not_claim_connected_or_hide_ready_tailscale() {
    let mut snapshot = snapshot_with_three_routes();
    snapshot["daemonStatus"] = json!("unverified");

    for (width, height) in MODES {
        let text = screen(&snapshot, width, height);
        assert!(!text.contains("LOCAL CONNECTED"), "{text}");
        assert!(!text.contains("CONNECTED DEVICE"), "{text}");
        assert!(text.contains("TAILSCALE LOCAL OK"), "{text}");
    }
}
