//! UD control room layout adapted to Yesko's native Local/Web split.
//! No I/O, runtime actions or terminal control sequences in this module.
use super::{Frame, Hit, PairingSlot, Tone, PAIRING_CODE_LEN};
use crate::tui::{Page, State};
use serde_json::Value;
use std::borrow::Cow;
use yesko_daemon::server::{
    isolated_web_tool_ids, local_tool_ids, secure_web_tool_ids, web_tool_ids,
};

type Row = (String, Tone);
type Rows = Vec<Row>;

fn row(s: impl Into<String>, tone: Tone) -> Row {
    (s.into(), tone)
}

fn clean(text: &str) -> String {
    // Keep external text to printable, single-cell characters. The Cyrillic
    // letters below include Mongolian Ө and Ү, but no combining/bidi controls.
    text.chars()
        .take(512)
        .map(|c| {
            if c.is_ascii_graphic()
                || c == ' '
                || matches!(c, '\u{0400}'..='\u{0481}' | '\u{048a}'..='\u{052f}')
            {
                c
            } else {
                '.'
            }
        })
        .collect()
}

fn field(snapshot: &Value, key: &str, fallback: &str) -> String {
    clean(snapshot[key].as_str().unwrap_or(fallback))
}

fn pad(text: &str, width: usize) -> String {
    let mut line: String = text.chars().take(width).collect();
    line.push_str(&" ".repeat(width - line.chars().count()));
    line
}

fn metric(snapshot: &Value, key: &str) -> String {
    snapshot[key]
        .as_u64()
        .map_or_else(|| "--".into(), |v| v.to_string())
}

const SEC_POLL_TIMEOUT: &str = "SEC POLL TIMEOUT";

fn engine_probe_stale(snapshot: &Value) -> bool {
    snapshot["engineProbeStale"] == true
}

fn secure_poll_timed_out(snapshot: &Value) -> bool {
    !engine_probe_stale(snapshot)
        && snapshot["secureTunnelServiceActive"].as_bool() != Some(false)
        && snapshot["secureTunnelMode"].as_str() != Some("canary")
        && snapshot["securePollTimeoutAgeSeconds"]
            .as_u64()
            .is_some_and(|age| age <= 300)
}

fn local_connection_verified(snapshot: &Value) -> bool {
    !engine_probe_stale(snapshot) && snapshot["daemonStatus"] == "connected"
}

fn tunnel_status(snapshot: &Value) -> (&'static str, Tone) {
    if engine_probe_stale(snapshot) {
        return ("FUNNEL PROBE STALE", Tone::Notice);
    }
    match snapshot["tunnelStatus"].as_str() {
        // The probe verifies the local Funnel mapping and origin, not the
        // public route from a third-party client.
        Some("ready") => ("FUNNEL LOCAL OK", Tone::Good),
        Some("starting") => ("TUNNEL STARTING", Tone::Notice),
        Some("offline" | "stopped") => ("TUNNEL OFFLINE", Tone::Failure),
        Some("unverified" | "failed") => ("FUNNEL NOT VERIFIED", Tone::Notice),
        Some("unavailable") => ("FUNNEL UNAVAILABLE", Tone::Notice),
        Some("unmanaged") => ("TUNNEL NOT MANAGED", Tone::Muted),
        _ => ("TUNNEL NOT CHECKED", Tone::Muted),
    }
}

fn secure_tunnel_status(snapshot: &Value) -> (&'static str, Tone) {
    if secure_poll_timed_out(snapshot) {
        return (SEC_POLL_TIMEOUT, Tone::Notice);
    }
    if engine_probe_stale(snapshot) {
        return ("SEC PROBE STALE", Tone::Notice);
    }
    // Unit state is local evidence, not proof that ChatGPT can reach the tunnel.
    if snapshot["secureTunnelServiceActive"] == true {
        if snapshot["secureTunnelMode"] == "isolated" {
            ("SECURE SVCS LOCAL", Tone::Notice)
        } else {
            ("SECURE SVC LOCAL", Tone::Notice)
        }
    } else {
        ("SECURE UNVERIFIED", Tone::Muted)
    }
}

fn secure_worker_activity(snapshot: &Value) -> Option<&Value> {
    (!engine_probe_stale(snapshot)
        && snapshot["secureTunnelServiceActive"] == true
        && snapshot["secureTunnelMode"] == "isolated"
        && snapshot["secureTunnelWorkerActive"] == true
        && snapshot["secureActivity"]["requests"].as_u64().is_some())
    .then_some(&snapshot["secureActivity"])
}

fn observed_sum(left: Option<u64>, right: Option<u64>) -> Option<u64> {
    match (left, right) {
        (Some(left), Some(right)) => Some(left.saturating_add(right)),
        (left, right) => left.or(right),
    }
}

fn observed_average(left: &Value, right: &Value) -> Option<u64> {
    let completed = |stats: &Value| {
        stats["requests"]
            .as_u64()?
            .checked_sub(stats["active"].as_u64()?)
    };
    match (completed(left), completed(right)) {
        (Some(a @ 1..), Some(b @ 1..)) => {
            let first = left["averageDurationMs"].as_u64()?;
            let second = right["averageDurationMs"].as_u64()?;
            let (lower, upper, upper_weight) = if first <= second {
                (first, second, b)
            } else {
                (second, first, a)
            };
            // Individual receipt averages are whole milliseconds already.
            // Weight by observed completions; use the difference to avoid overflow.
            let delta = u128::from(upper - lower) * u128::from(upper_weight)
                / (u128::from(a) + u128::from(b));
            Some(lower + delta as u64)
        }
        (Some(1..), _) => left["averageDurationMs"].as_u64(),
        (_, Some(1..)) => right["averageDurationMs"].as_u64(),
        _ => None,
    }
}

fn completion_age(event: &Value) -> u64 {
    // The ledger provides elapsed whole seconds since START. Comparing
    // estimated completion ages does not claim exact inter-route ordering.
    event["ageSeconds"].as_u64().map_or(u64::MAX, |age| {
        age.saturating_mul(1000)
            .saturating_sub(event["durationMs"].as_u64().unwrap_or(0))
    })
}

fn dashboard_activity(snapshot: &Value) -> Cow<'_, Value> {
    let Some(secure) = secure_worker_activity(snapshot) else {
        return Cow::Borrowed(snapshot);
    };
    // Merge only the reported data for this dashboard; leave connection
    // states and per-route counters/receipts untouched in the source snapshot.
    let mut observed = serde_json::Map::new();
    for key in [
        "requests",
        "succeeded",
        "failed",
        "blocked",
        "interrupted",
        "active",
    ] {
        let total = observed_sum(snapshot[key].as_u64(), secure[key].as_u64());
        observed.insert(key.into(), Value::from(total));
    }
    observed.insert(
        "averageDurationMs".into(),
        Value::from(observed_average(snapshot, secure)),
    );
    let count = |stats: &Value, tool: &str| {
        stats["toolCalls"]
            .as_object()?
            .get(tool)
            .map_or(Some(0), Value::as_u64)
    };
    let mut counts: serde_json::Map<String, Value> = TOOL_COUNTS
        .iter()
        .map(|(tool, _)| {
            // desktop_snapshot is newly optional on Web. A legacy secure
            // worker receipt does not establish that it is selected; only
            // accept a reported count. The original Web rows retain their
            // existing absent=zero behavior.
            let private = if *tool == "desktop_snapshot" {
                secure["toolCalls"].get(tool).and_then(Value::as_u64)
            } else {
                isolated_web_tool_ids()
                    .contains(tool)
                    .then(|| count(secure, tool))
                    .flatten()
            };
            let calls = observed_sum(count(snapshot, tool), private);
            ((*tool).into(), Value::from(calls))
        })
        .collect();
    // The dashboard has six summary rows, not a six-tool ledger.
    // Preserve explicitly observed capabilities for the paged detail view.
    for (stats, private) in [(snapshot, false), (secure, true)] {
        if let Some(calls) = stats["toolCalls"].as_object() {
            for (name, value) in calls {
                if TOOL_COUNTS.iter().any(|(key, _)| *key == name.as_str())
                    || !known_count_name(name)
                    || (private && !isolated_web_tool_ids().contains(&name.as_str()))
                {
                    continue;
                }
                if let Some(n) = value.as_u64() {
                    let prev = counts.get(name).and_then(Value::as_u64).unwrap_or(0);
                    counts.insert(name.clone(), Value::from(prev.saturating_add(n)));
                }
            }
        }
    }
    observed.insert("toolCalls".into(), Value::Object(counts));

    let mut native = snapshot["events"]
        .as_array()
        .into_iter()
        .flatten()
        .take(16)
        .filter(|event| event.is_object())
        .peekable();
    let mut private = secure["events"]
        .as_array()
        .into_iter()
        .flatten()
        .take(8)
        .filter_map(|event| {
            let tool = event["tool"].as_str()?;
            let status = event["status"].as_str()?;
            if !isolated_web_tool_ids().contains(&tool)
                || !matches!(status, "succeeded" | "blocked" | "failed" | "interrupted")
            {
                return None;
            }
            Some(serde_json::json!({
                "tool": tool,
                "status": status,
                "durationMs": event["durationMs"].as_u64()?,
                "ageSeconds": event["ageSeconds"].as_u64()?,
                "fromSecureWorker": true,
            }))
        })
        .peekable();
    let events = std::iter::from_fn(|| {
        // Both streams are newest completed first. Preserve each order,
        // breaking approximate cross-route ties in favor of the native feed.
        let prefer_secure = match (native.peek(), private.peek()) {
            (None, None) => return None,
            (None, Some(_)) => true,
            (Some(_), None) => false,
            (Some(left), Some(right)) => completion_age(left) > completion_age(right),
        };
        if prefer_secure {
            private.next()
        } else {
            native.next().map(|event| {
                let mut event = event.clone();
                event["fromSecureWorker"] = Value::Bool(false);
                event
            })
        }
    })
    .take(16)
    .collect();
    observed.insert("events".into(), Value::Array(events));
    Cow::Owned(Value::Object(observed))
}

fn tailscale_status(snapshot: &Value) -> (&'static str, Tone) {
    if engine_probe_stale(snapshot) {
        return ("TAILSCALE STALE", Tone::Notice);
    }
    match snapshot["tunnelStatus"].as_str() {
        Some("ready") => ("TAILSCALE LOCAL OK", Tone::Good),
        Some("unverified" | "failed") => ("TAILSCALE NOT VERIFIED", Tone::Notice),
        Some("unavailable") => ("TAILSCALE UNAVAILABLE", Tone::Notice),
        _ => ("TAILSCALE UNVERIFIED", Tone::Muted),
    }
}

fn daemon_status(snapshot: &Value) -> (&'static str, Tone) {
    if engine_probe_stale(snapshot) {
        return ("LOCAL PROBE STALE", Tone::Notice);
    }
    match snapshot["daemonStatus"].as_str() {
        Some("connected") => ("LOCAL CONNECTED", Tone::Good),
        Some("offline" | "disconnected") => ("LOCAL OFFLINE", Tone::Failure),
        Some("starting") => ("LOCAL STARTING", Tone::Notice),
        Some("unmanaged") => ("LOCAL UNMANAGED", Tone::Muted),
        Some("unverified" | "unreachable") => ("LOCAL NOT VERIFIED", Tone::Muted),
        _ => ("LOCAL NOT CHECKED", Tone::Muted),
    }
}

fn can_restart_engine(snapshot: &Value) -> bool {
    !engine_probe_stale(snapshot) && snapshot["canRestartEngine"] == true
}

fn can_stop_tunnel(snapshot: &Value) -> bool {
    snapshot["canStopTunnel"] == true
}

fn footer_actions(back: &str, snapshot: &Value, width: usize) -> String {
    let restart = if can_restart_engine(snapshot) {
        "R restart Local"
    } else {
        "R unavailable"
    };
    let mut actions = back.to_owned();
    for action in [
        Some(restart),
        can_stop_tunnel(snapshot).then_some("S stop tunnel"),
    ]
    .into_iter()
    .flatten()
    {
        if actions.len() + 3 + action.len() <= width {
            actions.push_str(" | ");
            actions.push_str(action);
        }
    }
    actions
}

fn duration(value: &Value, missing: &str) -> String {
    match value.as_f64().filter(|n| n.is_finite() && *n >= 0.0) {
        Some(n) if n >= 10_000.0 => format!("{:.0}s", n / 1000.0),
        Some(n) if n >= 1000.0 => format!("{:.1}s", n / 1000.0),
        Some(n) => format!("{:.0}ms", n),
        None => missing.to_owned(),
    }
}

fn border(width: usize, left: char, right: char) -> String {
    format!("{left}{}{right}", "─".repeat(width.saturating_sub(2)))
}

fn wrap(text: &str, width: usize) -> Vec<String> {
    if width == 0 {
        return Vec::new();
    }
    let mut rows = Vec::new();
    let mut line = String::new();
    for word in text.split_whitespace() {
        if !line.is_empty() && line.chars().count() + word.chars().count() >= width {
            rows.push(std::mem::take(&mut line));
        }
        if word.chars().count() > width {
            let chars: Vec<_> = word.chars().collect();
            let mut chunks = chars.chunks(width).peekable();
            while let Some(chunk) = chunks.next() {
                let chunk: String = chunk.iter().collect();
                if chunks.peek().is_some() {
                    rows.push(chunk);
                } else {
                    line = chunk;
                }
            }
        } else {
            if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(word);
        }
    }
    if !line.is_empty() {
        rows.push(line);
    }
    rows
}

fn elide(text: &str, width: usize) -> String {
    if text.chars().count() <= width {
        return text.to_owned();
    }
    if width == 0 {
        return String::new();
    }
    text.chars().take(width - 1).chain(['…']).collect()
}

type Line = Vec<(String, Tone)>;
type Lines = Vec<Line>;

fn single(text: impl Into<String>, tone: Tone) -> Line {
    vec![row(text, tone)]
}

fn line_width(line: &Line) -> usize {
    line.iter().map(|(text, _)| text.chars().count()).sum()
}

fn spaces(n: usize) -> (String, Tone) {
    row(" ".repeat(n), Tone::Text)
}

fn fit_line(line: Line, width: usize) -> Line {
    let mut left = width;
    let mut fitted = Line::new();
    for (text, tone) in line {
        if left == 0 {
            break;
        }
        let text: String = text.chars().take(left).collect();
        left -= text.chars().count();
        if !text.is_empty() {
            fitted.push((text, tone));
        }
    }
    if left > 0 {
        fitted.push(spaces(left));
    }
    fitted
}

fn framed(line: Line, width: usize) -> Line {
    // Donor chrome uses one space at the left and leaves the last cell blank.
    let mut result = single("│ ", Tone::Border);
    result.extend(fit_line(line, width - 4));
    result.push(row("│", Tone::Border));
    result
}

fn donor_panel(title: &str, width: usize, height: usize, body: Lines, suffix: &str) -> Lines {
    let heading = format!("╭ {title} ");
    let remaining = width.saturating_sub(heading.chars().count().saturating_add(1));
    let suffix = elide(suffix, remaining);
    let mut rows = vec![vec![
        row(heading, Tone::Gold),
        row("─".repeat(remaining - suffix.chars().count()), Tone::Gold),
        row(suffix, Tone::Muted),
        row("╮", Tone::Gold),
    ]];
    let mut body = body.into_iter();
    for _ in 0..height.saturating_sub(2) {
        let mut line = single("│", Tone::Border);
        line.extend(fit_line(body.next().unwrap_or_default(), width - 2));
        line.push(row("│", Tone::Border));
        rows.push(line);
    }
    rows.push(single(border(width, '╰', '╯'), Tone::Border));
    rows
}

fn aligned_metric(label: &str, amount: String, width: usize, tone: Tone) -> Line {
    let gap = width
        .saturating_sub(label.chars().count() + amount.chars().count())
        .max(1);
    vec![row(label, Tone::Muted), spaces(gap), row(amount, tone)]
}

const TOOL_COUNTS: [(&str, &str); 6] = [
    ("desktop_snapshot", "SNAPSHOT"),
    ("list_files", "LIST FILES"),
    ("read_file", "READ FILE"),
    ("write_file", "WRITE FILE"),
    ("delete_file", "DELETE FILE"),
    ("run_command", "TERMINAL"),
];

fn tool_count(snapshot: &Value, name: &str) -> String {
    snapshot["toolCalls"].as_object().map_or_else(
        || "--".to_owned(),
        |counts| match counts.get(name) {
            None => "0".to_owned(),
            Some(count) => count
                .as_u64()
                .map_or_else(|| "--".to_owned(), |n| n.to_string()),
        },
    )
}

fn tool_label(name: &str) -> &str {
    match name {
        "list_files" => "List files",
        "read_file" => "Read file",
        "write_file" => "Write file",
        "delete_file" => "Delete file",
        "run_command" => "Terminal command",
        "app_launch" => "Launch app",
        "app_list" => "List apps",
        "desktop_click" => "Mouse click",
        "desktop_drag" => "Mouse drag",
        "desktop_keyboard" => "Keyboard input",
        "desktop_wait" => "Wait for window",
        "desktop_ui" => "Inspect UI",
        "desktop_ui_action" => "Activate control",
        "window_action" => "Window action",
        _ => name,
    }
}

fn platform_label(snapshot: &Value) -> String {
    let raw = snapshot["platform"].as_str().unwrap_or("local MCP session");
    let platform = raw.split(" · ").next().unwrap_or(raw);
    if let Some((os, arch)) = platform.split_once('/') {
        let arch = match arch {
            "x86_64" => "x64",
            "aarch64" => "arm64",
            other => other,
        };
        clean(&format!("{os} {arch}"))
    } else {
        clean(platform)
    }
}

fn tag(tunnel: (&str, Tone)) -> Line {
    vec![row("● ", tunnel.1), row(tunnel.0, tunnel.1)]
}

fn average(snapshot: &Value) -> String {
    snapshot["averageDurationMs"]
        .as_u64()
        .map_or_else(|| "—".to_owned(), |ms| format!("{ms} ms"))
}

fn recent_age(snapshot: &Value) -> String {
    match snapshot["events"][0]["ageSeconds"].as_u64() {
        Some(0..=4) => "just now".into(),
        Some(age @ 5..=59) => format!("{age}s ago"),
        Some(age @ 60..=3599) => format!("{}m ago", age / 60),
        Some(age) => format!("{}h ago", age / 3600),
        None => String::new(),
    }
}

fn compact_label(label: &str) -> String {
    match label {
        "SUCCEEDED" => "OK".into(),
        "COMMAND TIMEOUT" | "REQUEST TIMEOUT" | "TIMED OUT" => "TIMEOUT".into(),
        "REQUEST INTERRUPTED" => "CANCELLED".into(),
        "CONNECTION ERROR" => "LINK ERROR".into(),
        "COMMAND FAILED" => "FAILED".into(),
        other => elide(other, 9),
    }
}

fn styled_event(
    icon: &str,
    name: &str,
    status: &str,
    elapsed: &str,
    width: usize,
    tone: Tone,
) -> Line {
    let full = vec![
        row(format!("{icon} "), tone),
        row(name, Tone::Text),
        spaces(2),
        row(status, tone),
        spaces(2),
        row(elapsed, Tone::Muted),
    ];
    if line_width(&full) <= width {
        return full;
    }
    // Preserve the donor’s one-line cadence on a narrow terminal, but keep
    // the truthful duration and outcome visible instead of clipping both.
    let status = compact_label(status);
    let reserved = status.chars().count() + elapsed.chars().count() + 4;
    if width <= reserved {
        return vec![row(status, tone), spaces(1), row(elapsed, Tone::Muted)];
    }
    vec![
        row(format!("{icon} "), tone),
        row(elide(name, width - reserved), Tone::Text),
        spaces(1),
        row(status, tone),
        spaces(1),
        row(elapsed, Tone::Muted),
    ]
}

fn recent_rows(snapshot: &Value, width: usize, limit: usize, verified_secure: bool) -> Lines {
    if limit == 0 {
        return Vec::new();
    }
    let Some(events) = snapshot["events"].as_array() else {
        return vec![single("Activity feed not attached", Tone::Muted)];
    };
    if events.is_empty() {
        let text = if snapshot["requests"].as_u64().is_some_and(|n| n > 0) {
            "No recent requests observed"
        } else {
            "No requests yet · use Yesko in your AI client"
        };
        return vec![single(text, Tone::Muted)];
    }
    let mut rows = Vec::new();
    for event in events.iter().take(limit) {
        if rows.len() >= limit {
            break;
        }
        let name = field(event, "tool", "Unknown tool");
        let display = tool_label(&name);
        // Only the merged, verified worker feed establishes Secure provenance.
        // Legacy native receipts have no ingress, and must never imply Local/TS.
        let route = if verified_secure && event["fromSecureWorker"] == true {
            "SEC"
        } else {
            match event["route"].as_str() {
                Some("local") => "LOCAL",
                Some("tailscale") => "WEB/TS",
                _ => "UNKNOWN",
            }
        };
        let mut display_name = format!("{route} {display}");
        let mut label = match event["reason"].as_str() {
            Some("command_timeout") => "COMMAND TIMEOUT".into(),
            Some("request_timeout") => "REQUEST TIMEOUT".into(),
            Some("request_interrupted") => "REQUEST INTERRUPTED".into(),
            Some("connection_error") => "CONNECTION ERROR".into(),
            Some("command_failed") => "COMMAND FAILED".into(),
            _ if event["status"] == "timedOut" => "TIMED OUT".into(),
            _ => field(event, "status", "unknown").to_ascii_uppercase(),
        };
        let (mut icon, mut tone) = match event["status"].as_str() {
            Some("succeeded") => ("✓", Tone::Good),
            Some("blocked") => ("!", Tone::Notice),
            Some("interrupted" | "running" | "active") => ("…", Tone::Notice),
            _ => ("×", Tone::Failure),
        };
        if event["reason"] == "request_interrupted" {
            tone = Tone::Notice;
        }
        if let Some(job) = event["jobState"].as_str() {
            let verified = event["jobVerified"] == true;
            let job = clean(job);
            let suffix = if verified { "/verified" } else { "" };
            display_name.push_str(&format!(" [{job}{suffix}]"));
            (icon, tone, label) = match (verified, job.as_str()) {
                (true, _) => ("✓", Tone::Good, "VERIFIED".into()),
                (false, "failed") => ("×", Tone::Failure, "FAILED".into()),
                _ => ("…", Tone::Notice, job.to_ascii_uppercase()),
            };
        }
        let missing = if matches!(event["status"].as_str(), Some("running" | "active")) {
            "running"
        } else {
            "--"
        };
        rows.push(styled_event(
            icon,
            &display_name,
            &label,
            &duration(&event["durationMs"], missing),
            width,
            tone,
        ));
        if event["mayHavePartiallyCompleted"] == true && rows.len() < limit {
            let detail = if name == "run_command" {
                "  Command may have partially run; verify before retry"
            } else {
                "  Changes may be partial; verify before retry"
            };
            rows.push(single(
                if detail.chars().count() <= width {
                    detail
                } else {
                    "  verify before retry"
                },
                Tone::Notice,
            ));
        }
    }
    rows
}

fn attention(snapshot: &Value) -> String {
    ["blocked", "failed", "interrupted"]
        .iter()
        .try_fold(0u64, |sum, key| {
            snapshot[key].as_u64().map(|n| sum.saturating_add(n))
        })
        .map_or_else(|| "--".into(), |n| n.to_string())
}

fn device_body(snapshot: &Value, wide: bool, width: usize, rows: usize) -> Lines {
    let (secure, secure_tone) = secure_tunnel_status(snapshot);
    let (tailscale, tailscale_tone) = tailscale_status(snapshot);
    let tailscale = if tailscale.len() > width {
        match tailscale {
            "TAILSCALE LOCAL OK" => "TS LOCAL OK",
            "TAILSCALE STALE" => "TS STALE",
            "TAILSCALE NOT VERIFIED" => "TS NOT VERIFIED",
            "TAILSCALE UNAVAILABLE" => "TS UNAVAILABLE",
            _ => "TAILSCALE UNKNOWN",
        }
    } else {
        tailscale
    };
    // Keep all three indicators in the panel if there is no room for
    // the usual branded header and spacing. The host remains in the upper bar.
    if rows < 8 {
        let mut compact = Vec::with_capacity(rows);
        if rows >= 4 {
            compact.push(single("CONNECTIONS", Tone::Gold));
        }
        compact.extend([
            tag(daemon_status(snapshot)),
            single(secure, secure_tone),
            single(tailscale, tailscale_tone),
        ]);
        return compact;
    }
    let mut lines = vec![
        single("YESKO", Tone::Gold),
        single(field(snapshot, "host", "Waiting for device"), Tone::Pale),
        single(platform_label(snapshot), Tone::Muted),
        Line::new(),
        single("CONNECTIONS", Tone::Gold),
        tag(daemon_status(snapshot)),
        single(secure, secure_tone),
        single(tailscale, tailscale_tone),
        Line::new(),
        single(
            if secure_worker_activity(snapshot).is_some() {
                "OBSERVED ACTIVITY"
            } else if wide {
                "LOCAL + WEB/TS ACTIVITY"
            } else {
                "DAEMON ACTIVITY"
            },
            Tone::Muted,
        ),
        single(
            if wide {
                "No arguments or file data stored"
            } else {
                "No file data stored"
            },
            Tone::Dim,
        ),
    ];
    if let Some(activity) = secure_worker_activity(snapshot) {
        lines.push(single(
            format!("SECURE REQ {}", metric(activity, "requests")),
            Tone::Muted,
        ));
    }
    lines
}

fn pairs(snapshot: &Value, labels: &[(&str, &str); 2]) -> Line {
    let [(first, left), (second, right)] = *labels;
    vec![
        row(left, Tone::Muted),
        spaces(1),
        row(tool_count(snapshot, first), Tone::Text),
        spaces(2),
        row(right, Tone::Muted),
        spaces(1),
        row(tool_count(snapshot, second), Tone::Text),
    ]
}

fn compact_sessions(device: &Value, snapshot: &Value, width: usize, rows: usize) -> Lines {
    let attention = attention(snapshot);
    let attention_tone = match attention.as_str() {
        "0" | "--" => Tone::Text,
        _ => Tone::Failure,
    };
    let mut lines = vec![
        single(
            if local_connection_verified(device) {
                "CONNECTED MACHINE"
            } else {
                "LOCAL MACHINE"
            },
            Tone::Gold,
        ),
        single(field(device, "host", "waiting for device"), Tone::Text),
        single(platform_label(device), Tone::Muted),
        Line::new(),
        aligned_metric("REQUESTS", metric(snapshot, "requests"), width, Tone::Pale),
        aligned_metric(
            "SUCCEEDED",
            metric(snapshot, "succeeded"),
            width,
            Tone::Good,
        ),
        aligned_metric("ATTENTION", attention, width, attention_tone),
        aligned_metric("IN FLIGHT", metric(snapshot, "active"), width, Tone::Notice),
        aligned_metric("AVG RESPONSE", average(snapshot), width, Tone::Pale),
        Line::new(),
        single("TOOL CALLS", Tone::Gold),
    ];
    let counts = if rows < 14 && secure_worker_activity(device).is_some() {
        // The standard 80x24 dashboard has room for just one pair.
        [
            [("list_files", "LIST"), ("run_command", "TERM")],
            [("desktop_snapshot", "SNAPSHOT"), ("read_file", "READ")],
            [("write_file", "WRITE"), ("delete_file", "DELETE")],
        ]
    } else {
        [
            [("desktop_snapshot", "SNAPSHOT"), ("list_files", "LIST")],
            [("read_file", "READ"), ("write_file", "WRITE")],
            [("delete_file", "DELETE"), ("run_command", "TERM")],
        ]
    };
    lines.extend(counts.iter().map(|labels| pairs(snapshot, labels)));
    lines
}

fn wide_sessions(snapshot: &Value, width: usize) -> Lines {
    let mut lines = vec![single("MCP TOOL CALLS", Tone::Gold)];
    lines.extend(
        TOOL_COUNTS.map(|(key, label)| {
            aligned_metric(label, tool_count(snapshot, key), width, Tone::Text)
        }),
    );
    lines.push(Line::new());
    lines.push(aligned_metric(
        "AVG RESPONSE",
        average(snapshot),
        width,
        Tone::Pale,
    ));
    lines
}

fn status_value(snapshot: &Value, key: &str, positive: Tone) -> Tone {
    if snapshot[key].as_u64().is_some_and(|n| n > 0) {
        positive
    } else {
        Tone::Text
    }
}

fn summary(snapshot: &Value) -> Line {
    let mut line = Line::new();
    for (label, key, tone) in [
        ("TOTAL", "requests", Tone::Pale),
        ("OK", "succeeded", Tone::Good),
        (
            "BLOCKED",
            "blocked",
            status_value(snapshot, "blocked", Tone::Notice),
        ),
        (
            "FAILED",
            "failed",
            status_value(snapshot, "failed", Tone::Failure),
        ),
        (
            "INTERRUPTED",
            "interrupted",
            status_value(snapshot, "interrupted", Tone::Failure),
        ),
        (
            "ACTIVE",
            "active",
            status_value(snapshot, "active", Tone::Notice),
        ),
    ] {
        if !line.is_empty() {
            line.push(spaces(3));
        }
        line.extend([
            row(label, Tone::Muted),
            spaces(1),
            row(metric(snapshot, key), tone),
        ]);
    }
    line
}

fn narrow_dashboard(snapshot: &Value, activity: &Value, width: usize, body: usize) -> Lines {
    let mut lines = vec![
        single(
            format!(
                "DEVICE  {}  /  {}",
                field(snapshot, "host", "waiting"),
                platform_label(snapshot)
            ),
            Tone::Text,
        ),
        vec![
            row("STATUS  ", Tone::Muted),
            row(daemon_status(snapshot).0, daemon_status(snapshot).1),
        ],
        single(
            format!(
                "REQUESTS {}  OK {}  ATTENTION {}",
                metric(activity, "requests"),
                metric(activity, "succeeded"),
                attention(activity)
            ),
            Tone::Text,
        ),
    ];
    let (secure, tone) = secure_tunnel_status(snapshot);
    if body >= 6 {
        lines.push(single(secure, tone));
    } else if line_width(&lines[1]) + 3 + secure.len() <= width {
        lines[1].extend([row(" | ", Tone::Muted), row(secure, tone)]);
    }
    // Keep activity reachable on a small terminal, instead of letting
    // the optional tool-count list push it under the fixed footer.
    if body >= 8 {
        lines.push(single(
            format!(
                "ACTIVE {}  AVG {}",
                metric(activity, "active"),
                average(activity)
            ),
            Tone::Muted,
        ));
        lines.push(Line::new());
        lines.push(single("TOOL COUNTS", Tone::Gold));
        for (name, label) in TOOL_COUNTS.into_iter().take(body.saturating_sub(10)) {
            lines.push(single(
                format!("{label} {}", tool_count(activity, name)),
                Tone::Text,
            ));
        }
    }
    lines.push(single("RECENT ACTIVITY", Tone::Gold));
    lines.extend(recent_rows(
        activity,
        width,
        body.saturating_sub(lines.len()),
        secure_worker_activity(snapshot).is_some(),
    ));
    lines.truncate(body);
    lines
}

fn dashboard(snapshot: &Value, width: usize, height: usize) -> Lines {
    let body = height - 10;
    let activity = dashboard_activity(snapshot);
    if width < 72 || body < 5 {
        return narrow_dashboard(snapshot, &activity, width.saturating_sub(4), body)
            .into_iter()
            .map(|line| framed(line, width))
            .collect();
    }
    let is_wide = width >= 120 && height >= 18;
    let left = if is_wide { 25 } else { width * 3 / 10 };
    let center = if is_wide { 31 } else { width * 3 / 10 };
    let right = width - left - center - if is_wide { 4 } else { 2 };
    let panel_height = if is_wide {
        (height - 13).clamp(5, 17)
    } else {
        (height - 10).clamp(5, 16)
    };
    let mut rows = if is_wide {
        donor_panel("REQUEST SUMMARY", width, 3, vec![summary(&activity)], "")
    } else {
        Vec::new()
    };
    let left_rows = if is_wide {
        wide_sessions(&activity, left - 2)
    } else {
        compact_sessions(snapshot, &activity, left - 2, panel_height - 2)
    };
    let left = donor_panel(
        if is_wide { "TOOL REQUESTS" } else { "SESSION" },
        left,
        panel_height,
        left_rows,
        "",
    );
    let center = donor_panel(
        "LOCAL DEVICE",
        center,
        panel_height,
        device_body(snapshot, is_wide, center - 2, panel_height - 2),
        "",
    );
    let right = donor_panel(
        "RECENT ACTIVITY",
        right,
        panel_height,
        recent_rows(
            &activity,
            right - 2,
            panel_height - 2,
            secure_worker_activity(snapshot).is_some(),
        ),
        &recent_age(&activity),
    );
    rows.extend(
        left.into_iter()
            .zip(center)
            .zip(right)
            .map(|((mut left, center), right)| {
                left.push(spaces(1));
                left.extend(center);
                left.push(spaces(1));
                left.extend(right);
                left
            }),
    );
    rows
}

fn known_count_name(name: &str) -> bool {
    isolated_web_tool_ids().contains(&name)
        || local_tool_ids().contains(&name)
        || name == "clipboard_write"
}

fn developer_tool_inventory(snapshot: &Value) -> Vec<String> {
    let local = local_tool_ids();
    let web = web_tool_ids();
    let mut groups = [Vec::new(), Vec::new(), Vec::new(), Vec::new()];
    for &name in web {
        let group = if name.starts_with("process_") || name.starts_with("run_") {
            1
        } else if name.starts_with("search_") || name == "list_searches" {
            2
        } else if name.starts_with("desktop_")
            || name.starts_with("app_")
            || matches!(name, "capture_screenshot" | "window_action")
        {
            3
        } else {
            0
        };
        groups[group].push(name);
    }
    let mut rows = vec![
        format!("Local default capabilities ({})", local.len()),
        local.join(" · "),
        format!("Secure Tunnel eligible capabilities (max {})", isolated_web_tool_ids().len()),
        format!(
            "ChatGPT: isolated worker, owner-configured subset. Same-owner canary max {}. App groups: Blender, Messenger.",
            secure_web_tool_ids().len()
        ),
        format!("Web built-in capabilities ({})", web.len()),
        "Claude: Tailscale, configured tools and OAuth grant.".into(),
    ];
    rows.extend(
        ["Files", "Process", "Search", "Desktop"]
            .into_iter()
            .zip(groups)
            .filter(|(_, tools)| !tools.is_empty())
            .map(|(name, tools)| format!("{name}: {}", tools.join(" · "))),
    );
    rows.extend([
        "Your AI client manages optional plugins: Design Router, Exa, Context7.".into(),
        "Clients may group capabilities; this is not a live tools/list count.".into(),
    ]);
    let activity = dashboard_activity(snapshot);
    if let Some(counts) = activity["toolCalls"].as_object() {
        let mut reported = counts
            .iter()
            .filter_map(|(name, count)| {
                let n = count.as_u64()?;
                (n != 0 && known_count_name(name)).then(|| format!("{name}: {n}"))
            })
            .peekable();
        if reported.peek().is_some() {
            rows.push("Observed tool calls (Local / Web / Secure)".into());
            rows.extend(reported);
        }
    }
    rows
}

fn overlay(state: &State, snapshot: &Value, width: usize, height: usize) -> Rows {
    let (heading, options): (&str, Vec<String>) = match state.page() {
        Page::Home => (
            "MODULES",
            vec![
                "Choose a module by pressing its number.".into(),
                "1 Remote Desktop".into(),
                "4 Developer Tools".into(),
            ],
        ),
        Page::Remote => {
            let mut options = vec![
                format!(
                    "Local: stdio MCP | {} | {} default capabilities",
                    daemon_status(snapshot).0,
                    local_tool_ids().len()
                ),
                "Web / ChatGPT: Secure MCP Tunnel (private stdio).".into(),
                format!(
                    "Isolated: up to {} capabilities. Canary: up to {}. Only owner-enabled capabilities.",
                    isolated_web_tool_ids().len(),
                    secure_web_tool_ids().len()
                ),
            ];
            if secure_poll_timed_out(snapshot) || engine_probe_stale(snapshot) {
                options.extend([
                    format!(
                        "{}; local state needs a fresh check.",
                        secure_tunnel_status(snapshot).0
                    ),
                    "ChatGPT access not tested.".into(),
                ]);
            } else if snapshot["secureTunnelServiceActive"] == true
                && snapshot["secureTunnelMode"] == "isolated"
            {
                let worker_active = snapshot["secureTunnelWorkerActive"] == true;
                options.extend([
                    if worker_active {
                        "Isolated services active; private worker running.".into()
                    } else {
                        "Isolated services active; private worker idle (socket activation).".into()
                    },
                    "ChatGPT access not tested.".into(),
                ]);
                if let Some(activity) = secure_worker_activity(snapshot) {
                    options.push(format!(
                        "Private worker: requests {} | OK {} | attention {} | active {} | avg {}",
                        metric(activity, "requests"),
                        metric(activity, "succeeded"),
                        attention(activity),
                        metric(activity, "active"),
                        average(activity)
                    ));
                } else {
                    options.push("Private worker activity not observed.".into());
                }
            } else if snapshot["secureTunnelServiceActive"] == true {
                options.push("Local service running; ChatGPT access not tested.".into());
            } else {
                options.push(
                    "Local Secure Tunnel service not verified. ChatGPT access not tested.".into(),
                );
            }
            options.extend([
                "R: Local engine only (cohosted Web sessions may end).".into(),
                "Isolated SEC recovery, from a local admin terminal:".into(),
                "sudo systemctl try-restart yesko-secure-tunnel.service".into(),
                "This can interrupt active SEC sessions; it does not restart Local or TS.".into(),
            ]);
            options.push("Admin approval: local desktop only.".into());
            options.push(
                "Web / Claude: Tailscale HTTPS with OAuth. WEB/TS is Web ingress, not network proof."
                    .into(),
            );
            let web_status = if engine_probe_stale(snapshot) {
                "Tailscale local probe is stale. Public reachability not tested."
            } else {
                match snapshot["tunnelStatus"].as_str() {
                    Some("ready") => {
                        "Funnel local route and OAuth challenge checked. Public reachability not tested."
                    }
                    Some("unavailable") => "Tailscale local diagnostics unavailable.",
                    _ => "Tailscale local route not verified.",
                }
            };
            options.push(web_status.into());
            options.extend([
                "Tailscale Web: use Yesko daemon with --web-config.".into(),
                "Press C for native Web Tailscale URL and OAuth pairing.".into(),
            ]);
            ("REMOTE DESKTOP", options)
        }
        Page::Tools => ("DEVELOPER TOOLS", developer_tool_inventory(snapshot)),
        Page::Help => (
            "KEYBOARD HELP",
            vec![
                "Q or Ctrl+C closes the control room, not the tunnel.".into(),
                if can_restart_engine(snapshot) {
                    "R: Local engine only. It does not restart Secure or Tailscale.".into()
                } else {
                    "R is unavailable without a verified Local engine.".into()
                },
                if can_stop_tunnel(snapshot) {
                    "S stops the managed Web tunnel.".into()
                } else {
                    "External Web tunnels must be managed at their source.".into()
                },
                "Space opens modules; D opens Developer Tools from the dashboard.".into(),
                "C opens Web Tailscale pairing; ? or H opens this guide.".into(),
                "C creates or renews a Claude code. V shows/hides it; Y copies it, B copies both."
                    .into(),
                "Esc/Q returns to the control room; Tab advances a page.".into(),
                "Run Yesko tui to open this view; Yesko mcp stays on stdio.".into(),
            ],
        ),
        _ => return Vec::new(),
    };
    // Match the original UD non-C menu chrome (one-space rule insets,
    // three-space title inset and blank section row) only when it cannot
    // displace any functional content. Keep the dense paged layout otherwise.
    const CHROME: usize = 4;
    if width >= 48 && height > CHROME {
        let inset_options: Vec<_> = options.iter().flat_map(|s| wrap(s, width - 2)).collect();
        if inset_options.len() <= height - CHROME {
            let rule_width = if width > 100 {
                (width - 4).min(98)
            } else {
                (width - 3).max(30)
            };
            let rule = format!(" {}", "─".repeat(rule_width));
            let mut rows = vec![
                row(rule.clone(), Tone::Border),
                row(format!("   YESKO / {heading}"), Tone::Gold),
                row(rule, Tone::Border),
                row("", Tone::Text),
            ];
            rows.extend(
                inset_options
                    .into_iter()
                    .map(|option| row(format!("  {option}"), Tone::Text)),
            );
            return rows;
        }
    }
    let options: Vec<_> = options.iter().flat_map(|s| wrap(s, width)).collect();
    let slots = height.saturating_sub(1).max(1);
    let pages = options.len().div_ceil(slots).max(1);
    let page = state.page_offset() % pages;
    let title = if pages > 1 {
        format!("{heading}  [Tab {}/{pages}]", page + 1)
    } else {
        heading.to_owned()
    };
    let mut rows = vec![row(title, Tone::Gold)];
    rows.extend(
        options
            .into_iter()
            .skip(page * slots)
            .take(height.saturating_sub(1))
            .map(|s| row(s, Tone::Text)),
    );
    rows
}

fn web_url(snapshot: &Value) -> Option<&str> {
    let url = snapshot["webUrl"].as_str()?;
    let authority = url.strip_prefix("https://")?.strip_suffix("/mcp")?;
    let host = match authority.rsplit_once(':') {
        // Match the native Funnel HTTPS ports. An explicit :443 is not the
        // canonical owner-config resource, so only the implicit default fits.
        Some((host, "8443" | "10000")) => host,
        Some(_) => return None,
        None => authority,
    };
    (host.len() <= 253
        && host
            .strip_suffix(".ts.net")
            .is_some_and(|prefix| prefix.contains('.'))
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        }))
    .then_some(url)
}

#[derive(Default)]
struct ConnectionView {
    rows: Lines,
    hits: Vec<Hit>,
    approval_actions_visible: bool,
    pairing_actions_visible: bool,
    pairing_slot: Option<PairingSlot>,
}

impl ConnectionView {
    fn text(&mut self, label: impl Into<String>, tone: Tone) {
        self.rows.push(single(label, tone));
    }

    fn button_line(&mut self, parts: &[(Option<char>, &str, Tone)], width: usize) {
        let mut line = Line::new();
        let mut used = 0;
        for &(key, label, tone) in parts {
            let length = label.chars().count();
            if used + length > width {
                break;
            }
            if let Some(key) = key {
                self.hits.push(Hit {
                    x1: used + 1,
                    x2: used + length,
                    y: self.rows.len() + 1,
                    key,
                });
            }
            line.push(row(label, tone));
            used += length;
        }
        self.rows.push(line);
    }
}

fn exact_rows(text: &str, width: usize, tone: Tone) -> Lines {
    let chars: Vec<_> = text.chars().collect();
    chars
        .chunks(width)
        .map(|c| single(c.iter().collect::<String>(), tone))
        .collect()
}

fn safe_approval_value<'a>(selected: &'a Value, key: &str) -> Option<&'a str> {
    let value = selected[key].as_str()?;
    (!value.is_empty()
        && value.len() <= 512
        && value.bytes().all(|b| b.is_ascii_graphic() || b == b' '))
    .then_some(value)
}

fn selected_approval(snapshot: &Value, width: usize) -> Option<Lines> {
    let list = snapshot["approvalRows"].as_array()?;
    let selected = usize::try_from(snapshot["approvalIndex"].as_u64()?).ok()?;
    let request = list.get(selected)?;
    let client = safe_approval_value(request, "clientId")?;
    let callback = safe_approval_value(request, "redirectUri")?;
    let scope = safe_approval_value(request, "scope")?;
    let workspace = safe_approval_value(request, "workspace")?;
    let capabilities = usize::try_from(request["capabilityCount"].as_u64()?).ok()?;
    let confirmed_names = request["capabilities"].as_array()?;
    if capabilities == 0
        || capabilities > web_tool_ids().len()
        || confirmed_names.len() != capabilities
    {
        return None;
    }
    let names: Vec<_> = confirmed_names
        .iter()
        .map(|value| {
            let name = value.as_str()?;
            (!name.is_empty()
                && name.len() <= 64
                && name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'))
            .then_some(name)
        })
        .collect::<Option<_>>()?;
    if names
        .iter()
        .enumerate()
        .any(|(idx, name)| names[..idx].contains(name))
    {
        return None;
    }
    let reference = safe_approval_value(request, "requestRef")?;
    if reference.len() != 8
        || !reference
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return None;
    }
    let expiry = request["expiresInSeconds"].as_u64()?;
    if expiry == 0 {
        return None;
    }
    let remaining = format!("{:02}:{:02}", expiry / 60, expiry % 60);
    let mut lines = vec![aligned_metric(
        &format!("REQUEST {}/{} · ID …{reference}", selected + 1, list.len()),
        format!("Expires {remaining}"),
        width,
        Tone::Good,
    )];
    for detail in [
        format!("Client: {client}"),
        format!("Callback: {callback}"),
        format!("Scope: {scope} · Workspace: {workspace} · {capabilities} capabilities"),
    ] {
        lines.extend(exact_rows(&detail, width, Tone::Text));
    }
    lines.extend(
        wrap(&format!("Tools: {}", names.join(", ")), width)
            .into_iter()
            .map(|line| single(line, Tone::Text)),
    );
    Some(lines)
}

fn connection_body(
    state: &State,
    snapshot: &Value,
    width: usize,
    available: usize,
    spacious: bool,
) -> ConnectionView {
    const COPY: &str = " [U] Copy URL ";
    const CODE_LABEL: &str = "Code: ";
    let mut view = ConnectionView::default();
    view.text("CONNECT AN AI CLIENT", Tone::Gold);
    if available <= 2 {
        if available == 2 {
            view.text("Pairing unavailable: resize terminal", Tone::Notice);
        }
        view.rows.truncate(available);
        return view;
    }

    let url = web_url(snapshot);
    let managed = url.is_some() && state.connection_available() && snapshot["canPairWeb"] == true;
    let can_copy =
        url.is_some() && state.connection_available() && snapshot["canCopyWebUrl"] == true;
    if spacious {
        view.text("SERVER URL", Tone::Muted);
    }
    let mut copy_below = false;
    if let Some(url) = url {
        let shown = url.chars().count();
        if can_copy && shown + COPY.len() + 2 <= width {
            let gap = " ".repeat(width - shown - COPY.len());
            view.button_line(
                &[
                    (None, url, Tone::Text),
                    (None, &gap, Tone::Text),
                    (Some('u'), COPY, Tone::Secondary),
                ],
                width,
            );
        } else {
            view.rows.extend(exact_rows(url, width, Tone::Text));
            copy_below = can_copy;
        }
    } else {
        view.text("Web endpoint not verified", Tone::Muted);
    }
    if state.connection_pending() {
        view.text("Checking approval requests…", Tone::Notice);
    } else if let Some(count) = snapshot["pendingApprovals"].as_u64() {
        view.text(format!("Pending owner approvals: {count}"), Tone::Muted);
    } else {
        view.text("Owner approvals not verified", Tone::Muted);
    }
    let mut selected_visible = false;
    if !state.connection_pending() {
        if let Some(details) = selected_approval(snapshot, width) {
            let actions = " [A] Allow  [D] Deny  [Tab] Select ";
            let reserve = 1 + usize::from(snapshot["canResolveApprovals"] == true);
            let exact = details.iter().all(|line| line_width(line) <= width);
            if exact && view.rows.len() + details.len() + reserve <= available {
                view.rows.extend(details);
                if snapshot["canResolveApprovals"] == true && width >= actions.len() {
                    // Keyboard only. Never convert the currently painted approval
                    // into an unpinned click on a later selection.
                    view.text(actions, Tone::Primary);
                    selected_visible = true;
                }
            } else if view.rows.len() + 1 < available {
                view.text("Resize to review the complete request.", Tone::Muted);
            }
        }
    }
    // Keep the full approval review and the URL controls ahead of secret
    // actions. Reserve space to show the full code before arming it.
    let pairing_fits = available.saturating_sub(view.rows.len()) >= 3
        && width >= CODE_LABEL.len() + PAIRING_CODE_LEN;
    if view.rows.len() < available {
        let action = if managed && pairing_fits {
            " [C] New code "
        } else {
            " [C] Retry "
        };
        view.button_line(
            &[
                (Some('c'), action, Tone::Primary),
                (None, if copy_below { "  " } else { "" }, Tone::Text),
                (
                    copy_below.then_some('u'),
                    if copy_below { COPY } else { "" },
                    Tone::Secondary,
                ),
            ],
            width,
        );
    }
    if view.rows.len() < available {
        if managed && pairing_fits {
            view.pairing_actions_visible = true;
            if let Some(remaining @ 1..=600) = snapshot["pairingExpiresInSeconds"].as_u64() {
                let revealed = snapshot["pairingRevealed"] == true;
                let timer = format!(" {:02}:{:02} ", remaining / 60, remaining % 60);
                let mut actions = vec![
                    (None, timer.as_str(), Tone::Notice),
                    (
                        Some('v'),
                        if revealed { " [V] Hide " } else { " [V] Show " },
                        Tone::Primary,
                    ),
                ];
                if can_copy {
                    actions.extend(if width >= 62 {
                        [
                            (Some('y'), " [Y] Copy code ", Tone::Secondary),
                            (Some('b'), " [B] Copy both ", Tone::Secondary),
                        ]
                    } else {
                        [
                            (Some('y'), " [Y] Code ", Tone::Secondary),
                            (Some('b'), " [B] Both ", Tone::Secondary),
                        ]
                    });
                }
                const COMPACT_CANCEL: &str = " [P] ";
                let used = actions.iter().map(|(_, text, _)| text.len()).sum::<usize>();
                if width < used + COMPACT_CANCEL.len() {
                    // At the minimum code width, use a single gap rather
                    // than dropping the only local cancel control.
                    for (_, label, _) in &mut actions {
                        *label = label.trim_end();
                    }
                }
                let used = actions.iter().map(|(_, text, _)| text.len()).sum::<usize>();
                if width >= used + 17 {
                    actions.push((Some('p'), " [P] Cancel code ", Tone::Secondary));
                } else if width >= used + 12 {
                    actions.push((Some('p'), " [P] Cancel ", Tone::Secondary));
                } else if width >= used + COMPACT_CANCEL.len() {
                    actions.push((Some('p'), COMPACT_CANCEL, Tone::Secondary));
                }
                view.button_line(&actions, width);
                if revealed {
                    view.pairing_slot = Some(PairingSlot {
                        x: CODE_LABEL.len() + 1,
                        y: view.rows.len() + 1,
                    });
                    view.text(CODE_LABEL, Tone::Text);
                } else {
                    view.text(
                        format!("{CODE_LABEL}{}", "•".repeat(PAIRING_CODE_LEN)),
                        Tone::Muted,
                    );
                }
            } else if snapshot["pairingArming"] == true {
                view.text("Checking Web for a new code…", Tone::Notice);
            } else {
                view.text("Claude pairing: no active code", Tone::Muted);
            }
            if spacious && view.rows.len() < available {
                view.text(
                    "Claude: add the URL; enter the code on Yesko's consent page.",
                    Tone::Muted,
                );
            }
        } else {
            view.text(
                if managed {
                    "Pairing unavailable: resize terminal"
                } else {
                    "Pairing unavailable: Web is not ready"
                },
                Tone::Notice,
            );
        }
    }
    view.rows.truncate(available);
    view.hits.retain(|hit| hit.y <= available);
    view.approval_actions_visible = selected_visible;
    view
}

/// Render the original UD donor card when a live code and the full card fit.
/// Approval requests and genuinely compact terminals retain the exact safe review
/// and compact connection paths instead of hiding actions or clipping a code.
fn donor_pairing_body(
    state: &State,
    snapshot: &Value,
    width: usize,
    height: usize,
) -> Option<ConnectionView> {
    const COPY_URL: &str = " [U] Copy URL ";
    const COPY_CODE: &str = " [Y] Copy code ";
    const PRIVATE: &str = "Keep this code private. Valid for one use.";
    // Thirteen donor rows, plus at least one row outside the box for Yesko's
    // additional explicit Cancel action. Size by painted content, not the
    // donor's 78-cell width cap (the ordinary 80-column shell has 72 cells).
    const MIN_HEIGHT: usize = 14;
    let url = web_url(snapshot)?;
    let seconds = snapshot["pairingExpiresInSeconds"]
        .as_u64()
        .filter(|seconds| (1..=600).contains(seconds))?;
    let can_copy = snapshot["canCopyWebUrl"] == true;
    if width < PRIVATE.len()
        || height < MIN_HEIGHT
        || (can_copy && width < PAIRING_CODE_LEN + COPY_CODE.len() + 2)
        || state.connection_pending()
        || !state.connection_available()
        || snapshot["pendingApprovals"] != 0
        || snapshot["canPairWeb"] != true
        || url.chars().count() + if can_copy { COPY_URL.len() + 2 } else { 0 } > width
    {
        return None;
    }

    let mut view = ConnectionView {
        pairing_actions_visible: true,
        ..Default::default()
    };
    view.text("CONNECT AN AI CLIENT", Tone::Gold);
    view.text("MCP URL + one-time authorization", Tone::Muted);
    view.rows.push(Line::new());
    view.text("SERVER URL", Tone::Muted);
    if can_copy {
        let gap = " ".repeat(width - url.chars().count() - COPY_URL.len());
        view.button_line(
            &[
                (None, url, Tone::Text),
                (None, &gap, Tone::Text),
                (Some('u'), COPY_URL, Tone::Secondary),
            ],
            width,
        );
    } else {
        view.text(url, Tone::Text);
    }
    view.rows.push(Line::new());
    let expires = format!("Expires {:02}:{:02}", seconds / 60, seconds % 60);
    let gap = " ".repeat(width - "PAIRING CODE".len() - expires.len());
    view.button_line(
        &[
            (None, "PAIRING CODE", Tone::Muted),
            (None, &gap, Tone::Text),
            (None, &expires, Tone::Good),
        ],
        width,
    );
    let revealed = snapshot["pairingRevealed"] == true;
    let code = if revealed {
        view.pairing_slot = Some(PairingSlot {
            x: 1,
            y: view.rows.len() + 1,
        });
        " ".repeat(PAIRING_CODE_LEN)
    } else {
        "•".repeat(PAIRING_CODE_LEN)
    };
    if can_copy {
        let gap = " ".repeat(width - PAIRING_CODE_LEN - COPY_CODE.len());
        view.button_line(
            &[
                (None, &code, Tone::Gold),
                (None, &gap, Tone::Text),
                (Some('y'), COPY_CODE, Tone::Primary),
            ],
            width,
        );
    } else {
        view.text(code, Tone::Gold);
    }
    view.rows.push(Line::new());
    let mut actions = vec![
        (
            Some('v'),
            if revealed {
                " [V] Hide code "
            } else {
                " [V] Show code "
            },
            Tone::Secondary,
        ),
        (None, "  ", Tone::Text),
        (Some('c'), " [C] New code ", Tone::Secondary),
    ];
    if can_copy {
        actions.extend([
            (None, "  ", Tone::Text),
            (Some('b'), " [B] Copy both ", Tone::Secondary),
        ]);
    }
    view.button_line(&actions, width);
    view.text(PRIVATE, Tone::Muted);
    Some(view)
}

fn connection(state: &State, snapshot: &Value, width: usize, height: usize) -> ConnectionView {
    if height == 0 || width == 0 {
        return ConnectionView::default();
    }
    if height < 8 || width < 40 {
        return connection_body(state, snapshot, width, height, false);
    }
    let card_width = (width - 4).min(78);
    let indent = (width - card_width) / 2;
    let inside = card_width - 4;
    let available = height - 2;
    let donor_view = donor_pairing_body(state, snapshot, inside, height);
    let donor_style = donor_view.is_some();
    let mut view = donor_view
        .unwrap_or_else(|| connection_body(state, snapshot, inside, available, height >= 16));
    if snapshot["canResolveApprovals"] == true && !view.approval_actions_visible {
        // Recover the donor’s compact mode when the full human-readable
        // request fits only without decorative spacing.
        let compact = connection_body(state, snapshot, inside, available, false);
        if compact.approval_actions_visible {
            view = compact;
        } else {
            let direct = connection_body(state, snapshot, width, height, false);
            if direct.approval_actions_visible {
                return direct;
            }
        }
    }
    if snapshot["canPairWeb"] == true && !view.pairing_actions_visible {
        let direct = connection_body(state, snapshot, width, height, false);
        if direct.pairing_actions_visible
            && (!view.approval_actions_visible || direct.approval_actions_visible)
        {
            return direct;
        }
    }
    let mut boxed = vec![vec![
        spaces(indent),
        row(
            border(card_width, '╭', '╮'),
            if donor_style {
                Tone::Border
            } else {
                Tone::Gold
            },
        ),
    ]];
    for line in view.rows {
        let mut parts = vec![spaces(indent), row("│ ", Tone::Border)];
        parts.extend(fit_line(line, inside));
        parts.push(row(" │", Tone::Border));
        boxed.push(parts);
    }
    boxed.push(vec![
        spaces(indent),
        row(
            border(card_width, '╰', '╯'),
            if donor_style {
                Tone::Border
            } else {
                Tone::Gold
            },
        ),
    ]);
    let mut cancel_hit = None;
    if donor_style {
        // The donor's 13-row body stays exact. Keep the additional Yesko
        // cancel control visible even when there's no room for its guide.
        const GUIDE: &str = "Add the URL in your AI client, then paste the pairing code.";
        const CANCEL: &str = " [P] Cancel code ";
        let spare = height - boxed.len();
        let right = indent + card_width;
        let alongside = spare >= 2 && card_width >= GUIDE.len() + CANCEL.len();
        if alongside {
            boxed.push(Line::new());
        }
        cancel_hit = Some(Hit {
            key: 'p',
            x1: right - CANCEL.len() + 1,
            x2: right,
            y: boxed.len() + 1,
        });
        let cancel_line = if alongside {
            vec![
                spaces(indent),
                row(GUIDE, Tone::Muted),
                spaces(card_width - GUIDE.len() - CANCEL.len()),
                row(CANCEL, Tone::Secondary),
            ]
        } else {
            vec![spaces(right - CANCEL.len()), row(CANCEL, Tone::Secondary)]
        };
        boxed.push(cancel_line);
        if !alongside && spare >= 2 && card_width >= GUIDE.len() {
            boxed.push(vec![spaces(indent), row(GUIDE, Tone::Muted)]);
        }
    } else if height >= boxed.len() + 2
        && state.connection_available()
        && web_url(snapshot).is_some()
    {
        boxed.extend([
            Line::new(),
            vec![
                spaces(indent),
                row(
                    "Add the URL to your AI client; sign in when prompted.",
                    Tone::Muted,
                ),
            ],
        ]);
    }
    let top = (height - boxed.len()) / 2;
    boxed.splice(0..0, (0..top).map(|_| Line::new()));
    view.rows = boxed;
    for target in &mut view.hits {
        target.x1 += indent + 2;
        target.x2 += indent + 2;
        target.y += top + 1;
    }
    if let Some(slot) = &mut view.pairing_slot {
        slot.x += indent + 2;
        slot.y += top + 1;
    }
    if let Some(mut hit) = cancel_hit {
        hit.y += top;
        view.hits.push(hit);
    }
    view
}

impl Frame {
    fn place_connection(
        &mut self,
        state: &State,
        view: ConnectionView,
        x: usize,
        y: usize,
    ) -> Lines {
        self.generation = state.connection_generation();
        self.approval_actions_visible = view.approval_actions_visible;
        self.pairing_actions_visible = view.pairing_actions_visible;
        self.pairing_slot = view.pairing_slot.map(|slot| PairingSlot {
            x: slot.x + x,
            y: slot.y + y,
        });
        self.hits = view
            .hits
            .into_iter()
            .map(|hit| Hit {
                x1: hit.x1 + x,
                x2: hit.x2 + x,
                y: hit.y + y,
                ..hit
            })
            .collect();
        view.rows
    }
}

fn small(state: &State, snapshot: &Value, width: usize, height: usize) -> Frame {
    let mut frame = Frame::default();
    let back = if state.page() == Page::Dashboard {
        "Q close"
    } else {
        "Esc/Q back"
    };
    let (local, local_tone) = daemon_status(snapshot);
    let (tunnel, tunnel_tone) = tunnel_status(snapshot);
    let banner = if secure_poll_timed_out(snapshot) {
        row(SEC_POLL_TIMEOUT, Tone::Notice)
    } else {
        row("YESKO  LOCAL CONTROL ROOM", Tone::Gold)
    };
    let header = [banner, row(local, local_tone), row(tunnel, tunnel_tone)];
    for (s, tone) in header.into_iter().take(height - 1) {
        frame.push(pad(&s, width), tone);
    }
    let top = frame.rows.len();
    let available = height.saturating_sub(top + 1);
    if available > 0 {
        match state.page() {
            Page::Connection => {
                let view = connection(state, snapshot, width, available);
                let lines = frame.place_connection(state, view, 0, top);
                for line in lines {
                    frame.push_styled(fit_line(line, width));
                }
            }
            Page::Dashboard => {
                let activity = dashboard_activity(snapshot);
                for line in narrow_dashboard(snapshot, &activity, width, available) {
                    frame.push_styled(fit_line(line, width));
                }
            }
            _ => {
                for (s, tone) in overlay(state, snapshot, width, available) {
                    frame.push(pad(&s, width), tone);
                }
            }
        }
    }
    frame.push(
        pad(&footer_actions(back, snapshot, width), width),
        Tone::Gold,
    );
    frame
}

fn append_action(line: &mut Line, key: &str, description: &str, width: usize) {
    let separator = usize::from(!line.is_empty()) * 3;
    if line_width(line) + separator + key.chars().count() + 1 + description.chars().count() > width
    {
        return;
    }
    if separator != 0 {
        line.push(spaces(separator));
    }
    line.extend([
        row(key, Tone::Pale),
        spaces(1),
        row(description, Tone::Text),
    ]);
}

pub fn render(state: &State, snapshot: &Value, width: usize, height: usize) -> Frame {
    let w = width.min(512);
    let h = height.min(256);
    if w == 0 || h == 0 {
        return Frame::default();
    }
    if w < 24 || h < 12 || (state.page() == Page::Connection && h < 18) {
        return small(state, snapshot, w, h);
    }
    let mut frame = Frame::default();
    let inner = w - 4;
    let body = h - 10;
    let (status, tone) = tunnel_status(snapshot);
    let mut status_line = if secure_poll_timed_out(snapshot) {
        single(SEC_POLL_TIMEOUT, Tone::Notice)
    } else {
        single("LOCAL CONTROL ROOM", Tone::Muted)
    };
    status_line.push(spaces(3));
    status_line.extend(tag((status, tone)));
    status_line.push(spaces(3));
    status_line.push(row(
        field(snapshot, "host", "device connecting"),
        Tone::Text,
    ));
    for line in [
        single(border(w, '╭', '╮'), Tone::Gold),
        framed(vec![row("◉─◇─◉ ", Tone::Gold), row("YESKO", Tone::Pale)], w),
        framed(status_line, w),
        single(border(w, '├', '┤'), Tone::Border),
    ] {
        frame.push_styled(fit_line(line, w));
    }
    let body_rows = match state.page() {
        Page::Dashboard => dashboard(snapshot, w, h),
        Page::Connection => {
            let view = connection(state, snapshot, inner, body);
            frame
                .place_connection(state, view, 2, 4)
                .into_iter()
                .map(|line| framed(line, w))
                .collect()
        }
        _ => overlay(state, snapshot, inner, body)
            .into_iter()
            .map(|parts| framed(vec![parts], w))
            .collect(),
    };
    let mut body_rows = body_rows.into_iter();
    for _ in 0..body {
        let line = body_rows.next().unwrap_or_else(|| {
            if state.page() == Page::Dashboard {
                Line::new()
            } else {
                framed(Line::new(), w)
            }
        });
        frame.push_styled(fit_line(line, w));
    }
    frame.push(border(w, '├', '┤'), Tone::Border);
    let notice = field(snapshot, "notice", "");
    let seconds = if engine_probe_stale(snapshot) {
        None
    } else {
        snapshot["engineUptimeSeconds"].as_u64()
    };
    let clock = seconds.map_or("--:--:--".into(), |s| {
        format!("{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
    });
    let notice_gap = usize::from(!notice.is_empty());
    let mut combined = fit_line(
        single(notice, Tone::Notice),
        inner.saturating_sub(clock.chars().count() + notice_gap),
    );
    if notice_gap > 0 {
        combined.push(spaces(notice_gap));
    }
    combined.push(row(
        clock,
        if seconds.is_some() {
            Tone::Good
        } else {
            Tone::Muted
        },
    ));
    frame.push_styled(fit_line(framed(combined, w), w));
    frame.push(border(w, '├', '┤'), Tone::Border);

    let mut actions = Line::new();
    if state.page() == Page::Dashboard {
        append_action(
            &mut actions,
            "Q",
            "close dashboard · engine stays on",
            inner,
        );
        if actions.is_empty() {
            append_action(&mut actions, "Q", "close dashboard", inner);
        }
    } else {
        append_action(&mut actions, "Esc/Q", "back", inner);
    }
    append_action(
        &mut actions,
        "R",
        if can_restart_engine(snapshot) {
            "restart Local"
        } else {
            "unavailable"
        },
        inner,
    );
    if can_stop_tunnel(snapshot) {
        append_action(&mut actions, "S", "stop tunnel", inner);
    }
    let mut navigation = Line::new();
    if state.page() == Page::Connection {
        append_action(&mut navigation, "Click", "a button or press its key", inner);
        append_action(&mut navigation, "?", "keyboard help", inner);
    } else {
        append_action(&mut navigation, "Space", "modules", inner);
        append_action(&mut navigation, "C", "Web connection", inner);
        append_action(&mut navigation, "?", "keyboard help", inner);
    }
    frame.push_styled(fit_line(framed(actions, w), w));
    frame.push_styled(fit_line(framed(navigation, w), w));
    frame.push(border(w, '╰', '╯'), Tone::Gold);
    frame
}

#[cfg(test)]
mod donor_render_fixture {
    use super::*;
    use serde_json::json;

    #[test]
    fn compact_tailscale_ready_is_not_reported_as_unknown() {
        let rows = device_body(&json!({"tunnelStatus":"ready"}), false, 15, 4);
        assert!(rows
            .iter()
            .flatten()
            .any(|(label, _)| label == "TS LOCAL OK"));
    }

    #[test]
    fn display_accepts_cyrillic_but_not_controls_or_approval_identifiers() {
        assert_eq!(clean("Өглөө Үүр\x1b\n\u{202e}"), "Өглөө Үүр...");
        assert_eq!(
            safe_approval_value(&json!({"client":"Өглөө"}), "client"),
            None
        );
    }

    #[test]
    fn extra_tool_counts_merge_and_are_visible_in_tools_page() {
        let snapshot = json!({"toolCalls":{"app_list":2}, "secureTunnelServiceActive":true,
            "secureTunnelMode":"isolated", "secureTunnelWorkerActive":true,
            "secureActivity":{"requests":3,"toolCalls":{"app_list":3}}});
        assert_eq!(dashboard_activity(&snapshot)["toolCalls"]["app_list"], 5);
        let mut state = State::default();
        state.key('d');
        let text = (0..12)
            .map(|_| {
                let screen = render(&state, &snapshot, 100, 28).rows.join("\n");
                state.key('\t');
                screen
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(text.contains("app_list: 5"), "{text}");
    }

    #[test]
    fn dashboard_does_not_present_local_secure_service_as_verified_connection() {
        for (mode, label) in [
            ("isolated", "SECURE SVCS LOCAL"),
            ("canary", "SECURE SVC LOCAL"),
        ] {
            let snapshot = json!({
                "daemonStatus": "connected", "tunnelStatus": "ready",
                "secureTunnelServiceActive": true, "secureTunnelMode": mode,
                "secureTunnelWorkerActive": mode == "isolated",
            });
            for (width, height) in [(132, 30), (80, 24), (54, 15)] {
                let frame = render(&State::default(), &snapshot, width, height);
                let spans = frame.rows.iter().zip(&frame.styles);
                assert!(
                    spans.clone().any(|(line, spans)| spans.iter().any(|span| {
                        &line[span.start..span.end] == label && span.tone == Tone::Notice
                    })),
                    "{mode} Secure service at {width}x{height} must not look like a verified live link",
                );
                assert!(
                    spans
                        .into_iter()
                        .any(|(line, spans)| spans.iter().any(|span| {
                            line[span.start..span.end].contains("FUNNEL LOCAL OK")
                                && span.tone == Tone::Good
                        })),
                    "{width}x{height}: independent local Funnel verification must remain green",
                );
            }
        }
    }

    #[test]
    fn desktop_input_labels_describe_effectful_actions() {
        assert_eq!(tool_label("desktop_click"), "Mouse click");
        assert_eq!(tool_label("desktop_drag"), "Mouse drag");
        assert_eq!(tool_label("desktop_keyboard"), "Keyboard input");
    }

    #[test]
    fn donor_reference_colors_are_independent_segments_and_geometry_is_exact() {
        let events: Vec<_> = [143, 30, 31, 180, 33, 62, 38, 51, 120, 77, 47, 166, 82, 559]
            .into_iter()
            .enumerate()
            .map(|(idx, ms)| {
                let tool = match idx {
                    7 | 10 => "process_output",
                    8 | 11 => "run_long_command",
                    _ => "run_command",
                };
                json!({"tool":tool,"status":"succeeded","durationMs":ms,"ageSeconds":15 + idx})
            })
            .collect();
        let snapshot = json!({
            "host":"fixture-host","platform":"linux/x86_64 · Local MCP",
            "daemonStatus":"connected","tunnelStatus":"ready","canRestartEngine":true,
            "requests":261,"succeeded":256,"blocked":2,"failed":2,"interrupted":1,"active":0,
            "averageDurationMs":397,"engineUptimeSeconds":6450,"uptimeSeconds":31,
            "toolCalls":{"run_command":170,"write_file":7},"events":events
        });
        let frame = render(&State::default(), &snapshot, 118, 28);
        let styles = |i: usize| -> Vec<(&str, Tone)> {
            frame.styles[i]
                .iter()
                .map(|span| (&frame.rows[i][span.start..span.end], span.tone))
                .collect()
        };
        assert!(styles(1).contains(&("◉─◇─◉ ", Tone::Gold)));
        assert!(styles(1).contains(&("YESKO", Tone::Pale)));
        assert!(styles(2).contains(&("● FUNNEL LOCAL OK", Tone::Good)));
        assert!(styles(5).contains(&("✓ ", Tone::Good)));
        assert!(styles(5).contains(&("SUCCEEDED", Tone::Good)));
        assert!(styles(5).contains(&("143ms", Tone::Muted)));
        assert!(styles(9).contains(&("261", Tone::Pale)));
        assert!(styles(23).contains(&("01:47:30", Tone::Good)));
        assert!(styles(25).contains(&("Q", Tone::Pale)));
        assert!(styles(25).contains(&("R", Tone::Pale)));
        for (cols, rows, expected) in [
            (71, 24, "RECENT ACTIVITY"),
            (72, 24, "╭ SESSION"),
            (119, 28, "╭ SESSION"),
            (120, 18, "╭ REQUEST SUMMARY"),
            (120, 17, "╭ SESSION"),
        ] {
            let frame = render(&State::default(), &snapshot, cols, rows);
            assert!(
                frame.rows.iter().any(|line| line.contains(expected)),
                "{cols}x{rows}"
            );
        }
        if std::env::var_os("YESKO_RENDER_FIXTURE").is_some() {
            let rows: Vec<_> =
                frame
                    .rows
                    .iter()
                    .enumerate()
                    .map(|(index, text)| {
                        let spans: Vec<_> = frame.styles[index].iter().map(|s| {
                    json!({"start":s.start,"end":s.end,"tone": format!("{:?}",s.tone)})
                }).collect();
                        json!({"text":text,"spans":spans})
                    })
                    .collect();
            println!(
                "YESKO_DONOR_FIXTURE {}",
                json!({"width":118,"height":28,"rows":rows})
            );
        }
    }
}
