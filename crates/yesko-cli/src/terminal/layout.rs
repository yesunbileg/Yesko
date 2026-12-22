//! UD control room layout adapted to Yesko's native Local/Web split.
//! No I/O, runtime actions or terminal control sequences in this module.
use super::{Frame, Hit, Tone};
use crate::tui::{Page, State};
use serde_json::Value;

type Row = (String, Tone);
type Rows = Vec<Row>;

fn row(s: impl Into<String>, tone: Tone) -> Row {
    (s.into(), tone)
}

fn clean(text: &str) -> String {
    // External text is bounded ASCII; trusted frames own all box characters.
    text.chars()
        .take(512)
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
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

fn tunnel_status(snapshot: &Value) -> (&'static str, Tone) {
    match snapshot["tunnelStatus"].as_str() {
        Some("ready") => ("TUNNEL ONLINE", Tone::Good),
        Some("starting") => ("TUNNEL STARTING", Tone::Notice),
        Some("offline" | "stopped") => ("TUNNEL OFFLINE", Tone::Notice),
        Some("unavailable") => ("TUNNEL UNAVAILABLE", Tone::Notice),
        Some("unmanaged") => ("TUNNEL NOT MANAGED", Tone::Muted),
        _ => ("TUNNEL NOT CHECKED", Tone::Muted),
    }
}

fn daemon_status(snapshot: &Value) -> (&'static str, Tone) {
    match snapshot["daemonStatus"].as_str() {
        Some("connected") => ("LOCAL CONNECTED", Tone::Good),
        Some("offline" | "disconnected") => ("LOCAL OFFLINE", Tone::Notice),
        Some("starting") => ("LOCAL STARTING", Tone::Notice),
        Some("unmanaged") => ("LOCAL UNMANAGED", Tone::Muted),
        Some("unverified") => ("LOCAL NOT VERIFIED", Tone::Muted),
        _ => ("LOCAL NOT CHECKED", Tone::Muted),
    }
}

fn can_restart_engine(snapshot: &Value) -> bool {
    snapshot["canRestartEngine"] == true
}

fn can_stop_tunnel(snapshot: &Value) -> bool {
    snapshot["canStopTunnel"] == true
}

fn footer_actions(back: &str, snapshot: &Value, width: usize) -> String {
    let restart = if can_restart_engine(snapshot) {
        "R restart engine"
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

fn inside(text: &str, width: usize) -> String {
    format!("│ {} │", pad(text, width - 4))
}

fn panel(title: &str, width: usize, height: usize, body: &[(String, Tone)]) -> Rows {
    let label = format!("─ {title} ");
    let label: String = label.chars().take(width - 2).collect();
    let mut rows = vec![row(
        format!("╭{label}{}╮", "─".repeat(width - 2 - label.chars().count())),
        Tone::Gold,
    )];
    for idx in 0..height - 2 {
        let (text, tone) = body
            .get(idx)
            .map_or(("", Tone::Text), |(s, t)| (s.as_str(), *t));
        rows.push(row(inside(text, width), tone));
    }
    rows.push(row(border(width, '╰', '╯'), Tone::Border));
    rows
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

fn event_line(icon: &str, tool: &str, label: &str, elapsed: &str, width: usize) -> String {
    let full = format!("{icon} {tool}  {label}  {elapsed}");
    if full.chars().count() <= width {
        return full;
    }
    let short = match label {
        "SUCCEEDED" => "OK".to_owned(),
        "COMMAND TIMEOUT" | "REQUEST TIMEOUT" | "TIMED OUT" => "TIMEOUT".to_owned(),
        "REQUEST INTERRUPTED" => "CANCELLED".to_owned(),
        "CONNECTION ERROR" => "LINK ERROR".to_owned(),
        "COMMAND FAILED" => "FAILED".to_owned(),
        other => elide(other, 9),
    };
    let right = format!("{short} {elapsed}");
    let remaining = width.saturating_sub(right.chars().count());
    if remaining <= 3 {
        return if right.chars().count() <= width {
            right
        } else {
            elide(elapsed, width)
        };
    }
    format!("{icon} {} {right}", elide(tool, remaining - 3))
}

fn event_rows(snapshot: &Value, width: usize, limit: usize) -> Rows {
    let Some(events) = snapshot["events"].as_array() else {
        return wrap("Activity feed not attached", width)
            .into_iter()
            .take(limit)
            .map(|s| row(s, Tone::Muted))
            .collect();
    };
    if events.is_empty() {
        return vec![row("No requests yet", Tone::Muted)];
    }
    let mut rows = Vec::new();
    for event in events.iter().take(limit) {
        if rows.len() >= limit {
            break;
        }
        let (label, tone) = if event["jobVerified"].as_bool() == Some(true) {
            ("VERIFIED".to_owned(), Tone::Good)
        } else if event["jobState"].as_str().is_some() {
            (
                field(event, "jobState", "unknown").to_ascii_uppercase(),
                Tone::Notice,
            )
        } else {
            let label = match event["reason"].as_str() {
                Some("command_timeout") => "COMMAND TIMEOUT".to_owned(),
                Some("request_timeout") => "REQUEST TIMEOUT".to_owned(),
                Some("request_interrupted") => "REQUEST INTERRUPTED".to_owned(),
                Some("connection_error") => "CONNECTION ERROR".to_owned(),
                Some("command_failed") => "COMMAND FAILED".to_owned(),
                _ if event["status"] == "timedOut" => "TIMED OUT".to_owned(),
                _ => field(event, "status", "unknown").to_ascii_uppercase(),
            };
            (
                label,
                if event["status"] == "succeeded" {
                    Tone::Good
                } else {
                    Tone::Notice
                },
            )
        };
        let icon = if tone == Tone::Good { "✓" } else { "!" };
        let missing = if matches!(event["status"].as_str(), Some("running" | "active")) {
            "running"
        } else {
            "--"
        };
        rows.push(row(
            event_line(
                icon,
                &field(event, "tool", "Unknown tool"),
                &label,
                &duration(&event["durationMs"], missing),
                width,
            ),
            tone,
        ));
        if event["mayHavePartiallyCompleted"].as_bool() == Some(true) && rows.len() < limit {
            let prefix = if event["tool"] == "run_command" {
                "Command may have partially run;"
            } else {
                "Changes may be partial;"
            };
            let remaining = limit - rows.len();
            let whole = format!("{prefix} verify before retry");
            let details = if whole.chars().count() <= width {
                vec![whole]
            } else if remaining == 1 {
                vec!["verify before retry".into()]
            } else {
                vec![prefix.into(), "verify before retry".into()]
            };
            rows.extend(
                details
                    .into_iter()
                    .take(remaining)
                    .map(|s| row(s, Tone::Notice)),
            );
        }
    }
    rows
}

fn tools(snapshot: &Value) -> Rows {
    let heading = if snapshot["registeredTools"].is_array() {
        "LOCAL TOOL CATALOG"
    } else {
        "MCP TOOL CALLS"
    };
    let mut rows = vec![row(heading, Tone::Gold)];
    if let Some(names) = snapshot["registeredTools"].as_array() {
        for name in names.iter().take(16).filter_map(Value::as_str) {
            rows.push(row(clean(name), Tone::Text));
        }
    } else if let Some(counts) = snapshot["toolCalls"].as_object() {
        for (name, value) in counts.iter().take(16) {
            if let Some(count) = value.as_u64() {
                rows.push(row(format!("{} {count}", clean(name)), Tone::Text));
            }
        }
    } else {
        rows.push(row("No inventory attached", Tone::Muted));
    }
    rows
}

fn registered_count(snapshot: &Value) -> String {
    snapshot["registeredTools"]
        .as_array()
        .map(Vec::len)
        .map_or("--".into(), |n| n.to_string())
}

fn content(snapshot: &Value, width: usize, height: usize) -> Rows {
    let total = metric(snapshot, "requests");
    let ok = metric(snapshot, "succeeded");
    let blocked = metric(snapshot, "blocked");
    let failed = metric(snapshot, "failed");
    let interrupted = metric(snapshot, "interrupted");
    let active = metric(snapshot, "active");
    let host = field(snapshot, "host", "Waiting for device");
    let platform = field(snapshot, "platform", "Local MCP");
    let observed = snapshot["requests"].as_u64().is_some();
    let average = duration(&snapshot["averageDurationMs"], "--");
    let attention = ["blocked", "failed", "interrupted"]
        .iter()
        .try_fold(0u64, |sum, key| {
            snapshot[key].as_u64().map(|n| sum.saturating_add(n))
        })
        .map_or_else(|| "--".into(), |n| n.to_string());
    let (local, local_tone) = daemon_status(snapshot);
    let (tunnel, tunnel_tone) = tunnel_status(snapshot);

    if width >= 68 && height >= 5 {
        let wide = width >= 116 && height >= 8;
        let mut rows = if wide {
            let summary = if observed {
                row(
                    format!("TOTAL {total}   OK {ok}   BLOCKED {blocked}   FAILED {failed}   INTERRUPTED {interrupted}   ACTIVE {active}"),
                    Tone::Text,
                )
            } else {
                row("Request metrics not attached", Tone::Muted)
            };
            panel("REQUEST SUMMARY", width, 3, &[summary])
        } else {
            Vec::new()
        };
        let height = (height - rows.len()).min(17);
        let left = if wide { 27 } else { width * 3 / 10 };
        let center = if wide { 31 } else { width * 3 / 10 };
        let right = width - left - center - 2;
        let mut calls = if wide {
            if observed {
                vec![row(format!("AVG RESPONSE {average}"), Tone::Text)]
            } else {
                Vec::new()
            }
        } else if observed {
            vec![
                row(format!("REQUESTS {total}"), Tone::Text),
                row(format!("SUCCEEDED {ok}"), Tone::Text),
                row(format!("ATTENTION {attention}"), Tone::Notice),
                row(format!("IN FLIGHT {active}"), Tone::Text),
                row(format!("AVG {average}"), Tone::Text),
            ]
        } else {
            vec![row("NO REQUEST METRICS", Tone::Muted)]
        };
        calls.extend(tools(snapshot));
        let devices = [
            row(local, local_tone),
            row(tunnel, tunnel_tone),
            row(
                if snapshot["webListening"] == true {
                    "WEB LISTENING"
                } else if snapshot["webListening"] == false {
                    "WEB OFF"
                } else {
                    "WEB NOT CHECKED"
                },
                if snapshot["webListening"] == true {
                    Tone::Good
                } else {
                    Tone::Muted
                },
            ),
            row(host, Tone::Text),
            row(platform, Tone::Muted),
            row("WORKSPACE", Tone::Gold),
            row(
                field(snapshot, "workspace", "Files stay on this device"),
                Tone::Muted,
            ),
        ];
        let left = panel(
            if wide { "TOOL REQUESTS" } else { "SESSION" },
            left,
            height,
            &calls,
        );
        let device_heading = if snapshot["daemonStatus"] == "connected" {
            "CONNECTED DEVICE"
        } else {
            "LOCAL DEVICE"
        };
        let center = panel(device_heading, center, height, &devices);
        let right = panel(
            "RECENT ACTIVITY",
            right,
            height,
            &event_rows(snapshot, right - 4, height - 2),
        );
        rows.extend(left.into_iter().zip(center).zip(right).map(
            |(((l, tone), (c, device_tone)), (r, event_tone))| {
                let tone = if matches!(device_tone, Tone::Good | Tone::Notice) {
                    device_tone
                } else if matches!(event_tone, Tone::Good | Tone::Notice) {
                    event_tone
                } else {
                    tone
                };
                row(format!("{l} {c} {r}"), tone)
            },
        ));
        return rows;
    }

    let mut rows = vec![
        row(format!("{local} | {host} / {platform}"), local_tone),
        if observed {
            row(
                format!("REQUESTS {total}  OK {ok}  ACTIVE {active}"),
                Tone::Text,
            )
        } else {
            row("Request metrics not attached", Tone::Muted)
        },
        row(
            format!("LOCAL CATALOG {}", registered_count(snapshot)),
            Tone::Muted,
        ),
        row("RECENT ACTIVITY", Tone::Gold),
    ];
    let limit = height.saturating_sub(rows.len());
    rows.extend(
        event_rows(snapshot, width, limit.min(6))
            .into_iter()
            .take(limit),
    );
    if rows.len() < height {
        rows.push(row("TOOLS", Tone::Gold));
        rows.extend(tools(snapshot).into_iter().skip(1));
    }
    rows.truncate(height);
    rows
}

fn overlay(state: &State, snapshot: &Value, width: usize, height: usize) -> Rows {
    let (heading, options): (&str, Vec<String>) = match state.page() {
        Page::Home => (
            "MODULES",
            vec![
                "1 Remote Desktop".into(),
                "4 Developer Tools".into(),
                "Choose a module by pressing its number.".into(),
            ],
        ),
        Page::Remote => (
            "REMOTE DESKTOP",
            vec![
                format!(
                    "{} | {} | Local catalog {}",
                    daemon_status(snapshot).0,
                    tunnel_status(snapshot).0,
                    registered_count(snapshot)
                ),
                "Local: open the Yesko MCP session from your AI client.".into(),
                "Web: use the same yeskod with --web-config.".into(),
                "Press C for native Web connection and approval information.".into(),
            ],
        ),
        Page::Tools => (
            "DEVELOPER TOOLS",
            vec![
                "Local MCP tools".into(),
                snapshot["registeredTools"]
                    .as_array()
                    .map(|names| {
                        names
                            .iter()
                            .take(16)
                            .filter_map(Value::as_str)
                            .map(clean)
                            .collect::<Vec<_>>()
                            .join(" · ")
                    })
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "No Local tool catalog attached".into()),
                "Your AI client manages optional plugins: Design Router, Exa, Context7.".into(),
                "The control room does not launch other plugins.".into(),
            ],
        ),
        Page::Help => (
            "KEYBOARD HELP",
            vec![
                "Q or Ctrl+C closes the control room, not the tunnel.".into(),
                if can_restart_engine(snapshot) {
                    "R restarts the managed Yesko engine.".into()
                } else {
                    "R is unavailable: this view does not manage the engine.".into()
                },
                if can_stop_tunnel(snapshot) {
                    "S stops the managed Web tunnel.".into()
                } else {
                    "External Web tunnels must be managed at their source.".into()
                },
                "Space opens modules; D opens Developer Tools from the dashboard.".into(),
                "C opens Web connection information; ? or H opens this guide.".into(),
                "Esc/Q returns to the control room; Tab advances a page.".into(),
                "Run Yesko tui to open this view; Yesko mcp stays on stdio.".into(),
            ],
        ),
        _ => return Vec::new(),
    };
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

fn connection(state: &State, snapshot: &Value, width: usize, height: usize) -> (Rows, Vec<Hit>) {
    if height == 0 {
        return (Vec::new(), Vec::new());
    }
    let boxed = height >= 9 && width >= 30;
    let card = width.min(78);
    let inner_width = if boxed { card - 4 } else { width };
    let horizontal = if boxed { (width - card) / 2 } else { 0 };
    let available = if boxed { height - 2 } else { height };
    let mut rows = vec![row("CONNECT AN AI CLIENT", Tone::Gold)];
    let mut hits = Vec::new();
    if state.connection_pending() {
        rows.push(row(
            "Checking native connection information...",
            Tone::Notice,
        ));
    } else if state.connection_available() {
        rows.push(row(
            "PAIRING CODE  ••••••••••••••••••••••••••••••••",
            Tone::Gold,
        ));
    } else {
        if let Some(count) = snapshot["pendingApprovals"].as_u64() {
            rows.push(row(format!("Pending owner approvals: {count}"), Tone::Text));
        } else {
            rows.push(row(
                field(
                    snapshot,
                    "webApprovalNote",
                    "Native Web uses owner-approved OAuth.",
                ),
                Tone::Muted,
            ));
        }
    }
    let actions: &[(char, &str)] = if state.connection_available() {
        &[
            ('v', "[V] Show"),
            ('c', "[C] New code"),
            ('y', "[Y] Copy code"),
            ('u', "[U] Copy URL"),
            ('b', "[B] Both"),
        ]
    } else {
        &[('c', "[C] Refresh")]
    };
    // Put actionable buttons before instructions on short terminals.
    let offset_x = if boxed { horizontal + 2 } else { 0 };
    let offset_y = usize::from(boxed);
    let mut line = String::new();
    for &(key, button) in actions {
        let len = button.len();
        if len > inner_width {
            continue;
        }
        if !line.is_empty() && line.len() + 2 + len > inner_width {
            rows.push(row(std::mem::take(&mut line), Tone::Gold));
        }
        if rows.len() >= available {
            break;
        }
        if !line.is_empty() {
            line.push_str("  ");
        }
        let x1 = offset_x + line.len() + 1;
        line.push_str(button);
        hits.push(Hit {
            x1,
            x2: x1 + len - 1,
            y: offset_y + rows.len() + 1,
            key,
        });
    }
    if !line.is_empty() && rows.len() < available {
        rows.push(row(line, Tone::Gold));
    }
    if !state.connection_available() {
        for detail in [
            "No pairing code: Yesko Web uses owner-approved OAuth.",
            "Review with yesko-web pending --state-dir PATH.",
            "Configure TLS and tunnel separately; no secrets are shown here.",
        ] {
            rows.extend(
                wrap(detail, inner_width)
                    .into_iter()
                    .map(|s| row(s, Tone::Muted)),
            );
        }
    }
    rows.truncate(available);
    if boxed {
        let card_height = rows.len() + 2;
        rows = panel("MCP CONNECTION", card, card_height, &rows);
        for (text, _) in &mut rows {
            *text = format!("{}{text}", " ".repeat(horizontal));
        }
        let vertical = (height - rows.len()) / 2;
        rows.splice(0..0, (0..vertical).map(|_| row("", Tone::Text)));
        for hit in &mut hits {
            hit.y += vertical;
        }
    }
    (rows, hits)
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
    let mut rows = vec![
        row("YESKO  LOCAL CONTROL ROOM", Tone::Gold),
        row(local, local_tone),
        row(tunnel, tunnel_tone),
    ];
    let available = height.saturating_sub(rows.len() + 1);
    if available > 0 {
        let panel = match state.page() {
            Page::Connection => connection(state, snapshot, width, available).0,
            Page::Dashboard => content(snapshot, width, available),
            _ => overlay(state, snapshot, width, available),
        };
        rows.extend(panel);
    }
    rows.truncate(height - 1);
    rows.push(row(footer_actions(back, snapshot, width), Tone::Gold));
    for (s, tone) in rows {
        frame.push(pad(&s, width), tone);
    }
    frame
}

pub fn render(state: &State, snapshot: &Value, width: usize, height: usize) -> Frame {
    let w = width.min(512);
    let h = height.min(256);
    if w == 0 || h == 0 {
        return Frame::default();
    }
    if w < 24 || h < 12 {
        return small(state, snapshot, w, h);
    }
    let mut frame = Frame::default();
    let inner = w - 4;
    let body = h - 10;
    let (status, tone) = tunnel_status(snapshot);
    frame.push(border(w, '╭', '╮'), Tone::Gold);
    frame.push(inside("◉─◇─◉  YESKO", w), Tone::Gold);
    frame.push(
        inside(
            &format!(
                "LOCAL CONTROL ROOM   ● {status}   {}",
                field(snapshot, "host", "")
            ),
            w,
        ),
        tone,
    );
    frame.push(border(w, '├', '┤'), Tone::Border);
    let body_rows = match state.page() {
        Page::Dashboard => content(snapshot, inner, body),
        Page::Connection => {
            let (rows, hits) = connection(state, snapshot, inner, body);
            frame.generation = state.connection_generation();
            frame.hits = hits
                .into_iter()
                .map(|hit| Hit {
                    x1: hit.x1 + 2,
                    x2: hit.x2 + 2,
                    y: hit.y + 4,
                    ..hit
                })
                .collect();
            rows
        }
        _ => overlay(state, snapshot, inner, body),
    };
    for i in 0..body {
        let (text, tone) = body_rows
            .get(i)
            .map_or(("", Tone::Text), |(s, t)| (s.as_str(), *t));
        frame.push(inside(text, w), tone);
    }
    frame.push(border(w, '├', '┤'), Tone::Border);
    let notice = field(snapshot, "notice", "");
    let engine_seconds = snapshot["engineUptimeSeconds"].as_u64();
    let seconds = engine_seconds.or_else(|| snapshot["uptimeSeconds"].as_u64());
    let clock_label = if engine_seconds.is_some() {
        "ENGINE UPTIME"
    } else {
        "VIEW UPTIME"
    };
    let clock = seconds.map_or_else(
        || format!("{clock_label} --"),
        |s| {
            format!(
                "{clock_label} {:02}:{:02}:{:02}",
                s / 3600,
                s / 60 % 60,
                s % 60
            )
        },
    );
    let clock_width = clock.chars().count().min(inner);
    let text = format!(
        "{}{}",
        pad(&notice, inner - clock_width),
        pad(&clock, clock_width)
    );
    frame.push(
        inside(&text, w),
        if notice.is_empty() {
            Tone::Muted
        } else {
            Tone::Notice
        },
    );
    frame.push(border(w, '├', '┤'), Tone::Border);
    let back = if state.page() == Page::Dashboard {
        "Q close dashboard"
    } else {
        "Esc/Q back"
    };
    frame.push(
        inside(&footer_actions(back, snapshot, inner), w),
        Tone::Gold,
    );
    frame.push(
        inside("Space modules | C connect | ? help | Tab page", w),
        Tone::Text,
    );
    frame.push(border(w, '╰', '╯'), Tone::Gold);
    frame
}
