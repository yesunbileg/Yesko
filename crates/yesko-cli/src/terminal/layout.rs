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

fn status(snapshot: &Value) -> (&'static str, Tone) {
    match snapshot["tunnelStatus"].as_str() {
        Some("ready") => ("TUNNEL ONLINE", Tone::Good),
        Some("starting") => ("TUNNEL STARTING", Tone::Notice),
        Some("unmanaged") => ("TUNNEL NOT MANAGED", Tone::Muted),
        None => ("WAITING FOR SERVER", Tone::Notice),
        _ => ("TUNNEL OFFLINE", Tone::Notice),
    }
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

fn event_rows(snapshot: &Value, width: usize, limit: usize) -> Rows {
    let Some(events) = snapshot["events"].as_array() else {
        return wrap("Request activity not available", width)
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
        let detail = format!(
            "{icon} {}  {label}  {}",
            field(event, "tool", "Unknown tool"),
            duration(&event["durationMs"], "running")
        );
        rows.extend(
            wrap(&detail, width)
                .into_iter()
                .take(limit - rows.len())
                .map(|s| row(s, tone)),
        );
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
        "MCP TOOL CATALOG"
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
    rows.push(row(
        format!(
            "AVG RESPONSE {}",
            duration(&snapshot["averageDurationMs"], "--")
        ),
        Tone::Muted,
    ));
    rows
}

fn registered_count(snapshot: &Value) -> String {
    snapshot["registeredTools"]
        .as_array()
        .map(Vec::len)
        .or_else(|| snapshot["toolCalls"].as_object().map(serde_json::Map::len))
        .map_or("--".into(), |n| n.to_string())
}

fn content(snapshot: &Value, width: usize, height: usize) -> Rows {
    let total = metric(snapshot, "requests");
    let ok = metric(snapshot, "succeeded");
    let blocked = metric(snapshot, "blocked");
    let failed = metric(snapshot, "failed");
    let timed_out = metric(snapshot, "timedOut");
    let active = metric(snapshot, "active");
    let host = field(snapshot, "host", "Waiting for device");
    let platform = field(snapshot, "platform", "local MCP session");
    let (connection, status_tone) = status(snapshot);

    if width >= 68 && height >= 5 {
        let wide = width >= 116 && height >= 8;
        let mut rows = if wide {
            panel("REQUEST SUMMARY", width, 3, &[row(
                format!("TOTAL {total}   OK {ok}   BLOCKED {blocked}   FAILED {failed}   TIMED OUT {timed_out}   ACTIVE {active}"), Tone::Text
            )])
        } else {
            Vec::new()
        };
        let height = (height - rows.len()).min(17);
        let left = if wide { 27 } else { width * 3 / 10 };
        let center = if wide { 31 } else { width * 3 / 10 };
        let right = width - left - center - 2;
        let mut calls = tools(snapshot);
        if !wide {
            let attention = ["blocked", "failed", "timedOut"]
                .iter()
                .try_fold(0u64, |sum, key| {
                    snapshot[key].as_u64().map(|n| sum.saturating_add(n))
                })
                .map_or_else(|| "--".into(), |n| n.to_string());
            let mut summary = vec![
                row(format!("REQUESTS {total}  OK {ok}"), Tone::Text),
                row(format!("ATTENTION {attention}"), Tone::Notice),
                row(format!("IN FLIGHT {active}"), Tone::Text),
            ];
            summary.append(&mut calls);
            calls = summary;
        }
        let devices = [
            row(host, Tone::Text),
            row(platform, Tone::Muted),
            row("CONNECTION", Tone::Gold),
            row(connection, status_tone),
            row("LOCAL VIEW ONLY", Tone::Muted),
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
        let center = panel("CONNECTED DEVICE", center, height, &devices);
        let right = panel(
            "RECENT ACTIVITY",
            right,
            height,
            &event_rows(snapshot, right - 4, height - 2),
        );
        rows.extend(left.into_iter().zip(center).zip(right).map(
            |(((l, tone), (c, _)), (r, event_tone))| {
                row(
                    format!("{l} {c} {r}"),
                    if tone == Tone::Text { event_tone } else { tone },
                )
            },
        ));
        return rows;
    }

    let mut rows = vec![
        row(format!("DEVICE {host} / {platform}"), Tone::Text),
        row(
            format!("REQUESTS {total}  OK {ok}  ACTIVE {active}"),
            Tone::Text,
        ),
        row(
            format!("REGISTERED TOOLS {}", registered_count(snapshot)),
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
        rows.push(row("TOOL COUNTS", Tone::Gold));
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
                    "Tunnel: {}   Registered tools: {}",
                    status(snapshot).0,
                    registered_count(snapshot)
                ),
                "Local: open the Yesko MCP session from your AI client.".into(),
                "Web: run yesko-web with an explicitly configured tunnel.".into(),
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
                "R refreshes native connection information.".into(),
                "S explains why this view cannot stop an external tunnel.".into(),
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
    let mut rows = vec![
        row("YESKO  LOCAL CONTROL ROOM", Tone::Gold),
        row(status(snapshot).0, Tone::Muted),
    ];
    if height > 3 {
        let panel = match state.page() {
            Page::Connection => connection(state, snapshot, width, height - 3).0,
            Page::Dashboard => content(snapshot, width, height - 3),
            _ => overlay(state, snapshot, width, height - 3),
        };
        rows.extend(panel);
    }
    rows.truncate(height - 1);
    rows.push(row(back, Tone::Gold));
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
    let (status, tone) = status(snapshot);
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
    let seconds = snapshot["uptimeSeconds"].as_u64();
    let clock = seconds.map_or_else(
        || "SESSION UPTIME --".to_owned(),
        |s| format!("UPTIME {:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60),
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
    let action = if state.page() == Page::Dashboard {
        "Q close dashboard | R refresh | S tunnel"
    } else {
        "Esc/Q back | R refresh | S tunnel"
    };
    frame.push(inside(action, w), Tone::Gold);
    frame.push(
        inside("Space modules | C connect | ? help | Tab page", w),
        Tone::Text,
    );
    frame.push(border(w, '╰', '╯'), Tone::Gold);
    frame
}
