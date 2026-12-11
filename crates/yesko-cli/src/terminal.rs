//! Bounded, streaming terminal input and plain-text dashboard frames.
//! No credentials in frame state. The native host owns raw mode, signal cleanup,
//! activity polling, authenticated reveal/copy and tunnel operations.
use crate::tui::{Effect, Page, State};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Input {
    Key(char),
    Click { x: usize, y: usize },
}
#[derive(Debug, Default)]
enum Sequence {
    #[default]
    Plain,
    Escape,
    Csi(Vec<u8>),
    Ss3,
    String,
    StringEscape,
    DiscardCsi,
    Paste(usize),
}
#[derive(Debug, Default)]
pub struct Decoder {
    sequence: Sequence,
}
impl Decoder {
    pub fn waiting(&self) -> bool {
        !matches!(self.sequence, Sequence::Plain)
    }
    pub fn flush(&mut self) -> Vec<Input> {
        // A timeout or partial read must not turn remaining paste bytes into hotkeys.
        if matches!(self.sequence, Sequence::Paste(_)) {
            return vec![];
        }
        if matches!(std::mem::take(&mut self.sequence), Sequence::Escape) {
            vec![Input::Key('\u{1b}')]
        } else {
            vec![]
        }
    }
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<Input> {
        let mut out = Vec::new();
        for &b in bytes {
            self.sequence = match std::mem::take(&mut self.sequence) {
                Sequence::Plain => match b {
                    0x1b => Sequence::Escape,
                    3 | 9 | 32..=126 => {
                        out.push(Input::Key(char::from(b)));
                        Sequence::Plain
                    }
                    _ => Sequence::Plain,
                },
                Sequence::Escape => match b {
                    b'[' => Sequence::Csi(Vec::new()),
                    b'O' => Sequence::Ss3,
                    b']' | b'P' | b'X' | b'^' | b'_' => Sequence::String,
                    0x1b => {
                        out.push(Input::Key('\u{1b}'));
                        Sequence::Escape
                    }
                    _ => Sequence::Plain, // Alt/unknown escapes are never hotkeys.
                },
                Sequence::Csi(mut seq) => {
                    if (0x40..=0x7e).contains(&b) {
                        if b == b'~' && seq.as_slice() == b"200" {
                            Sequence::Paste(0)
                        } else {
                            if b == b'M' {
                                if let Some(click) = mouse(&seq) {
                                    out.push(click);
                                }
                            }
                            Sequence::Plain
                        }
                    } else if seq.len() >= 48 || !(0x20..=0x3f).contains(&b) {
                        Sequence::DiscardCsi
                    } else {
                        seq.push(b);
                        Sequence::Csi(seq)
                    }
                }
                // This dashboard accepts hotkeys, not pasted commands. Consume all
                // bracketed-paste bytes until the exact streaming end delimiter.
                Sequence::Paste(matched) => {
                    const END: &[u8] = b"\x1b[201~";
                    if b == END[matched] {
                        if matched + 1 == END.len() {
                            Sequence::Plain
                        } else {
                            Sequence::Paste(matched + 1)
                        }
                    } else {
                        Sequence::Paste(usize::from(b == END[0]))
                    }
                }
                Sequence::DiscardCsi => {
                    if (0x40..=0x7e).contains(&b) {
                        Sequence::Plain
                    } else {
                        Sequence::DiscardCsi
                    }
                }
                Sequence::Ss3 => Sequence::Plain,
                Sequence::String => match b {
                    7 => Sequence::Plain,
                    0x1b => Sequence::StringEscape,
                    _ => Sequence::String,
                },
                Sequence::StringEscape => {
                    if b == b'\\' || b == 7 {
                        Sequence::Plain
                    } else {
                        Sequence::String
                    }
                }
            };
        }
        out
    }
}
fn mouse(seq: &[u8]) -> Option<Input> {
    let mut fields = std::str::from_utf8(seq).ok()?.strip_prefix('<')?.split(';');
    if fields.next()? != "0" {
        return None;
    }
    let x = fields.next()?.parse::<usize>().ok()?;
    let y = fields.next()?.parse::<usize>().ok()?;
    if fields.next().is_some() || x == 0 || y == 0 {
        return None;
    }
    Some(Input::Click { x, y })
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub x1: usize,
    pub x2: usize,
    pub y: usize,
    pub key: char,
}
#[derive(Debug, Default)]
pub struct Frame {
    pub rows: Vec<String>,
    pub hits: Vec<Hit>,
    generation: Option<u64>,
}
fn clean(s: &str, width: usize) -> String {
    // ASCII width is deterministic even on terminals with differing Unicode width tables.
    s.chars()
        .take(width)
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                '.'
            }
        })
        .collect()
}
fn text<'a>(v: &'a Value, field: &str, fallback: &'a str) -> &'a str {
    v.get(field).and_then(Value::as_str).unwrap_or(fallback)
}
fn count(v: &Value, field: &str) -> u64 {
    v.get(field).and_then(Value::as_u64).unwrap_or(0)
}
fn status(v: &Value) -> &str {
    match text(v, "tunnelStatus", "") {
        "ready" => "TUNNEL ONLINE",
        "starting" => "TUNNEL STARTING",
        "" => "WAITING FOR SERVER",
        _ => "TUNNEL OFFLINE",
    }
}
fn duration(v: &Value) -> String {
    match v.as_f64().filter(|n| n.is_finite() && *n >= 0.0) {
        Some(n) if n >= 10_000.0 => format!("{:.0}s", n / 1000.0),
        Some(n) if n >= 1000.0 => format!("{:.1}s", n / 1000.0),
        Some(n) => format!("{:.0}ms", n),
        None => "running".into(),
    }
}
fn line(f: &mut Frame, s: &str, w: usize, h: usize) {
    if f.rows.len() < h {
        f.rows.push(clean(s, w));
    }
}
pub fn render(state: &State, snapshot: &Value, width: usize, height: usize) -> Frame {
    let w = width.min(512);
    let h = height.min(256);
    let mut frame = Frame::default();
    if w == 0 || h == 0 {
        return frame;
    }
    let body = h.saturating_sub(2);
    line(&mut frame, "UNIVERSAL DEVELOPER / LOCAL CONTROL ROOM", w, h);
    line(
        &mut frame,
        &format!(
            "{} | {}",
            status(snapshot),
            text(snapshot, "host", "device connecting")
        ),
        w,
        h,
    );
    let mut options: Vec<&str> = Vec::new();
    match state.page() {
        Page::Dashboard => {
            line(
                &mut frame,
                &format!(
                    "REQUESTS {} | OK {} | BLOCKED {} | FAILED {} | TIMED OUT {} | ACTIVE {}",
                    count(snapshot, "requests"),
                    count(snapshot, "succeeded"),
                    count(snapshot, "blocked"),
                    count(snapshot, "failed"),
                    count(snapshot, "timedOut"),
                    count(snapshot, "active")
                ),
                w,
                body,
            );
            line(
                &mut frame,
                &format!(
                    "AVG RESPONSE {} | {}",
                    duration(&snapshot["averageDurationMs"]),
                    text(snapshot, "platform", "local MCP session")
                ),
                w,
                body,
            );
            line(&mut frame, "RECENT ACTIVITY", w, body);
            if let Some(events) = snapshot.get("events").and_then(Value::as_array) {
                for e in events.iter().take(body) {
                    let label = text(e, "tool", "Unknown tool");
                    let status = if e["jobVerified"].as_bool() == Some(true) {
                        "VERIFIED"
                    } else {
                        text(
                            e,
                            "jobState",
                            text(e, "reason", text(e, "status", "unknown")),
                        )
                    };
                    line(
                        &mut frame,
                        &format!("{} | {} | {}", label, status, duration(&e["durationMs"])),
                        w,
                        body,
                    );
                    if e["mayHavePartiallyCompleted"].as_bool() == Some(true) {
                        line(
                            &mut frame,
                            "Changes may be partial; verify before retry",
                            w,
                            body,
                        );
                    }
                }
                if events.is_empty() {
                    line(&mut frame, "No requests yet", w, body);
                }
            } else {
                line(&mut frame, "No requests yet", w, body);
            }
            line(&mut frame, "TOOL COUNTS", w, body);
            for key in [
                "machine_status",
                "list_files",
                "read_file",
                "write_file",
                "delete_file",
                "run_command",
            ] {
                line(
                    &mut frame,
                    &format!("{key}: {}", count(&snapshot["toolCalls"], key)),
                    w,
                    body,
                );
            }
        }
        Page::Home => {
            options.extend(["MODULES", "1 Remote Desktop", "4 Developer Tools"]);
        }
        Page::Remote => {
            line(&mut frame, "REMOTE DESKTOP", w, body);
            line(
                &mut frame,
                &format!(
                    "Tunnel: {} | Registered tools: {}",
                    status(snapshot),
                    snapshot["toolCalls"].as_object().map_or(0, |o| o.len())
                ),
                w,
                body,
            );
            options.extend([
                "Request activity is shown on the dashboard.",
                "Use your connected AI client to access files and terminal.",
            ]);
        }
        Page::Tools => options.extend([
            "DEVELOPER TOOLS",
            "Design Router: choose a design workflow",
            "Exa: research when connected",
            "Context7: documentation when connected",
            "Guidance only; this terminal does not launch plugins.",
        ]),
        Page::Help => options.extend([
            "KEYBOARD HELP",
            "Q closes dashboard; tunnel stays on",
            "R reconnects private tunnel",
            "S stops tunnel; dashboard stays open",
            "Space opens modules; C generates connection code",
            "Esc/Q returns to dashboard",
            "Shell: gpt, gpt reset, gpt stop",
        ]),
        Page::Connection => {
            frame.generation = state.connection_generation();
            line(
                &mut frame,
                "CONNECTION CODE | Keep the code private",
                w,
                body,
            );
            if state.connection_pending() {
                line(&mut frame, "Generating connection code...", w, body);
            } else if state.connection_available() {
                line(
                    &mut frame,
                    "Code available (hidden; native host handles reveal)",
                    w,
                    body,
                );
            } else {
                line(
                    &mut frame,
                    "Code expired or unavailable. Press C for a new code.",
                    w,
                    body,
                );
            }
            for (key, label) in [
                ('c', "C Generate new code"),
                ('v', "V Reveal/hide"),
                ('y', "Y Copy code"),
                ('u', "U Copy URL"),
                ('b', "B Copy both"),
            ] {
                if key != 'c' && !state.connection_available() {
                    continue;
                }
                if frame.rows.len() >= body || w < label.len() {
                    continue;
                }
                line(&mut frame, label, w, body);
                frame.hits.push(Hit {
                    x1: 1,
                    x2: label.len(),
                    y: frame.rows.len(),
                    key,
                });
            }
        }
    }
    if !options.is_empty() {
        let slots = body.saturating_sub(frame.rows.len());
        if slots > 0 {
            let pages = options.len().div_ceil(slots);
            for s in options
                .chunks(slots)
                .nth(state.page_offset() % pages)
                .into_iter()
                .flatten()
            {
                line(&mut frame, s, w, body);
            }
        }
    }
    line(
        &mut frame,
        if state.page() == Page::Dashboard {
            "Q close dashboard | R reconnect | S stop tunnel"
        } else {
            "Esc/Q back | R reconnect | S stop tunnel"
        },
        w,
        h,
    );
    line(
        &mut frame,
        "Space modules | C connection | ? help | Tab page",
        w,
        h,
    );
    frame
}
pub fn dispatch_input(state: &mut State, frame: &Frame, input: Input) -> Effect {
    match input {
        Input::Key(key) => state.key(key),
        Input::Click { x, y }
            if state.page() == Page::Connection
                && frame.generation == state.connection_generation() =>
        {
            frame
                .hits
                .iter()
                .find(|hit| hit.y == y && (hit.x1..=hit.x2).contains(&x))
                .map_or(Effect::None, |hit| state.key(hit.key))
        }
        _ => Effect::None,
    }
}
