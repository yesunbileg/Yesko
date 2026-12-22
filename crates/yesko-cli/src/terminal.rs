//! Bounded, streaming terminal input and plain-text dashboard frames.
//! No credentials or ANSI commands in frame state. The native host owns
//! terminal I/O, signal cleanup, and the available runtime effects.
use crate::tui::{Effect, Page, State};
mod layout;
pub use layout::render;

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
    pub(crate) styles: Vec<Vec<Span>>,
    approval_actions_visible: bool,
    pairing_actions_visible: bool,
    pub(crate) pairing_slot: Option<PairingSlot>,
    pub hits: Vec<Hit>,
    generation: Option<u64>,
}
pub(crate) const PAIRING_CODE_LEN: usize = 32;

/// One-based terminal coordinates. Never carries the actual code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PairingSlot {
    pub x: usize,
    pub y: usize,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tone {
    Text,
    Gold,
    Border,
    Muted,
    Good,
    Notice,
    Pale,
    Failure,
    Dim,
    Primary,
    Secondary,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Span {
    pub start: usize,
    pub end: usize,
    pub tone: Tone,
}

impl Frame {
    fn push(&mut self, text: String, tone: Tone) {
        self.push_styled([(text, tone)]);
    }

    fn push_styled(&mut self, parts: impl IntoIterator<Item = (String, Tone)>) {
        let mut line = String::new();
        let mut spans: Vec<Span> = Vec::new();
        for (text, tone) in parts {
            if text.is_empty() {
                continue;
            }
            let start = line.len();
            line.push_str(&text);
            let end = line.len();
            if let Some(previous) = spans.last_mut().filter(|span| span.tone == tone) {
                previous.end = end;
            } else {
                spans.push(Span { start, end, tone });
            }
        }
        self.rows.push(line);
        self.styles.push(spans);
    }

    /// A/D applies only while the fully identified selected request fits.
    pub fn approval_actions_visible(&self) -> bool {
        self.approval_actions_visible
    }

    pub(crate) fn pairing_actions_visible(&self) -> bool {
        self.pairing_actions_visible
    }
}

pub fn dispatch_input(state: &mut State, frame: &Frame, input: Input) -> Effect {
    match input {
        Input::Key(key)
            if matches!(key.to_ascii_lowercase(), 'u' | 'v' | 'y' | 'b' | 'p')
                && (frame.generation != state.connection_generation()
                    || !frame
                        .hits
                        .iter()
                        .any(|hit| hit.key.eq_ignore_ascii_case(&key))) =>
        {
            Effect::None
        }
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
