//! Incremental terminal input decoding. Escape payloads never become shortcuts.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminalEvent {
    Key(char),
    Mouse { x: u32, y: u32 },
}

#[derive(Default)]
enum State {
    #[default]
    Ground,
    Escape,
    Csi(String),
    DiscardCsi,
    Ss3,
    ControlString {
        osc: bool,
        escaped: bool,
    },
    Paste {
        matched: usize,
    },
    Intermediate,
}

#[derive(Default)]
pub struct TerminalInput {
    state: State,
}

impl TerminalInput {
    pub fn waiting(&self) -> bool {
        !matches!(self.state, State::Ground)
    }

    pub fn flush(&mut self) -> Vec<TerminalEvent> {
        match std::mem::take(&mut self.state) {
            State::Escape => vec![TerminalEvent::Key('\x1b')],
            _ => Vec::new(),
        }
    }

    pub fn feed(&mut self, chunk: &str) -> Vec<TerminalEvent> {
        let mut events = Vec::new();
        for ch in chunk.chars() {
            self.state = match std::mem::take(&mut self.state) {
                State::Ground => match ch {
                    '\x1b' => State::Escape,
                    '\u{9b}' => State::Csi(String::new()),
                    '\u{9d}' => State::ControlString {
                        osc: true,
                        escaped: false,
                    },
                    '\u{90}' | '\u{98}' | '\u{9e}' | '\u{9f}' => State::ControlString {
                        osc: false,
                        escaped: false,
                    },
                    _ => {
                        events.push(TerminalEvent::Key(ch));
                        State::Ground
                    }
                },
                State::Escape => match ch {
                    '[' => State::Csi(String::new()),
                    'O' => State::Ss3,
                    ']' => State::ControlString {
                        osc: true,
                        escaped: false,
                    },
                    'P' | 'X' | '^' | '_' => State::ControlString {
                        osc: false,
                        escaped: false,
                    },
                    '\x1b' => State::Escape,
                    '\x20'..='\x2f' => State::Intermediate,
                    _ => State::Ground,
                },
                State::Intermediate => match ch {
                    '\x20'..='\x2f' => State::Intermediate,
                    '\x1b' => State::Escape,
                    _ => State::Ground,
                },
                State::Ss3 => match ch {
                    '\x40'..='\x7e' => State::Ground,
                    '\x1b' => State::Escape,
                    _ => State::Ss3,
                },
                State::Csi(mut body) => match ch {
                    '\x40'..='\x7e' => {
                        if ch == 'M' {
                            if let Some(event) = mouse(&body) {
                                events.push(event);
                            }
                        }
                        if ch == '~' && body == "200" {
                            State::Paste { matched: 0 }
                        } else {
                            State::Ground
                        }
                    }
                    '\x1b' => State::Escape,
                    '\x20'..='\x3f' if body.len() < 126 => {
                        body.push(ch);
                        State::Csi(body)
                    }
                    _ => State::DiscardCsi,
                },
                State::DiscardCsi => match ch {
                    '\x40'..='\x7e' => State::Ground,
                    '\x1b' => State::Escape,
                    _ => State::DiscardCsi,
                },
                State::ControlString { osc, escaped } => {
                    if (osc && ch == '\x07') || ch == '\u{9c}' || (escaped && ch == '\\') {
                        State::Ground
                    } else {
                        State::ControlString {
                            osc,
                            escaped: ch == '\x1b',
                        }
                    }
                }
                State::Paste { matched } => {
                    const END: &[u8] = b"\x1b[201~";
                    if ch as u32 == u32::from(END[matched]) {
                        if matched + 1 == END.len() {
                            State::Ground
                        } else {
                            State::Paste {
                                matched: matched + 1,
                            }
                        }
                    } else {
                        State::Paste {
                            matched: if ch == '\x1b' { 1 } else { 0 },
                        }
                    }
                }
            };
        }
        events
    }
}

fn mouse(body: &str) -> Option<TerminalEvent> {
    fn decimal(value: &str) -> Option<u32> {
        if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        value.parse().ok()
    }
    let mut fields = body.strip_prefix('<')?.split(';');
    if decimal(fields.next()?)? != 0 {
        return None;
    }
    let x = decimal(fields.next()?)?;
    let y = decimal(fields.next()?)?;
    if fields.next().is_some() {
        return None;
    }
    Some(TerminalEvent::Mouse { x, y })
}
