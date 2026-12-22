//! Dashboard input reducer: no terminal, network, clipboard, or secret data.
//! A host must bind approvals to the exact displayed request. The generation
//! ID guards stale async results and old mouse hit maps.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    #[default]
    Dashboard,
    Home,
    Remote,
    Tools,
    Help,
    Connection,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    None,
    Redraw,
    ExitDashboard,
    RestartEngine,
    StopTunnel,
    RefreshConnection(u64),
    CopyUrl(u64),
    ToggleReveal(u64),
    CopyCode(u64),
    CopyBoth(u64),
    TogglePairing(u64),
    NextApproval,
    ApproveConnection(u64),
    DenyConnection(u64),
}

#[derive(Debug, Default)]
pub struct State {
    page: Page,
    page_offset: usize,
    generation: u64,
    pending: bool,
    available: bool,
}

impl State {
    pub fn page(&self) -> Page {
        self.page
    }
    pub fn page_offset(&self) -> usize {
        self.page_offset
    }
    pub fn connection_generation(&self) -> Option<u64> {
        (self.page == Page::Connection).then_some(self.generation)
    }
    pub fn connection_available(&self) -> bool {
        self.page == Page::Connection && self.available
    }
    pub fn connection_pending(&self) -> bool {
        self.page == Page::Connection && self.pending
    }

    fn open(&mut self, page: Page) -> Effect {
        if page != Page::Connection {
            self.available = false;
            self.pending = false;
        }
        self.page = page;
        self.page_offset = 0;
        Effect::Redraw
    }

    pub fn connection_finished(&mut self, id: u64, success: bool) -> Effect {
        if self.page != Page::Connection || id != self.generation || !self.pending {
            return Effect::None;
        }
        self.pending = false;
        self.available = success;
        Effect::Redraw
    }

    pub(crate) fn connection_observed(&mut self, available: bool) {
        if self.page == Page::Connection && !self.pending {
            self.available = available;
        }
    }

    /// Notify the reducer when the host observes expiry or revocation.
    pub fn connection_expired(&mut self, id: u64) -> Effect {
        if self.page == Page::Connection && id == self.generation {
            self.available = false;
            self.pending = false;
            Effect::Redraw
        } else {
            Effect::None
        }
    }

    pub fn key(&mut self, ch: char) -> Effect {
        let key = ch.to_ascii_lowercase();
        match key {
            '\u{3}' => {
                self.open(Page::Dashboard);
                return Effect::ExitDashboard;
            }
            'r' => return Effect::RestartEngine,
            's' => return Effect::StopTunnel,
            'c' => {
                if self.pending {
                    return Effect::None;
                }
                let Some(id) = self.generation.checked_add(1) else {
                    return Effect::None;
                };
                self.generation = id;
                self.open(Page::Connection);
                self.pending = true;
                self.available = false;
                return Effect::RefreshConnection(id);
            }
            '?' | 'h' => return self.open(Page::Help),
            ' ' => return self.open(Page::Home),
            _ => {}
        }
        if self.page == Page::Dashboard {
            return match key {
                'q' => Effect::ExitDashboard,
                'd' => self.open(Page::Tools),
                _ => Effect::None,
            };
        }
        match key {
            'q' | '\u{1b}' => self.open(Page::Dashboard),
            '\t' if self.page == Page::Connection => Effect::NextApproval,
            '\t' => {
                self.page_offset = self.page_offset.saturating_add(1);
                Effect::Redraw
            }
            '1' if self.page == Page::Home => self.open(Page::Remote),
            '4' if self.page == Page::Home => self.open(Page::Tools),
            'u' if self.page == Page::Connection && self.available => {
                Effect::CopyUrl(self.generation)
            }
            'v' if self.page == Page::Connection && self.available => {
                Effect::ToggleReveal(self.generation)
            }
            'y' if self.page == Page::Connection && self.available => {
                Effect::CopyCode(self.generation)
            }
            'b' if self.page == Page::Connection && self.available => {
                Effect::CopyBoth(self.generation)
            }
            'p' if self.page == Page::Connection && self.available => {
                Effect::TogglePairing(self.generation)
            }
            'a' if self.page == Page::Connection && self.available => {
                Effect::ApproveConnection(self.generation)
            }
            'd' if self.page == Page::Connection && self.available => {
                Effect::DenyConnection(self.generation)
            }
            _ => Effect::None,
        }
    }
}
