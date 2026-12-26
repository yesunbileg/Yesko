//! Process-local trust state; callers persist the typed snapshot in a trusted store.
use crate::auth::privileged::{Denial, Policy, Seat};
use std::collections::BTreeSet;
use std::time::Duration;

pub const OWNED_TAG: &str = "yesko-owned";
pub const MARK_COLOR: &str = "rgb(ff5555)";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustState {
    pub owned: BTreeSet<String>,
    pub seat: Option<Seat>,
    pub notify_ts: Option<Duration>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Marking {
    BorderRule {
        tag: &'static str,
        color: &'static str,
    },
    Window {
        address: String,
        tag: &'static str,
        notice: String,
    },
    Capture {
        notice: &'static str,
    },
}
impl TrustState {
    pub fn restore(&mut self, policy: &mut Policy, state: Option<Self>) {
        *self = state.unwrap_or_default();
        self.owned.retain(|s| !s.is_empty());
        policy.owned = self.owned.clone();
    }
    pub fn snapshot(&self, policy: &Policy) -> Self {
        Self {
            owned: policy.owned().clone(),
            ..self.clone()
        }
    }
    pub fn note_launched(
        &mut self,
        policy: &mut Policy,
        address: &str,
        label: &str,
        marking: bool,
    ) -> Option<Marking> {
        if address.is_empty() {
            return None;
        }
        policy.note_launched(address);
        self.owned.insert(address.to_owned());
        marking.then(|| Marking::Window {
            address: address.into(),
            tag: OWNED_TAG,
            notice: format!("Yesko opened {label}").trim_end().into(),
        })
    }
    pub fn init_marking(marking: bool) -> Option<Marking> {
        marking.then_some(Marking::BorderRule {
            tag: OWNED_TAG,
            color: MARK_COLOR,
        })
    }
    pub fn remember_seat(&mut self, policy: &Policy, observation: Option<Seat>) {
        if policy.strict_seat && observation.is_some() {
            self.seat = observation;
        }
    }
    pub fn guard_seat(&self, policy: &Policy, observation: Option<&Seat>) -> Result<(), Denial> {
        policy.guard_seat(self.seat.as_ref(), observation)
    }
    pub fn notify_capture(&mut self, marking: bool, now: Duration) -> Option<Marking> {
        if !marking
            || self.notify_ts.is_some_and(|t| {
                now.checked_sub(t)
                    .is_some_and(|elapsed| elapsed < Duration::from_secs(3))
            })
        {
            return None;
        }
        self.notify_ts = Some(now);
        Some(Marking::Capture {
            notice: "Yesko: agent captured the screen",
        })
    }
}
