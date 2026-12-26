//! Testable policy for a single owner-initiated navigation tap.
//! Not linked by the platform library: the required compositor proof and
//! transport must exist before any shipped Local endpoint uses this policy.
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex, TryLockError,
    },
    time::{Duration, Instant},
};

const ACTION_BUDGET: Duration = Duration::from_secs(2);
const CLEANUP_BUDGET: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) enum NavigationKey {
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    PageUp,
    PageDown,
    Tab,
    Escape,
}

impl TryFrom<&str> for NavigationKey {
    type Error = Error;

    fn try_from(value: &str) -> Result<Self, Error> {
        match value {
            "up" => Ok(Self::Up),
            "down" => Ok(Self::Down),
            "left" => Ok(Self::Left),
            "right" => Ok(Self::Right),
            "home" => Ok(Self::Home),
            "end" => Ok(Self::End),
            "page-up" => Ok(Self::PageUp),
            "page-down" => Ok(Self::PageDown),
            "tab" => Ok(Self::Tab),
            "escape" => Ok(Self::Escape),
            _ => Err(Error::InvalidKey),
        }
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) enum Error {
    InvalidKey,
    InvalidSeat,
    Disabled,
    Busy,
    UnverifiedCompositor,
    ForegroundChanged,
    Cancelled,
    CancelledAfterPress,
    DeliveryUncertain,
    CleanupUnconfirmed,
}

/// This proof must come from a trusted same-connection platform backend, not
/// from MCP arguments or a selector supplied by an automation workflow.
#[derive(Clone, Debug)]
pub(crate) struct Proof {
    pub(crate) peer_uid: u32,
    pub(crate) seat: String,
    pub(crate) single_exact_seat: bool,
    pub(crate) seat_and_focus_enforced: bool,
    pub(crate) isolated_device_cleanup: bool,
    pub(crate) foreground_serial: u64,
}

/// One use. Only a trusted owner UI can mint this from an explicit key action
/// and its verified foreground serial. There is no text, modifier, or macro.
pub(crate) struct OwnerTap {
    pub(crate) key: NavigationKey,
    pub(crate) foreground_serial: u64,
}

#[derive(Debug)]
pub(crate) struct TransportError;

/// No live implementation. A future adapter must enforce deadlines and
/// foreground/seat checks at press time without changing desktop focus.
/// Methods address only the dedicated device owned by this transaction.
pub(crate) trait Transport {
    fn prepare(&mut self, deadline: Instant) -> Result<Proof, TransportError>;
    fn press(
        &mut self,
        key: NavigationKey,
        foreground_serial: u64,
        deadline: Instant,
    ) -> Result<(), TransportError>;
    /// Ok is compositor-confirmed release, not merely bytes queued for write.
    fn release(&mut self, key: NavigationKey, deadline: Instant) -> Result<(), TransportError>;
    /// Ok requires proof this exact device was removed with its keys cleared.
    fn close_own_device(&mut self, deadline: Instant) -> Result<(), TransportError>;
}

struct LaneState<B> {
    backend: B,
    cleanup_unconfirmed: bool,
}

/// A future daemon owns a single lane for the authorized keyboard endpoint.
/// One effect at a time; never retry a press with uncertain delivery.
pub(crate) struct TapLane<B> {
    enabled: bool,
    owner_uid: u32,
    seat: String,
    inner: Mutex<LaneState<B>>,
}

fn stopping(cancelled: &AtomicBool, stopped: &AtomicBool) -> bool {
    cancelled.load(Ordering::Acquire) || stopped.load(Ordering::Acquire)
}

impl<B: Transport> TapLane<B> {
    pub(crate) fn new(
        enabled: bool,
        owner_uid: u32,
        seat: &str,
        backend: B,
    ) -> Result<Self, Error> {
        if seat.is_empty()
            || seat.len() > 128
            || !seat
                .bytes()
                .all(|ch| ch.is_ascii_alphanumeric() || b"._-".contains(&ch))
        {
            return Err(Error::InvalidSeat);
        }
        Ok(Self {
            enabled,
            owner_uid,
            seat: seat.to_owned(),
            inner: Mutex::new(LaneState {
                backend,
                cleanup_unconfirmed: false,
            }),
        })
    }

    pub(crate) fn tap(
        &self,
        action: OwnerTap,
        cancelled: &AtomicBool,
        stopped: &AtomicBool,
    ) -> Result<(), Error> {
        if !self.enabled {
            return Err(Error::Disabled);
        }
        if stopping(cancelled, stopped) {
            return Err(Error::Cancelled);
        }
        let mut state = self.inner.try_lock().map_err(|e| match e {
            TryLockError::WouldBlock => Error::Busy,
            TryLockError::Poisoned(_) => Error::CleanupUnconfirmed,
        })?;
        if state.cleanup_unconfirmed {
            return Err(Error::CleanupUnconfirmed);
        }
        let deadline = Instant::now() + ACTION_BUDGET;
        let proof = state
            .backend
            .prepare(deadline)
            .map_err(|_| Error::UnverifiedCompositor)?;
        if proof.peer_uid != self.owner_uid
            || proof.seat != self.seat
            || !proof.single_exact_seat
            || !proof.seat_and_focus_enforced
            || !proof.isolated_device_cleanup
        {
            return Err(Error::UnverifiedCompositor);
        }
        if proof.foreground_serial != action.foreground_serial {
            return Err(Error::ForegroundChanged);
        }
        if stopping(cancelled, stopped) {
            return Err(Error::Cancelled);
        }

        // After trying down, even a transport error can mean the key reached
        // the compositor. Do not allow cancellation to skip same-device up.
        let press = state
            .backend
            .press(action.key, action.foreground_serial, deadline);
        if state
            .backend
            .release(action.key, Instant::now() + CLEANUP_BUDGET)
            .is_err()
        {
            if state
                .backend
                .close_own_device(Instant::now() + CLEANUP_BUDGET)
                .is_err()
            {
                state.cleanup_unconfirmed = true;
                return Err(Error::CleanupUnconfirmed);
            }
            return Err(Error::DeliveryUncertain);
        }
        if stopping(cancelled, stopped) {
            return Err(Error::CancelledAfterPress);
        }
        press.map_err(|_| Error::DeliveryUncertain)
    }
}
