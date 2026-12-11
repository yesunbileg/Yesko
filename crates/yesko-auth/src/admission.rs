//! Process-local admission primitives for the HTTP MCP and OAuth adapters.
//!
//! The MCP guard belongs after peer/host/path/origin checks, before token
//! verification. Retain it through transport cleanup. OAuth routes bypass that
//! guard and use a single shared limiter per gateway, not per forwarding IP.

use std::num::NonZeroU32;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const MCP_MAX_ACTIVE: usize = 8;

#[derive(Clone, Debug, Default)]
pub struct McpAdmission {
    active: Arc<AtomicUsize>,
}

impl McpAdmission {
    /// Reject immediately instead of queuing. Clone to share the same counter.
    pub fn try_acquire(&self) -> Result<McpPermit, Busy> {
        self.active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |active| {
                if active < MCP_MAX_ACTIVE {
                    Some(active + 1)
                } else {
                    None
                }
            })
            .map_err(|_| Busy)?;
        Ok(McpPermit {
            active: Arc::clone(&self.active),
        })
    }

    /// A diagnostic snapshot, not a separate admission check.
    pub fn active(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Busy;

impl Busy {
    pub const fn http_status(self) -> u16 {
        429
    }

    pub const fn error_code(self) -> &'static str {
        "busy"
    }
}

/// A non-clonable reservation that releases capacity on drop, including unwind.
#[must_use = "keep the permit alive until request cleanup finishes"]
#[derive(Debug)]
pub struct McpPermit {
    active: Arc<AtomicUsize>,
}

impl Drop for McpPermit {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Routes explicitly identified in the source OAuth canary. Match the actual
/// HTTP route in the adapter; do not derive it from untrusted forwarding data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OAuthRoute {
    Register,
    Authorize,
    Token,
    Revoke,
}

impl OAuthRoute {
    const fn index(self) -> usize {
        match self {
            Self::Register => 0,
            Self::Authorize => 1,
            Self::Token => 2,
            Self::Revoke => 3,
        }
    }
}

/// Explicit configuration: the snapshot does not establish SDK quota defaults.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RateLimit {
    requests: NonZeroU32,
    window: Duration,
}

impl RateLimit {
    pub fn new(requests: NonZeroU32, window: Duration) -> Option<Self> {
        if window.is_zero() {
            None
        } else {
            Some(Self { requests, window })
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RateLimitDecision {
    Allowed,
    Limited { retry_after: Duration },
}

/// A poisoned limiter is unavailable. Adapters must reject, not bypass it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LimiterUnavailable;

#[derive(Debug)]
struct Window {
    limit: RateLimit,
    start: Option<Instant>,
    used: u32,
}

impl Window {
    fn new(limit: RateLimit) -> Self {
        Self {
            limit,
            start: None,
            used: 0,
        }
    }

    fn check_at(&mut self, now: Instant) -> RateLimitDecision {
        let elapsed = self
            .start
            .map_or(self.limit.window, |start| now.saturating_duration_since(start));
        if elapsed >= self.limit.window {
            self.start = Some(now);
            self.used = 0;
        }
        if self.used >= self.limit.requests.get() {
            return RateLimitDecision::Limited {
                retry_after: self.limit.window - elapsed,
            };
        }
        self.used += 1;
        RateLimitDecision::Allowed
    }
}

/// Bounded-memory, process-local, fixed-window limiter. All callers share the
/// same quota for a route. Windows start on first use; attempts rejected by a
/// later auth/validation layer still count if the adapter calls this first.
/// The fixed-window algorithm is a proposed migration choice, not verified SDK
/// parity. Do not instantiate per request, per client, or per source IP.
#[derive(Debug)]
pub struct OAuthAdmission {
    windows: Mutex<[Window; 4]>,
}

impl OAuthAdmission {
    pub fn new(
        register: RateLimit,
        authorize: RateLimit,
        token: RateLimit,
        revoke: RateLimit,
    ) -> Self {
        Self {
            windows: Mutex::new([
                Window::new(register),
                Window::new(authorize),
                Window::new(token),
                Window::new(revoke),
            ]),
        }
    }

    /// Uses a monotonic clock sampled under the lock. No client identity or
    /// forwarded header is accepted by this API.
    pub fn check(&self, route: OAuthRoute) -> Result<RateLimitDecision, LimiterUnavailable> {
        let mut windows = self.windows.lock().map_err(|_| LimiterUnavailable)?;
        Ok(windows[route.index()].check_at(Instant::now()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limit() -> RateLimit {
        RateLimit::new(NonZeroU32::new(2).unwrap(), Duration::from_secs(10)).unwrap()
    }

    #[test]
    fn exact_window_boundary_and_retry_after() {
        let mut window = Window::new(limit());
        let start = Instant::now();
        assert_eq!(window.check_at(start), RateLimitDecision::Allowed);
        assert_eq!(window.check_at(start), RateLimitDecision::Allowed);
        assert_eq!(
            window.check_at(start + Duration::from_secs(9)),
            RateLimitDecision::Limited {
                retry_after: Duration::from_secs(1),
            }
        );
        assert_eq!(
            window.check_at(start + Duration::from_secs(10)),
            RateLimitDecision::Allowed
        );
    }

    #[test]
    fn poisoned_limiter_fails_closed() {
        let oauth = OAuthAdmission::new(limit(), limit(), limit(), limit());
        let result = std::panic::catch_unwind(|| {
            let _guard = oauth.windows.lock().unwrap();
            panic!("synthetic poisoned lock");
        });
        assert!(result.is_err());
        assert_eq!(oauth.check(OAuthRoute::Token), Err(LimiterUnavailable));
    }
}
