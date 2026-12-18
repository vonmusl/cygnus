//! # The host's clock (spec 007, FR-020) — the edge.
//!
//! The one place cygnus reads a clock, and only when the application picks the time-based ordering.

use std::time::{SystemTime, UNIX_EPOCH};

use super::Clock;

/// The host's clock: `std::time::SystemTime`, in microseconds since 1970.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SystemClock;

impl Clock for SystemClock {
    /// The microseconds since 1970; `None` for a time before 1970 or past what 64 bits hold.
    fn now(&self) -> Option<u64> {
        let since = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
        u64::try_from(since.as_micros()).ok()
    }
}
