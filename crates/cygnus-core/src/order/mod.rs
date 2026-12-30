//! # The order of what a node signs (spec 007, FR-020).
//!
//! A record a node signs, and a revocation list a list key signs, carry an **order**: two numbers,
//! compared first by first, that grow. cygnus gives them no meaning of their own; an **ordering** gives
//! them one. It is an interface the application may implement, and cygnus offers two:
//!
//! - [`Timeless`], the default: an epoch the application persists and raises at each start, and a count
//!   kept in memory. It needs no clock, so it suits a device that has none.
//! - [`Timed`]: the microseconds since 1970 that a [`Clock`] the application gives reads, never below
//!   [`FLOOR`] and never going back, and a count among equal readings. [`SystemClock`] reads the host's.
//!
//! The order of a record decides which of two records of one key is the newer; a node signs past any
//! order of its own key it is shown (spec 007, FR-011), so an application that loses its epoch loses
//! nothing for long. merkv orders its entries by an interface of its own; egregora needs none, for it
//! numbers each origin's messages.
//!
//! This module is pure: no lock, no I/O and no clock of its own, on `core` alone.

#![warn(clippy::std_instead_of_core, clippy::std_instead_of_alloc)]

use core::fmt;

mod clock;
#[cfg(test)]
mod tests;

pub use clock::SystemClock;

/// The order of what a node signs: compared by `epoch`, then by `count`. The names are the timeless
/// ordering's — an epoch raised at each start, a count kept in memory —; cygnus gives them no meaning.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Order {
    /// The first number.
    pub epoch: u64,
    /// The second number.
    pub count: u64,
}

impl Order {
    /// The order of `epoch` and `count`.
    pub const fn new(epoch: u64, count: u64) -> Order {
        Order { epoch, count }
    }

    /// The order right after this one: the count raised, or the next epoch's first when the count has
    /// run out; `None` after the last order of all.
    pub const fn after(self) -> Option<Order> {
        match self.count.checked_add(1) {
            Some(count) => Some(Order { epoch: self.epoch, count }),
            None => match self.epoch.checked_add(1) {
                Some(epoch) => Some(Order { epoch, count: 0 }),
                None => None,
            },
        }
    }
}

impl fmt::Display for Order {
    /// The order as `epoch.count`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.epoch, self.count)
    }
}

/// What gives the records a node signs their order (spec 007, FR-020).
pub trait Ordering: Send {
    /// An order greater than every order this ordering gave and every one it was told to pass; `None`
    /// when no greater order exists, and the node then signs nothing.
    fn next(&mut self) -> Option<Order>;

    /// Every order this ordering gives from now on is greater than `seen`.
    fn pass(&mut self, seen: Order);
}

/// The timeless ordering, the default: the epoch the application persists and raises at each start, and
/// a count kept in memory, from 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timeless {
    /// The last order given or passed: nothing given yet is the epoch's count 0.
    last: Order,
}

impl Timeless {
    /// The ordering of `epoch`: the application keeps it, and gives a greater one at each start.
    pub const fn new(epoch: u64) -> Timeless {
        Timeless { last: Order { epoch, count: 0 } }
    }
}

impl Ordering for Timeless {
    /// The count raised, or the next epoch when the count has run out.
    fn next(&mut self) -> Option<Order> {
        let next = self.last.after()?;
        self.last = next;
        Some(next)
    }

    /// The last order becomes `seen` when it is greater.
    fn pass(&mut self, seen: Order) {
        self.last = self.last.max(seen);
    }
}

/// The least epoch a [`Timed`] ordering gives, whatever its clock reads: 2026-12-01 00:00 UTC, in
/// microseconds since 1970, fixed in the source so that every build of it is alike.
pub const FLOOR: u64 = 1_796_083_200_000_000;

/// A clock: the microseconds since 1970, in UTC.
pub trait Clock: Send {
    /// What the clock reads now; `None` when it cannot be read.
    fn now(&self) -> Option<u64>;
}

/// The time-based ordering: the epoch the microseconds `C` reads, never below [`FLOOR`] and never going
/// back; the count 0 on a new epoch, and counting on while the reading stays.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timed<C: Clock> {
    /// The clock.
    clock: C,
    /// The last order given or passed, `None` before the first.
    last: Option<Order>,
}

impl<C: Clock> Timed<C> {
    /// The ordering that reads `clock`.
    pub const fn new(clock: C) -> Timed<C> {
        Timed { clock, last: None }
    }
}

impl<C: Clock> Ordering for Timed<C> {
    /// The reading, the floor or the last epoch, whichever is greatest: a new epoch counts from 0, the
    /// last one counts on.
    fn next(&mut self) -> Option<Order> {
        let reading = self.clock.now().unwrap_or(0).max(FLOOR);
        let next = match self.last {
            Some(last) if last.epoch >= reading => last.after()?,
            _ => Order { epoch: reading, count: 0 },
        };
        self.last = Some(next);
        Some(next)
    }

    /// The last order becomes `seen` when it is greater.
    fn pass(&mut self, seen: Order) {
        self.last = Some(self.last.map_or(seen, |last| last.max(seen)));
    }
}
