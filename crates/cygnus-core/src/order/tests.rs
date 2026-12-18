//! Tests of the orderings (spec 007, FR-020).

use core::cell::Cell;

use super::*;

/// A clock the test sets.
struct Set(Cell<Option<u64>>);

impl Clock for Set {
    /// What the test set.
    fn now(&self) -> Option<u64> {
        self.0.get()
    }
}

/// The orders `ordering` gives, `times` times.
fn given(ordering: &mut dyn Ordering, times: usize) -> Vec<Order> {
    (0..times).map(|_| ordering.next().unwrap()).collect()
}

/// Orders compare by epoch, then by count, and write as `epoch.count`.
#[test]
fn orders_compare_first_by_first() {
    assert!(Order::new(1, 9) < Order::new(2, 0));
    assert!(Order::new(2, 0) < Order::new(2, 1));
    assert_eq!(Order::new(7, 3).to_string(), "7.3");
    assert_eq!(Order::new(1, u64::MAX).after(), Some(Order::new(2, 0)));
    assert_eq!(Order::new(u64::MAX, u64::MAX).after(), None);
}

/// The timeless ordering counts within its epoch, passes what it is shown, and moves to the next
/// epoch when the count runs out; past the last order of all it gives none.
#[test]
fn the_timeless_ordering_counts_and_passes() {
    let mut ordering = Timeless::new(4);
    assert_eq!(given(&mut ordering, 3), [Order::new(4, 1), Order::new(4, 2), Order::new(4, 3)]);
    ordering.pass(Order::new(4, 2));
    assert_eq!(ordering.next(), Some(Order::new(4, 4)), "an older order changes nothing");
    ordering.pass(Order::new(9, 11));
    assert_eq!(ordering.next(), Some(Order::new(9, 12)));
    ordering.pass(Order::new(9, u64::MAX));
    assert_eq!(ordering.next(), Some(Order::new(10, 0)));
    ordering.pass(Order::new(u64::MAX, u64::MAX));
    assert_eq!(ordering.next(), None);
}

/// A restarted node with the same epoch gives orders below those it gave before; passing what its
/// network holds puts it above them again.
#[test]
fn a_lost_epoch_is_passed() {
    let before = given(&mut Timeless::new(0), 5);
    let mut again = Timeless::new(0);
    assert!(again.next().unwrap() < *before.last().unwrap());
    again.pass(*before.last().unwrap());
    assert!(again.next().unwrap() > *before.last().unwrap());
}

/// The time-based ordering: the floor while the clock is unread or behind it, the reading once past it,
/// a count while the reading stays, and never back when the clock goes back.
#[test]
fn the_timed_ordering_never_goes_back() {
    let mut ordering = Timed::new(Set(Cell::new(None)));
    assert_eq!(ordering.next(), Some(Order::new(FLOOR, 0)), "no reading: the floor");
    ordering.clock.0.set(Some(1_000));
    assert_eq!(ordering.next(), Some(Order::new(FLOOR, 1)), "a clock near 1970: the floor, counting");
    ordering.clock.0.set(Some(FLOOR + 50));
    assert_eq!(ordering.next(), Some(Order::new(FLOOR + 50, 0)));
    assert_eq!(ordering.next(), Some(Order::new(FLOOR + 50, 1)), "the same reading counts on");
    ordering.clock.0.set(Some(FLOOR + 10));
    assert_eq!(ordering.next(), Some(Order::new(FLOOR + 50, 2)), "a clock set back never goes back");
    ordering.pass(Order::new(FLOOR + 900, 4));
    assert_eq!(ordering.next(), Some(Order::new(FLOOR + 900, 5)));
    ordering.clock.0.set(Some(FLOOR + 901));
    assert_eq!(ordering.next(), Some(Order::new(FLOOR + 901, 0)));
}

/// Passing an order before the first `next` sets where the time-based ordering starts.
#[test]
fn the_timed_ordering_passes_before_it_gives() {
    let mut ordering = Timed::new(Set(Cell::new(Some(FLOOR + 5))));
    ordering.pass(Order::new(FLOOR + 7, 3));
    assert_eq!(ordering.next(), Some(Order::new(FLOOR + 7, 4)));
}

/// The host's clock reads.
#[test]
fn the_system_clock_reads() {
    assert!(SystemClock.now().is_some());
}
