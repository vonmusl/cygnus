//! What a connection holds (spec 004, FR-044, SC-007; User Story 6, scenario 3): written full one way
//! to a peer that reads nothing, a connection holds no more than it holds idle and three times its
//! connection window — the bytes the reader leaves unread, in the packets that carried them, and the
//! sender's buffer of a burst, each a window and a little more —, and no whole copy of the application's
//! messages.
//!
//! Every allocation of the process is counted: the allocator below hands each call to the system's and
//! keeps the bytes held. One endpoint accepts and sixteen dial it, all bound between the first two
//! looks, so that what an endpoint holds whatever its connections stays out of a connection's figures,
//! and is printed apart. Each connection opens
//! four streams, at windows of 32 KiB a connection and 8 KiB a stream. The test looks at the heap with
//! the endpoints alone; then with the connections open and idle; then with each dialer's four streams
//! sending 64 KiB messages, which the acceptor never reads, until every send waits. Each look is the
//! median of five, 200 ms apart, and a connection's figure is the difference to the first look, both
//! ends together, divided by sixteen. The tasks that send are the test's own, not the connection's:
//! they are spawned after the idle look and held at a gate until a look of their own, and what they
//! hold then is left out of the full figure, and printed.
//!
//! The endpoints carry no chain: the test's policy admits any key, and each dialer joins the network of
//! the acceptor's key. The chain a connection keeps of its peer is counted in neither figure.
//!
//! The test is a binary of its own, ignored and run alone after the other suites (`tests/native.sh`),
//! so that no other test allocates while it counts. It prints both figures.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use cygnus_core::admission::{Admission, Candidate, GroupName, Hold, OnVerdict, Refused};
use cygnus_core::chain::Chain;
use cygnus_core::config::{Options, Window};
use cygnus_core::identity::IdentityKey;
use cygnus_core::order::Timeless;
use cygnus_core::tls::Credentials;
use cygnus_core::transport::{Connection, Endpoint, Stream};

/// The tests' backend (`tests/backend/mod.rs`): AWS-LC, the tests' alone.
#[allow(dead_code, reason = "the test uses part of the tests' backend")]
mod backend;

/// The bytes the process holds on its heap.
static HELD: AtomicUsize = AtomicUsize::new(0);

/// The system's allocator, counting the bytes it holds for the process.
struct Counting;

// SAFETY: every call goes to the system's allocator with the caller's own arguments, so each keeps the
// system's contract; the count is kept beside it and changes nothing the caller is given.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's layout, as `GlobalAlloc::alloc` requires of the caller.
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() {
            HELD.fetch_add(layout.size(), Ordering::Relaxed);
        }
        pointer
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's layout, as `GlobalAlloc::alloc_zeroed` requires of the caller.
        let pointer = unsafe { System.alloc_zeroed(layout) };
        if !pointer.is_null() {
            HELD.fetch_add(layout.size(), Ordering::Relaxed);
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        // SAFETY: a block this allocator gave, with its layout, as the caller guarantees.
        unsafe { System.dealloc(pointer, layout) };
        HELD.fetch_sub(layout.size(), Ordering::Relaxed);
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        // SAFETY: a block this allocator gave, its layout and a new size, as the caller guarantees.
        let moved = unsafe { System.realloc(pointer, layout, size) };
        if !moved.is_null() {
            HELD.fetch_add(size, Ordering::Relaxed);
            HELD.fetch_sub(layout.size(), Ordering::Relaxed);
        }
        moved
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// The connections the acceptor takes, one from each dialer.
const DIALERS: u8 = 16;

/// The streams each connection opens.
const STREAMS: u8 = 4;

/// The windows of the measurement: 32 KiB a connection, 8 KiB a stream.
const WINDOW: Window = Window { connection: 32 * 1024, stream: 8 * 1024 };

/// The message each stream sends again and again, held outside the heap.
static MESSAGE: [u8; 64 * 1024] = [0x5a; 64 * 1024];

/// How long the heap is left to settle before a look.
const SETTLE: Duration = Duration::from_secs(3);

/// The policy of the test: any key, in no group.
struct Anyone;

impl Admission for Anyone {
    /// Any key, in no group.
    fn admit(&self, _candidate: &Candidate, _on: OnVerdict) -> Result<(Option<GroupName>, Hold), Refused> {
        Ok((None, Hold::none()))
    }
}

/// The throwaway identity of `seed`.
fn identity(seed: u8) -> IdentityKey {
    IdentityKey::from_seed([seed; 32])
}

/// The endpoint of the identity of `seed`, on loopback, at the measurement's windows, in the network
/// of the identity of `network`.
async fn endpoint(seed: u8, network: u8) -> Endpoint {
    let options = Options {
        listen: "127.0.0.1:0".parse().expect("an address"),
        window: WINDOW,
        network: Some(identity(network).public_key()),
        ..Options::default()
    };
    let credentials = Credentials::new(Chain::empty(), identity(seed)).expect("an authority's credentials");
    Endpoint::bind(options, credentials, Arc::new(Anyone), backend::backend(), Box::new(Timeless::new(0)))
        .await
        .unwrap_or_else(|error| panic!("binding endpoint {seed}: {error}"))
}

/// What the heap holds once it settled: the median of five looks, 200 ms apart.
async fn look() -> usize {
    tokio::time::sleep(SETTLE).await;
    let mut looks = [0usize; 5];
    for held in &mut looks {
        *held = HELD.load(Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    looks.sort_unstable();
    looks[2]
}

/// `bytes` in KiB, to one decimal.
fn kib(bytes: usize) -> String {
    format!("{:.1} KiB", bytes as f64 / 1024.0)
}

/// SC-007: a connection written full one way holds no more than idle and three times its connection
/// window.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "counts every allocation of the process: run alone, after the other suites"]
async fn a_connection_full_one_way_holds_its_windows_and_no_copy() {
    let mut dialers = Vec::with_capacity(usize::from(DIALERS));
    let mut connections: Vec<(Connection, Connection)> = Vec::with_capacity(usize::from(DIALERS));
    let mut sending: Vec<Stream> = Vec::with_capacity(usize::from(DIALERS) * usize::from(STREAMS));
    let mut unread: Vec<Stream> = Vec::with_capacity(usize::from(DIALERS) * usize::from(STREAMS));
    let empty = look().await;
    let acceptor = endpoint(1, 1).await;
    for seed in 2..2 + DIALERS {
        dialers.push(endpoint(seed, 1).await);
    }
    let alone = look().await;

    let locators = acceptor.local();
    for dialer in &dialers {
        let (dialed, accepted) = tokio::join!(dialer.dial(acceptor.public_key(), &locators), acceptor.accept());
        let (dialed, accepted) = (dialed.expect("a dial"), accepted.expect("an accepted connection"));
        for tag in 0..STREAMS {
            sending.push(dialed.open(tag).await.expect("a stream"));
            let (taken, stream) = accepted.accept().await.expect("the stream, accepted");
            assert_eq!(taken, tag);
            unread.push(stream);
        }
        connections.push((dialed, accepted));
    }
    let idle = look().await;

    let (go, gate) = tokio::sync::watch::channel(false);
    let mut senders = tokio::task::JoinSet::new();
    for mut stream in sending.drain(..) {
        let mut gate = gate.clone();
        senders.spawn(async move {
            if gate.wait_for(|go| *go).await.is_err() {
                return;
            }
            while stream.send(&[&MESSAGE]).await.is_ok() {}
        });
    }
    let armed = look().await;
    go.send_replace(true);
    let full = look().await;
    senders.abort_all();

    let count = usize::from(DIALERS);
    let one_endpoint = alone.saturating_sub(empty) / (count + 1);
    let (idle, tasks) = (idle.saturating_sub(alone) / count, armed.saturating_sub(idle) / count);
    let full = full.saturating_sub(armed) / count + idle;
    let bound = idle + 3 * WINDOW.connection as usize;
    println!("an endpoint alone {}", kib(one_endpoint));
    println!("a connection, both ends: idle with {STREAMS} streams {}, full one way {} (bound {}); the test's sending tasks {}", kib(idle), kib(full), kib(bound), kib(tasks));
    assert!(full <= bound, "a connection written full one way holds {}, more than idle and three times its connection window, {}", kib(full), kib(bound));
    drop((unread, connections, dialers, acceptor));
}
