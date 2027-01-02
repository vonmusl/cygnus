//! The socket suite of the transport: real endpoints on loopback, with the throwaway keys and chains
//! `scripts/chain.sh testset` makes (spec 004). They run in the test container, with no route out.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use super::*;
use crate::chain::tests::{chain, key};
use crate::config::{Found, Named, Options};
use crate::access::tests::list;
use crate::access::{Access, Direction, Rule, NO_RULE, REVOKED};
use crate::admission::tests::group;
use crate::admission::{Admission, Judge, Refused, Stack, NO_POLICY};
use crate::lists::{Blacklist, Group, Lists, Whitelist, BLOCKED, NO_GROUP};
use crate::members::{Change, Taken};
use crate::order::Timeless;
use crate::backend::Refused as Lacking;
use crate::test_backend::{backend, exchange, suite, CountedExchange, CountedSuite, Tests};
use crate::tls::tests::{credentials, identity};

/// The options of the tests: loopback, the rest the defaults.
fn options() -> Options {
    Options { listen: "127.0.0.1:0".parse().unwrap(), ..Options::default() }
}

/// The lists of the tests: the nodes under the root, to depth 2, as the group `regular`.
pub(super) fn lists() -> Lists {
    Lists::new(Whitelist::new(vec![Group::new(key("root"), 2, group("regular"))]), Blacklist::default())
}

/// The endpoint of the throwaway node `name`, with `options`, admitting by `policy`, on the tests'
/// backend.
pub(super) async fn endpoint_with(name: &str, options: Options, policy: Arc<dyn Admission>) -> Endpoint {
    endpoint_on(name, options, policy, backend()).await
}

/// The endpoint of the throwaway node `name`, with `options`, admitting by `policy`, on `chosen`.
pub(super) async fn endpoint_on(name: &str, options: Options, policy: Arc<dyn Admission>, chosen: &'static Tests) -> Endpoint {
    Endpoint::bind(options, credentials(name), policy, chosen, Box::new(Timeless::new(0))).await.unwrap_or_else(|error| panic!("binding {name}: {error}"))
}

/// The endpoint of the throwaway node `name`, with the tests' options and lists.
async fn endpoint(name: &str) -> Endpoint {
    endpoint_with(name, options(), Arc::new(lists())).await
}

/// Where `endpoint` is reached on loopback.
fn at(endpoint: &Endpoint) -> Vec<SocketAddr> {
    endpoint.local()
}

/// `dialing` dials `accepting`, the node `name`, and `accepting` takes the connection.
async fn connect(dialing: &Endpoint, accepting: &Endpoint, name: &str) -> (Connection, Connection) {
    let locators = at(accepting);
    let (dialed, accepted) = tokio::join!(dialing.dial(key(name), &locators), accepting.accept());
    (dialed.unwrap_or_else(|error| panic!("dialing {name}: {error}")), accepted.expect("an accepted connection"))
}

/// FR-001, FR-002, FR-009: two endpoints connect both ways on one port each, each seeing the other's
/// proven key — its one name (spec 001, FR-014) —, network, group and chain, under the default profile.
#[tokio::test(flavor = "multi_thread")]
async fn two_endpoints_connect_both_ways() {
    let a = endpoint("node-a").await;
    let b = endpoint("node-b").await;
    let (to_b, from_a) = connect(&a, &b, "node-b").await;
    assert_eq!(to_b.peer().public_key(), key("node-b"));
    assert_eq!(from_a.peer().public_key(), key("node-a"));
    assert_eq!((to_b.peer().network(), from_a.peer().network()), (key("root"), key("root")));
    assert_eq!(from_a.peer().group(), Some(&group("regular")));
    assert_eq!(from_a.peer().chain(), &chain("node-a"));
    let (to_a, _) = connect(&b, &a, "node-a").await;
    assert_eq!(to_a.peer().public_key(), key("node-a"));
    assert_eq!(to_b.version(), 1);
    assert!(to_b.remote().is_some_and(|remote| remote.ip().is_loopback()));
}

/// FR-007: a dial to one key, answered by a node with another, ends with no connection, naming the key
/// asked for.
#[tokio::test(flavor = "multi_thread")]
async fn a_dial_answered_by_another_key_fails() {
    let (a, b) = (endpoint("node-a").await, endpoint("node-b").await);
    let error = a.dial(key("node-c"), &at(&b)).await.unwrap_err();
    assert!(matches!(error, Error::WrongPeer { asked, .. } if asked == key("node-c")), "{error}");
}

/// FR-004: a peer whose chain fits no group is closed before the accepting application sees it, the
/// dialing end learning the refusal; the accepting end publishes it.
#[tokio::test(flavor = "multi_thread")]
async fn a_stranger_is_refused_at_admission() {
    let b = endpoint("node-b").await;
    let mut events = b.events();
    let stranger = endpoint_with("stranger", options(), Arc::new(lists())).await;
    let error = stranger.dial(key("node-b"), &at(&b)).await.unwrap_err();
    assert_eq!(error.refusal(), Some(Refusal::Policy(NO_GROUP)), "{error}");
    loop {
        match tokio::time::timeout(Duration::from_secs(5), events.next()).await.unwrap().unwrap() {
            Event::NotAdmitted { refusal, .. } => {
                assert_eq!(refusal, Some(Refusal::Policy(NO_GROUP)));
                break;
            }
            Event::Opened { .. } => panic!("a stranger was admitted"),
            _ => {}
        }
    }
}

/// FR-004: a peer whose chain's leaf is not the key it proved is refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_chain_for_another_key_is_refused() {
    let b = endpoint("node-b").await;
    let forged = crate::tls::Credentials::forged(chain("node-c"), identity("node-a"));
    let a = Endpoint::bind(options(), forged, Arc::new(lists()), backend(), Box::new(Timeless::new(0))).await.unwrap();
    let error = a.dial(key("node-b"), &at(&b)).await.unwrap_err();
    assert_eq!(error.refusal(), Some(Refusal::LeafNotProven), "{error}");
}

/// FR-004, FR-028 to FR-030: a peer with a blocked key on its path is refused with the lists' code; a
/// stack of the lists and a function refuses with the function's own code a peer the lists admit; the
/// accepting end keeps the reason, the dialing end learns the code; an empty stack admits no one.
#[tokio::test(flavor = "multi_thread")]
async fn policies_refuse_with_their_codes() {
    let blocking = Lists::new(Whitelist::new(vec![Group::new(key("root"), 2, group("regular"))]), Blacklist::new([key("anchor")], []));
    let b = endpoint_with("node-b", options(), Arc::new(blocking)).await;
    let a = endpoint("node-a").await;
    assert_eq!(a.dial(key("node-b"), &at(&b)).await.unwrap_err().refusal(), Some(Refusal::Policy(BLOCKED)));
    let not_a = Judge::new(|candidate: &crate::admission::Candidate| if candidate.key() == key("node-a") { Err(Refused::new(42, "node-a is not wanted here")) } else { Ok(Some(group("regular"))) });
    let stacked = Stack::new(vec![Arc::new(lists()), Arc::new(not_a)]);
    let c = endpoint_with("node-c", options(), Arc::new(stacked)).await;
    let mut events = c.events();
    let error = a.dial(key("node-c"), &at(&c)).await.unwrap_err();
    let code = Refusal::Policy(42).code();
    assert_eq!((error.refusal(), error.close_code()), (Some(Refusal::Policy(42)), code));
    let refused = loop {
        match tokio::time::timeout(Duration::from_secs(5), events.next()).await.unwrap().unwrap() {
            Event::NotAdmitted { refusal, code, by_peer, .. } => break (refusal, code, by_peer),
            Event::Opened { .. } => panic!("node-a was admitted"),
            _ => {}
        }
    };
    assert_eq!(refused, (Some(Refusal::Policy(42)), code, false));
    // The empty stack answers under node-b's key while the first node-b still lives: a fresh dialer,
    // which knows only the new one's address — `a` would know both, and the transport may send the
    // packets of one handshake to either.
    let nobody = endpoint_with("node-b", options(), Arc::new(Stack::new(Vec::new()))).await;
    let fresh = endpoint("node-a").await;
    assert_eq!(fresh.dial(key("node-b"), &at(&nobody)).await.unwrap_err().refusal(), Some(Refusal::Policy(NO_POLICY)));
}

/// FR-005: the newest version both speak is agreed; with none in common, the handshake refuses.
#[tokio::test(flavor = "multi_thread")]
async fn versions_are_agreed_in_the_handshake() {
    let b = endpoint_with("node-b", Options { versions: vec![3, 2, 1], ..options() }, Arc::new(lists())).await;
    let a = endpoint_with("node-a", Options { versions: vec![2, 1], ..options() }, Arc::new(lists())).await;
    let (to_b, from_a) = connect(&a, &b, "node-b").await;
    assert_eq!((to_b.version(), from_a.version()), (2, 2));
    // With no version in common, the accepting end refuses in the handshake; the dialing end learns it
    // by its alert, or — the transport not always passing that alert on — at its opening deadline.
    let mut events = b.events();
    let old = endpoint_with("node-c", Options { versions: vec![9], opening: Duration::from_secs(3), ..options() }, Arc::new(lists())).await;
    let error = old.dial(key("node-b"), &at(&b)).await.unwrap_err();
    assert!(matches!(error, Error::Versions { .. } | Error::Timeout { .. }), "{error}");
    loop {
        match tokio::time::timeout(Duration::from_secs(5), events.next()).await.unwrap().unwrap() {
            Event::NotAdmitted { refusal, .. } => {
                assert_eq!(refusal, Some(Refusal::Protocol));
                break;
            }
            Event::Opened { .. } => panic!("a connection with no version in common opened"),
            _ => {}
        }
    }
}

/// FR-010, FR-011: tagged streams carry whole messages; a message over the ceiling is refused without
/// sending.
#[tokio::test(flavor = "multi_thread")]
async fn messages_go_whole_on_tagged_streams() {
    let b = endpoint_with("node-b", Options { message: 1024, ..options() }, Arc::new(lists())).await;
    let a = endpoint_with("node-a", Options { message: 1024, ..options() }, Arc::new(lists())).await;
    let (to_b, from_a) = connect(&a, &b, "node-b").await;
    let mut stream = to_b.open(7).await.unwrap();
    stream.send(&[b"one", &[9u8; 1000], b"three"]).await.unwrap();
    assert!(matches!(stream.send(&[&[0u8; 1025]]).await, Err(Error::TooLong { len: 1025, limit: 1024, .. })));
    stream.finish().unwrap();
    let (tag, mut accepted) = from_a.accept().await.unwrap();
    assert_eq!(tag, 7);
    assert_eq!(accepted.receive().await.unwrap().unwrap(), b"one");
    assert_eq!(accepted.receive().await.unwrap().unwrap(), vec![9u8; 1000]);
    assert_eq!(accepted.receive().await.unwrap().unwrap(), b"three");
    assert_eq!(accepted.receive().await.unwrap(), None);
}

/// FR-011, FR-044: a send's messages come whole and in order at every size — none, empty, many short
/// ones in one call, one filling a gather to its byte, one a byte over, a length with no room left for
/// it, one far over a gather — and the bytes written after them follow.
#[tokio::test(flavor = "multi_thread")]
async fn a_send_frames_messages_of_every_size() {
    use super::stream::{GATHER, HEADER};
    let (a, b) = (endpoint("node-a").await, endpoint("node-b").await);
    let (to_b, from_a) = connect(&a, &b, "node-b").await;
    let sized = |len: usize| -> Vec<u8> { (0..len).map(|n| (n % 251) as u8).collect() };
    let calls: Vec<Vec<Vec<u8>>> = vec![
        Vec::new(),
        vec![Vec::new()],
        (0..300).map(|n| sized(n % 7)).collect(),
        vec![sized(GATHER - HEADER)],
        vec![sized(1), sized(GATHER - 2 * HEADER - 1)],
        vec![sized(GATHER - HEADER + 1)],
        vec![sized(GATHER - HEADER - 2), sized(10)],
        vec![sized(GATHER - 2 * HEADER), sized(10)],
        vec![sized(3), sized(1024 * 1024), sized(5)],
    ];
    let writing = async {
        let mut stream = to_b.open(5).await?;
        for call in &calls {
            let messages: Vec<&[u8]> = call.iter().map(Vec::as_slice).collect();
            stream.send(&messages).await?;
        }
        stream.write(b"after").await?;
        stream.finish()?;
        Ok::<_, Error>(stream)
    };
    let reading = async {
        let (_, mut stream) = from_a.accept().await?;
        let mut got = Vec::new();
        for _ in 0..calls.iter().map(Vec::len).sum::<usize>() {
            got.push(stream.receive().await?.expect("a message"));
        }
        let (mut rest, mut room) = (Vec::new(), [0u8; 64]);
        while let Some(count) = stream.read(&mut room).await? {
            rest.extend_from_slice(&room[..count]);
        }
        Ok::<_, Error>((got, rest))
    };
    let (written, read) = tokio::join!(writing, reading);
    let _held = written.unwrap();
    let (got, rest) = read.unwrap();
    assert!(got == calls.concat(), "{} messages came, of {}", got.len(), calls.concat().len());
    assert_eq!(rest, b"after");
}

/// FR-010: a one-way stream carries its tag and its bytes; with a cap of one, a second waits until the
/// first is read to its end.
#[tokio::test(flavor = "multi_thread")]
async fn one_way_streams_carry_a_tag_and_wait_for_room() {
    let b = endpoint_with("node-b", Options { one_way: 1, ..options() }, Arc::new(lists())).await;
    let a = endpoint("node-a").await;
    let (to_b, from_a) = connect(&a, &b, "node-b").await;
    let mut first = to_b.open_one_way(3).await.unwrap();
    first.write(b"the first").await.unwrap();
    first.finish().unwrap();
    assert!(tokio::time::timeout(Duration::from_millis(300), to_b.open_one_way(4)).await.is_err(), "the cap let a second stream open");
    let (tag, mut taken) = from_a.accept_one_way().await.unwrap();
    assert_eq!(tag, 3);
    let mut got = Vec::new();
    while let Some(chunk) = taken.read_chunk(4).await.unwrap() {
        assert!(chunk.len() <= 4);
        got.extend_from_slice(&chunk);
    }
    assert_eq!(got, b"the first");
    let mut second = tokio::time::timeout(Duration::from_secs(5), to_b.open_one_way(4)).await.expect("room once the first was read").unwrap();
    second.write(b"x").await.unwrap();
    assert_eq!(from_a.accept_one_way().await.unwrap().0, 4);
}

/// FR-011, User Story 3 scenario 4: a whole message, then 4 MiB of bytes on the same stream — the
/// message whole, then the bytes in order, read into a buffer of 64 KiB.
#[tokio::test(flavor = "multi_thread")]
async fn a_message_then_bytes_share_a_stream() {
    let (a, b) = (endpoint("node-a").await, endpoint("node-b").await);
    let (to_b, from_a) = connect(&a, &b, "node-b").await;
    let body: Vec<u8> = (0..4 * 1024 * 1024u32).map(|n| (n % 251) as u8).collect();
    let writing = async {
        let mut stream = to_b.open(9).await?;
        stream.send(&[b"the fields"]).await?;
        stream.write(&body).await?;
        stream.finish()?;
        Ok::<_, Error>(stream)
    };
    let reading = async {
        let (tag, mut stream) = from_a.accept().await?;
        let fields = stream.receive().await?;
        let (mut got, mut room) = (Vec::new(), vec![0u8; 64 * 1024]);
        while let Some(count) = stream.read(&mut room).await? {
            got.extend_from_slice(&room[..count]);
        }
        Ok::<_, Error>((tag, fields, got))
    };
    let (written, read) = tokio::join!(writing, reading);
    let _held = written.unwrap();
    let (tag, fields, got) = read.unwrap();
    assert_eq!((tag, fields.as_deref()), (9, Some(&b"the fields"[..])));
    assert!(got == body, "{} bytes read of {}", got.len(), body.len());
}

/// FR-011: a reader that does not read stops the writer at the stream's window; the writer goes on once
/// the reader reads.
#[tokio::test(flavor = "multi_thread")]
async fn a_reader_that_does_not_read_holds_the_writer() {
    let (a, b) = (endpoint("node-a").await, endpoint("node-b").await);
    let (to_b, from_a) = connect(&a, &b, "node-b").await;
    let written = Arc::new(AtomicUsize::new(0));
    let mut sender = to_b.open_one_way(1).await.unwrap();
    let counted = Arc::clone(&written);
    let writer = tokio::spawn(async move {
        let chunk = vec![1u8; 16 * 1024];
        for _ in 0..128 {
            sender.write(&chunk).await.unwrap();
            counted.fetch_add(chunk.len(), Ordering::SeqCst);
        }
        sender.finish().unwrap();
        sender
    });
    let (_, mut receiver) = from_a.accept_one_way().await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let held = written.load(Ordering::SeqCst);
    let window = Options::default().window.stream as usize;
    assert!((window / 2..=window).contains(&held), "{held} bytes written against a window of {window}");
    let (mut total, mut room) = (0, vec![0u8; 64 * 1024]);
    while let Some(count) = receiver.read(&mut room).await.unwrap() {
        total += count;
    }
    assert_eq!(total, 128 * 16 * 1024);
    let _sender = writer.await.unwrap();
}

/// FR-011: a receive given up halfway keeps what it read; a read after it gives those bytes first, in
/// order — the length's, then the message's —, then the rest.
#[tokio::test(flavor = "multi_thread")]
async fn a_receive_given_up_is_read_after() {
    let (a, b) = (endpoint("node-a").await, endpoint("node-b").await);
    let (to_b, from_a) = connect(&a, &b, "node-b").await;
    let mut sender = to_b.open_one_way(2).await.unwrap();
    sender.write(&[0, 0, 0, 10, b'a', b'b', b'c', b'd']).await.unwrap();
    let (_, mut receiver) = from_a.accept_one_way().await.unwrap();
    assert!(tokio::time::timeout(Duration::from_millis(300), receiver.receive()).await.is_err(), "a message of 10 bytes came whole from 4");
    sender.write(b"efgh").await.unwrap();
    sender.finish().unwrap();
    let (mut got, mut room) = (Vec::new(), [0u8; 3]);
    while let Some(count) = receiver.read(&mut room).await.unwrap() {
        got.extend_from_slice(&room[..count]);
    }
    assert_eq!(got, [0, 0, 0, 10, b'a', b'b', b'c', b'd', b'e', b'f', b'g', b'h']);
}

/// FR-011, FR-012: chunks go and come without a copy, in order.
#[tokio::test(flavor = "multi_thread")]
async fn chunks_go_in_order() {
    let (a, b) = (endpoint("node-a").await, endpoint("node-b").await);
    let (to_b, from_a) = connect(&a, &b, "node-b").await;
    let mut sender = to_b.open_one_way(5).await.unwrap();
    let mut chunks = Packets::new();
    for part in [&b"the "[..], b"swan ", b"flies"] {
        chunks.push(Packet::from(part.to_vec()));
    }
    sender.write_chunks(&mut chunks).await.unwrap();
    assert!(chunks.is_empty());
    sender.finish().unwrap();
    let (_, mut receiver) = from_a.accept_one_way().await.unwrap();
    let mut got = Vec::new();
    while let Some(chunk) = receiver.read_chunk(1 << 20).await.unwrap() {
        got.extend_from_slice(&chunk);
    }
    assert_eq!(got, b"the swan flies");
}

/// FR-012: datagrams arrive whole; one over the connection's maximum is refused, naming it — alone, or
/// in a batch, which then sends nothing.
#[tokio::test(flavor = "multi_thread")]
async fn datagrams_go_whole_or_not_at_all() {
    let (a, b) = (endpoint("node-a").await, endpoint("node-b").await);
    let (to_b, from_a) = connect(&a, &b, "node-b").await;
    let max = to_b.max_datagram_size().expect("datagrams are on");
    assert!(max >= 1000, "{max}");
    assert_eq!(to_b.send_datagram(Packet::from(vec![5u8; 1000]), Full::Wait).await.unwrap(), Sent { sent: 1, replaced: false });
    assert_eq!(&from_a.read_datagram().await.unwrap()[..], &[5u8; 1000][..]);
    // Far over any path's maximum: the maximum grows as the path's MTU is found.
    let error = to_b.send_datagram(Packet::from(vec![0u8; 65_536]), Full::Wait).await.unwrap_err();
    assert!(matches!(error, Error::DatagramTooLarge { len: 65_536, max: named, .. } if named >= max), "{error}");
    let mut batch = Packets::new();
    batch.push(Packet::from_static(b"never sent"));
    batch.push(Packet::from(vec![0u8; 65_536]));
    assert!(matches!(to_b.send_datagrams(&mut batch, Full::Wait).await, Err(Error::DatagramTooLarge { len: 65_536, .. })));
    assert_eq!(batch.len(), 2);
    to_b.send_datagram(Packet::from_static(b"next"), Full::Refuse).await.unwrap();
    assert_eq!(&from_a.read_datagram().await.unwrap()[..], b"next");
}

/// The batch of `count` datagrams of 1 000 bytes, each beginning with its number.
fn numbered(count: u16) -> Packets {
    let mut batch = Packets::with_capacity(usize::from(count));
    for number in 0..count {
        let mut datagram = vec![0u8; 1000];
        datagram[..2].copy_from_slice(&number.to_be_bytes());
        batch.push(Packet::from(datagram));
    }
    batch
}

/// The number a datagram of [`numbered`] begins with.
fn number(datagram: &[u8]) -> u16 {
    u16::from_be_bytes([datagram[0], datagram[1]])
}

/// FR-012, User Story 3 scenario 5: a thousand datagrams in one call, waiting for room, all sent and read
/// in batches; with the buffer full, a send that refuses leaves the rest in order, and one that replaces
/// the oldest says so.
#[tokio::test(flavor = "multi_thread")]
async fn datagrams_go_in_batches_and_a_full_buffer_is_told() {
    let a = endpoint_with("node-a", Options { datagrams_out: 64 * 1024, ..options() }, Arc::new(lists())).await;
    let b = endpoint_with("node-b", Options { datagrams: 4 * 1024 * 1024, ..options() }, Arc::new(lists())).await;
    let (to_b, from_a) = connect(&a, &b, "node-b").await;
    let mut batch = numbered(1000);
    let reading = async {
        let mut got = Packets::new();
        while got.len() < 1000 {
            match tokio::time::timeout(Duration::from_secs(2), from_a.read_datagrams(&mut got, 64)).await {
                Ok(read) => assert!(read.unwrap() > 0),
                Err(_) => break,
            }
        }
        got
    };
    let (sent, got) = tokio::join!(to_b.send_datagrams(&mut batch, Full::Wait), reading);
    assert_eq!(sent.unwrap(), Sent { sent: 1000, replaced: false });
    assert!(batch.is_empty());
    // Loopback may still lose a packet; the sender never dropped one.
    assert!(got.len() >= 990, "{} of 1000 read", got.len());
    assert!(got.iter().all(|datagram| datagram.len() == 1000 && number(datagram) < 1000));
    let mut batch = numbered(1000);
    let sent = to_b.send_datagrams(&mut batch, Full::Refuse).await.unwrap();
    assert!((1..1000).contains(&sent.sent) && !sent.replaced, "{sent:?}");
    assert_eq!(batch.len(), 1000 - sent.sent);
    assert_eq!(batch.iter().map(number).collect::<Vec<_>>(), (sent.sent as u16..1000).collect::<Vec<_>>());
    let mut batch = numbered(1000);
    assert_eq!(to_b.send_datagrams(&mut batch, Full::ReplaceOldest).await.unwrap(), Sent { sent: 1000, replaced: true });
    assert!(batch.is_empty());
}

/// SC-006: on loopback, 64 MiB written as bytes on a one-way stream are read 1 MiB at a time at 25 MiB/s
/// or more, and a thousand datagrams of 1 000 bytes in one call all go. Timed alone, after the rest of
/// the suite: beside it, it would measure the others' load.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "timed: tests/native.sh runs it alone, after the rest"]
async fn a_large_body_and_many_datagrams_go_fast() {
    let (a, b) = (endpoint("node-a").await, endpoint("node-b").await);
    let (to_b, from_a) = connect(&a, &b, "node-b").await;
    let body = vec![7u8; 64 * 1024 * 1024];
    let started = std::time::Instant::now();
    let writing = async {
        let mut sender = to_b.open_one_way(1).await?;
        sender.write(&body).await?;
        sender.finish()?;
        Ok::<_, Error>(sender)
    };
    let reading = async {
        let (_, mut receiver) = from_a.accept_one_way().await?;
        let (mut total, mut room) = (0usize, vec![0u8; 1024 * 1024]);
        while let Some(count) = receiver.read(&mut room).await? {
            total += count;
        }
        Ok::<_, Error>(total)
    };
    let (written, read) = tokio::join!(writing, reading);
    let elapsed = started.elapsed();
    let _sender = written.unwrap();
    assert_eq!(read.unwrap(), body.len());
    let rate = 64.0 / elapsed.as_secs_f64();
    println!("SC-006: 64 MiB in {elapsed:?}, {rate:.1} MiB/s");
    assert!(rate >= 25.0, "{rate:.1} MiB/s");
    let mut batch = numbered(1000);
    let started = std::time::Instant::now();
    assert_eq!(to_b.send_datagrams(&mut batch, Full::Wait).await.unwrap(), Sent { sent: 1000, replaced: false });
    println!("SC-006: 1000 datagrams sent in {:?}", started.elapsed());
}

/// FR-013: a dial over the connection cap is refused before its handshake, and published.
#[tokio::test(flavor = "multi_thread")]
async fn a_dial_over_the_cap_is_refused() {
    let b = endpoint_with("node-b", Options { connections: 1, ..options() }, Arc::new(lists())).await;
    let mut events = b.events();
    let (a, c) = (endpoint("node-a").await, endpoint("node-c").await);
    let (_held, _accepted) = connect(&a, &b, "node-b").await;
    assert_eq!(b.places_used(), 1);
    let refused = c.dial(key("node-b"), &at(&b)).await.unwrap_err();
    assert!(matches!(refused, Error::NotAccepted { .. }), "{refused}");
    loop {
        match tokio::time::timeout(Duration::from_secs(5), events.next()).await.unwrap().unwrap() {
            Event::Refused { remote } => {
                assert!(remote.is_some_and(|remote| remote.ip().is_loopback()));
                break;
            }
            Event::Opened { peer, .. } if peer.public_key() == key("node-c") => panic!("the cap let a second connection in"),
            _ => {}
        }
    }
}

/// FR-014, FR-053, US6 scenarios 4 and 5, 003 FR-003: a connection whose peer the lists block, once
/// open, ends as revoked on the end that revokes, and on the other as the peer's close with the code of
/// a revocation and the refusal it names; a close with the application's code reaches the other end
/// with it, and the end that closed says so; a code of cygnus's own range this release names no refusal
/// for reaches the other end whole, with no refusal, never as a failure.
#[tokio::test(flavor = "multi_thread")]
async fn connections_end_as_they_should() {
    let lists_b = lists();
    let b = endpoint_with("node-b", options(), Arc::new(lists_b.clone())).await;
    let a = endpoint("node-a").await;
    let (to_b, from_a) = connect(&a, &b, "node-b").await;
    lists_b.set_black(Blacklist::new([key("node-a")], []));
    assert!(matches!(from_a.closed().await, Ended::Revoked { .. }));
    let revoked = Refusal::Revoked.code().expect("a revocation closes with a code");
    assert_eq!(to_b.closed().await, Ended::Closed { code: revoked, by_peer: true, refusal: Some(Refusal::Revoked) });
    lists_b.set_black(Blacklist::default());
    let (to_b, from_a) = connect(&a, &b, "node-b").await;
    to_b.close(77);
    assert_eq!(from_a.closed().await, Ended::Closed { code: 77, by_peer: true, refusal: None });
    assert_eq!(to_b.closed().await, Ended::Closed { code: 77, by_peer: false, refusal: None });
    let later = (1 << 32) + 0x99;
    assert_eq!(Refusal::of_code(later), None, "the test's code names a refusal of this release");
    let (to_b, from_a) = connect(&a, &b, "node-b").await;
    to_b.live.link.quic.close(VarInt::from_u64(later).unwrap(), &[]);
    assert_eq!(from_a.closed().await, Ended::Closed { code: later, by_peer: true, refusal: None });
    let (to_b, from_a) = connect(&a, &b, "node-b").await;
    to_b.live.link.quic.close(VarInt::MAX, &[]);
    assert_eq!(from_a.closed().await, Ended::Closed { code: VarInt::MAX.into_inner(), by_peer: true, refusal: None });
}

/// FR-011, FR-014, FR-050: a message over the receiving end's ceiling ends the connection with the
/// code *over the ceiling*, which both ends tell alike — the receiving end as its own close, the
/// sending end as the peer's.
#[tokio::test(flavor = "multi_thread")]
async fn a_message_over_the_ceiling_ends_alike_on_both_sides() {
    let a = endpoint_with("node-a", Options { message: 4096, ..options() }, Arc::new(lists())).await;
    let b = endpoint_with("node-b", Options { message: 1024, ..options() }, Arc::new(lists())).await;
    let (to_b, from_a) = connect(&a, &b, "node-b").await;
    let mut sending = to_b.open(3).await.unwrap();
    sending.send(&[&[7u8; 2000]]).await.unwrap();
    let (_, mut receiving) = from_a.accept().await.unwrap();
    assert!(matches!(receiving.receive().await, Err(Error::TooLong { len: 2000, limit: 1024, .. })));
    assert_eq!(from_a.closed().await, Ended::Closed { code: TOO_LONG, by_peer: false, refusal: None });
    assert_eq!(to_b.closed().await, Ended::Closed { code: TOO_LONG, by_peer: true, refusal: None });
}

/// FR-013, FR-050, FR-053: an opening given up at its deadline once its handshake ended closes the
/// connection with the code *late*; the other end learns that code whole, with the refusal it names.
#[tokio::test(flavor = "multi_thread")]
async fn an_opening_given_up_is_closed_as_late() {
    let b = endpoint_with("node-b", Options { opening: Duration::from_secs(1), ..options() }, Arc::new(lists())).await;
    let slow = Judge::new(|_: &crate::admission::Candidate| {
        std::thread::sleep(Duration::from_secs(2));
        Ok(Some(group("regular")))
    });
    let a = endpoint_with("node-a", options(), Arc::new(slow)).await;
    let mut events = a.events();
    let late = Refusal::Late.code().expect("a late opening closes with a code");
    let error = a.dial(key("node-b"), &at(&b)).await.unwrap_err();
    assert!(matches!(error, Error::RefusedBy { code, refusal: Some(Refusal::Late), .. } if code == late), "{error}");
    assert_eq!(error.close_code(), Some(late));
    assert!(error.to_string().contains(&late.to_string()), "{error}");
    loop {
        match tokio::time::timeout(Duration::from_secs(5), events.next()).await.unwrap().unwrap() {
            Event::NotAdmitted { refusal, code, by_peer, .. } => break assert_eq!((refusal, code, by_peer), (Some(Refusal::Late), Some(late), true)),
            Event::Opened { .. } => panic!("a late opening opened"),
            _ => {}
        }
    }
}

/// FR-018: what the handshake draws comes from the backend's generator.
#[tokio::test(flavor = "multi_thread")]
async fn the_handshake_draws_from_the_backends_generator() {
    let chosen = Tests::chosen(&["x25519mlkem768", "x25519"], &["chacha20-poly1305", "aes-128-gcm"]);
    let a = endpoint_on("node-a", options(), Arc::new(lists()), chosen).await;
    let b = endpoint("node-b").await;
    let before = chosen.drawn();
    let _ = connect(&a, &b, "node-b").await;
    assert!(chosen.drawn() > before);
}

/// The tests' options, and an opening short enough that a dial that cannot succeed ends soon.
fn offering() -> Options {
    Options { opening: Duration::from_secs(3), ..options() }
}

/// A backend of the tests of `exchanges` and `suites`, then AES-128-GCM, which every backend gives for
/// QUIC's Initial packets (004 AD-05).
fn only(exchanges: Vec<&'static dyn crate::backend::KeyExchange>, mut suites: Vec<&'static dyn crate::backend::CipherSuite>) -> &'static Tests {
    if !suites.iter().any(|suite| suite.suite() == 0x1301) {
        suites.push(suite("aes-128-gcm"));
    }
    Tests::of(exchanges, suites, Vec::new())
}

/// FR-002, FR-032, FR-033: two endpoints connect under every key exchange of the tests' backend, each
/// the only one both ends offer, and under every suite of it, the one both rank first.
#[tokio::test(flavor = "multi_thread")]
async fn every_key_exchange_and_suite_of_the_backend_connects() {
    let mut backends: Vec<(&str, &'static Tests)> = ["x25519mlkem768", "x25519", "secp256r1", "mlkem768"].iter().map(|word| (*word, only(vec![exchange(word)], vec![suite("chacha20-poly1305")]))).collect();
    backends.extend(["chacha20-poly1305", "aes-256-gcm", "aes-128-gcm"].iter().map(|word| (*word, only(vec![exchange("x25519mlkem768")], vec![suite(word)]))));
    for (word, chosen) in backends {
        let a = endpoint_on("node-a", offering(), Arc::new(lists()), chosen).await;
        let b = endpoint_on("node-b", offering(), Arc::new(lists()), chosen).await;
        let (to_b, _) = tokio::time::timeout(Duration::from_secs(10), connect(&a, &b, "node-b")).await.unwrap_or_else(|_| panic!("{word}"));
        assert_eq!(to_b.peer().public_key(), key("node-b"), "{word}");
    }
}

/// FR-002, SC-005: nothing outside an end's lists is agreed. Every key exchange of the tests' backend,
/// offered alone by an end whose peer's lists leave it out, opens no connection, whichever end dials;
/// and a suite outside an end's lists is never agreed — the two ends fall to the AES-128-GCM every
/// backend gives (AD-05). The dialing end learns the refusal at once, by the accepting end's alert,
/// even when its first message spans two packets, as a share with ML-KEM makes it.
#[tokio::test(flavor = "multi_thread")]
async fn nothing_outside_an_ends_lists_is_agreed() {
    const EXCHANGES: [&str; 4] = ["x25519mlkem768", "x25519", "secp256r1", "mlkem768"];
    let mut refusals = tokio::task::JoinSet::new();
    for word in EXCHANGES {
        let others = EXCHANGES.iter().filter(|other| **other != word).map(|other| exchange(other)).collect();
        let alone = endpoint_on("node-a", offering(), Arc::new(lists()), only(vec![exchange(word)], vec![suite("chacha20-poly1305")])).await;
        let rest = endpoint_on("node-b", offering(), Arc::new(lists()), only(others, vec![suite("chacha20-poly1305")])).await;
        refusals.spawn(async move {
            let dialing = alone.dial(key("node-b"), &at(&rest)).await.err();
            let accepting = rest.dial(key("node-a"), &at(&alone)).await.err();
            (word, dialing, accepting)
        });
    }
    while let Some(outcome) = refusals.join_next().await {
        let (word, dialing, accepting) = outcome.unwrap();
        for error in [dialing, accepting] {
            let refused = matches!(&error, Some(Error::Handshake { alert: Some(HANDSHAKE_FAILURE), by_peer: true, reason, .. }) if reason.contains("NoKxGroupsInCommon"));
            assert!(refused, "{word}: {error:?}");
        }
    }
    for (word, other) in [("chacha20-poly1305", "aes-256-gcm"), ("aes-256-gcm", "chacha20-poly1305")] {
        let outside = CountedSuite::of(word);
        let a = endpoint_on("node-a", offering(), Arc::new(lists()), only(vec![exchange("x25519")], vec![outside])).await;
        let b = endpoint_on("node-b", offering(), Arc::new(lists()), only(vec![exchange("x25519")], vec![suite(other)])).await;
        let _ = connect(&a, &b, "node-b").await;
        let _ = connect(&b, &a, "node-a").await;
        assert_eq!(outside.sealed(), 0, "{word}, outside the other end's lists, was agreed");
    }
}

/// The TLS alert an end sends for a handshake it cannot agree (RFC 8446 §6.2).
const HANDSHAKE_FAILURE: u8 = 40;

/// FR-002 (004 AD-05): the dialing end's order decides — a dialer ranking X25519 first gets it from
/// an end that ranks X25519MLKEM768 first, and a dialer ranking ChaCha20-Poly1305 first gets it from
/// an end that ranks AES-256-GCM first.
#[tokio::test(flavor = "multi_thread")]
async fn the_dialing_ends_order_decides() {
    let x25519 = CountedExchange::of("x25519");
    let a = endpoint_on("node-a", offering(), Arc::new(lists()), only(vec![x25519, exchange("x25519mlkem768")], vec![suite("chacha20-poly1305")])).await;
    let b = endpoint("node-b").await;
    let _ = connect(&a, &b, "node-b").await;
    assert_eq!(x25519.completed(), 1, "the accepting end agreed X25519, the dialer's first");

    let chacha = CountedSuite::of("chacha20-poly1305");
    let a = endpoint_on("node-a", offering(), Arc::new(lists()), only(vec![exchange("x25519mlkem768")], vec![chacha, suite("aes-256-gcm")])).await;
    let b = endpoint_on("node-b", offering(), Arc::new(lists()), only(vec![exchange("x25519mlkem768")], vec![suite("aes-256-gcm"), suite("chacha20-poly1305")])).await;
    let _ = connect(&a, &b, "node-b").await;
    assert!(chacha.sealed() >= 1, "the accepting end agreed ChaCha20-Poly1305, the dialer's first");
}

/// FR-002: two nodes of the tests' backend agree X25519MLKEM768, whichever end dials — X25519, ranked
/// second on both, is never completed.
#[tokio::test(flavor = "multi_thread")]
async fn two_nodes_of_one_order_agree_its_first() {
    let (on_a, on_b) = (CountedExchange::of("x25519"), CountedExchange::of("x25519"));
    let with = |second: &'static CountedExchange| only(vec![exchange("x25519mlkem768"), second], vec![suite("chacha20-poly1305"), suite("aes-256-gcm")]);
    let a = endpoint_on("node-a", offering(), Arc::new(lists()), with(on_a)).await;
    let b = endpoint_on("node-b", offering(), Arc::new(lists()), with(on_b)).await;
    let _ = connect(&a, &b, "node-b").await;
    let _ = connect(&b, &a, "node-a").await;
    assert_eq!(on_a.completed() + on_b.completed(), 0, "X25519 agreed between two ends ranking X25519MLKEM768 first");
}

/// FR-002 (004 AD-05): two peers that share no suite but AES-128-GCM, which every backend gives for
/// QUIC's Initial packets, agree it — whether a session may agree it too is the backend's choice.
#[tokio::test(flavor = "multi_thread")]
async fn peers_sharing_no_other_suite_agree_aes_128_gcm() {
    let (chacha, aes) = (CountedSuite::of("chacha20-poly1305"), CountedSuite::of("aes-128-gcm"));
    let a = endpoint_on("node-a", offering(), Arc::new(lists()), Tests::of(vec![exchange("x25519mlkem768")], vec![chacha, aes], Vec::new())).await;
    let b = endpoint_on("node-b", offering(), Arc::new(lists()), only(vec![exchange("x25519mlkem768")], vec![suite("aes-256-gcm")])).await;
    let (to_b, from_a) = connect(&a, &b, "node-b").await;
    assert_eq!(to_b.peer().public_key(), key("node-b"));
    let opened = aes.sealed();
    let mut stream = to_b.open(7).await.unwrap();
    stream.send(&[b"under AES-128-GCM"]).await.unwrap();
    stream.finish().unwrap();
    let (_, mut accepted) = from_a.accept().await.unwrap();
    assert_eq!(accepted.receive().await.unwrap().unwrap(), b"under AES-128-GCM");
    assert_eq!(chacha.sealed(), 0, "a suite the accepting end does not offer was agreed");
    assert!(aes.sealed() > opened, "the session's packets were sealed by another suite than AES-128-GCM");
}

/// FR-002, FR-037: QUIC's Initial packets are sealed by the backend's own AES-128-GCM, even when
/// the session agrees another suite.
#[tokio::test(flavor = "multi_thread")]
async fn the_initial_packets_are_sealed_by_the_backends_aes_128_gcm() {
    let (chacha, aes) = (CountedSuite::of("chacha20-poly1305"), CountedSuite::of("aes-128-gcm"));
    let a = endpoint_on("node-a", offering(), Arc::new(lists()), Tests::of(vec![exchange("x25519")], vec![chacha, aes], Vec::new())).await;
    let b = endpoint("node-b").await;
    let _ = connect(&a, &b, "node-b").await;
    assert!(chacha.sealed() >= 1, "ChaCha20-Poly1305, both ends' first, was not agreed");
    assert!(aes.sealed() >= 1, "the Initial packets were not sealed by the backend's AES-128-GCM");
}

/// FR-032, FR-037, FR-041: each endpoint runs on its own backend's objects alone — two endpoints of
/// one process on two backends, each with an X25519 and a ChaCha20-Poly1305 of its own under the same
/// numbers, each completing and sealing with its own, both ways, each exchange handed its own
/// endpoint's generator on both ends —, and carries the application's bytes.
#[tokio::test(flavor = "multi_thread")]
async fn each_endpoint_runs_on_its_own_backend() {
    let (kx_a, kx_b) = (CountedExchange::of("x25519"), CountedExchange::of("x25519"));
    let (suite_a, suite_b) = (CountedSuite::of("chacha20-poly1305"), CountedSuite::of("chacha20-poly1305"));
    let (on_a, on_b) = (only(vec![kx_a], vec![suite_a]), only(vec![kx_b], vec![suite_b]));
    let a = endpoint_on("node-a", offering(), Arc::new(lists()), on_a).await;
    let b = endpoint_on("node-b", offering(), Arc::new(lists()), on_b).await;
    let (to_b, from_a) = connect(&a, &b, "node-b").await;
    let mut stream = to_b.open(7).await.unwrap();
    stream.send(&[b"its own"]).await.unwrap();
    stream.finish().unwrap();
    let (_, mut accepted) = from_a.accept().await.unwrap();
    assert_eq!(accepted.receive().await.unwrap().unwrap(), b"its own");
    assert_eq!((kx_a.completed(), kx_b.completed()), (1, 1));
    assert!(kx_a.handed(on_a) && kx_b.handed(on_b), "an exchange was not handed its own endpoint's generator (FR-032)");
    assert!(suite_a.sealed() >= 1 && suite_b.sealed() >= 1);
    let _ = connect(&b, &a, "node-a").await;
    assert_eq!((kx_a.completed(), kx_b.completed()), (2, 2));
}

/// FR-037, FR-040: a backend that lacks a piece is refused before anything is built, saying what —
/// here no AES-128-GCM, then no key exchange —, and so is a relay declared under the Web PKI when the
/// backend gives no Web PKI check.
#[tokio::test(flavor = "multi_thread")]
async fn a_backend_that_lacks_a_piece_is_refused_at_bind() {
    let bind = |chosen: &'static Tests, options: Options| Endpoint::bind(options, credentials("node-a"), Arc::new(lists()), chosen, Box::new(Timeless::new(0)));
    let no_initial = Tests::of(vec![exchange("x25519")], vec![suite("chacha20-poly1305")], Vec::new());
    let error = bind(no_initial, options()).await.unwrap_err();
    assert!(matches!(error, Error::Backend(Lacking::NoInitial)), "{error}");
    assert!(error.to_string().contains("TLS_AES_128_GCM_SHA256"), "{error}");
    let no_exchange = Tests::of(Vec::new(), vec![suite("aes-128-gcm")], Vec::new());
    assert!(matches!(bind(no_exchange, options()).await, Err(Error::Backend(Lacking::NoKeyExchange))));
    let url = crate::relay::RelayUrl::parse("https://stock.example").unwrap();
    let stock = Options { relays: crate::relay::Relays { home: vec![crate::relay::Relay { url: url.clone(), check: crate::relay::Check::WebPki }], dial: None, measure: false }, ..options() };
    let bare = only(vec![exchange("x25519")], vec![suite("aes-128-gcm")]);
    assert!(matches!(bind(bare, stock.clone()).await, Err(Error::Unverifiable { url: refused }) if refused == url));
    bind(backend(), stock).await.expect("a backend with Web PKI checks takes a relay declared under it");
}

/// FR-006 (004 AD-05): with cygnus's settings, an endpoint keeps no ticket, so its second connection
/// can never start with early data — while the same two endpoints keeping tickets can, the accepting
/// end handing them out as the transport's release does.
#[tokio::test(flavor = "multi_thread")]
async fn no_session_is_resumed() {
    for resumes in [true, false] {
        let server = endpoint::raw(&options(), &credentials("node-b"), resumes).await;
        let client = endpoint::raw(&options(), &credentials("node-a"), resumes).await;
        let alpn = admit::alpn(b"cygnus", 1);
        let serving = server.clone();
        let task = tokio::spawn(async move {
            while let Some(incoming) = serving.accept().await {
                if let Ok(quic) = incoming.await {
                    if let Ok((mut send, mut recv)) = quic.accept_bi().await {
                        let data = recv.read_to_end(64).await.unwrap_or_default();
                        let _ = send.write_all(&data).await;
                        let _ = send.finish();
                    }
                    let _ = quic.closed().await;
                }
            }
        });
        let address = iroh::EndpointAddr::new(server.id()).with_ip_addr(server.bound_sockets()[0]);
        let quic = client.connect(address.clone(), &alpn).await.unwrap();
        let (mut send, mut recv) = quic.open_bi().await.unwrap();
        send.write_all(b"hello").await.unwrap();
        send.finish().unwrap();
        assert_eq!(recv.read_to_end(64).await.unwrap(), b"hello");
        quic.close(0u8.into(), b"");
        let connecting = client.connect_with_opts(address, &alpn, iroh::endpoint::ConnectOptions::new()).await.unwrap();
        assert_eq!(connecting.into_0rtt().is_ok(), resumes, "resumption {resumes}");
        task.abort();
        client.close().await;
        server.close().await;
    }
}

/// FR-025, SC-002, User Story 4 scenario 2: a key dialed with no locator fails at once — in under a
/// millisecond, the fastest of ten dials, so a busy scheduler cannot fail the test —, naming the key,
/// before it takes a place; that it sends nothing either is `tests/silence.rs`'s to prove.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_with_no_locator_fails_at_once() {
    let a = endpoint_with("node-a", options(), Arc::new(lists())).await;
    let mut fastest = Duration::MAX;
    for _ in 0..10 {
        let started = std::time::Instant::now();
        match a.dial(key("node-b"), &[]).await {
            Err(Error::NoLocator { key: named }) => assert_eq!(named, key("node-b")),
            other => panic!("{other:?}"),
        }
        fastest = fastest.min(started.elapsed());
    }
    assert!(fastest < Duration::from_millis(1), "{fastest:?}");
    assert_eq!(a.places_used(), 0);
}

/// The default policy of the tests for the test set's root: one rule of each `(direction, selector)`.
pub(super) fn access(rules: &[(Direction, &str)]) -> Access {
    let rules = rules.iter().map(|(direction, selector)| Rule::new(*direction, vec![selector.parse().expect("a selector")], None, Vec::new()).expect("a rule")).collect();
    Access::new(key("root"), Vec::new(), rules, Blacklist::default())
}

/// Spec 003 US1's three rules: the members of the root hold the network's links, open tunnels to the
/// node and are dialed by it.
fn three_rules() -> Access {
    let root = format!("root:{}", key("root"));
    access(&[(Direction::Control, &root), (Direction::In, &root), (Direction::Out, &root)])
}

/// Spec 003 US1, FR-007, FR-014; 004 FR-004, FR-009: under three rules, members of the root connect,
/// each knowing the other's network and group; a stranger asking for another network is refused with
/// code 1; a node with no rule for outgoing tunnels refuses the member it dials itself, with code 1;
/// with no rule at all, no one connects.
#[tokio::test(flavor = "multi_thread")]
async fn a_private_network_in_three_rules() {
    let b = endpoint_with("node-b", options(), Arc::new(three_rules())).await;
    let a = endpoint_with("node-a", options(), Arc::new(three_rules())).await;
    let (to_b, from_a) = connect(&a, &b, "node-b").await;
    assert_eq!((from_a.peer().network(), to_b.peer().network()), (key("root"), key("root")));
    assert_eq!((from_a.peer().group(), to_b.peer().group()), (Some(&group("staff")), Some(&group("lab"))));
    let stranger = endpoint_with("stranger", options(), Arc::new(access(&[(Direction::Out, "anyone")]))).await;
    assert_eq!(stranger.dial(key("node-b"), &at(&b)).await.unwrap_err().refusal(), Some(Refusal::Policy(NO_RULE)));
    let root = format!("root:{}", key("root"));
    let no_out = endpoint_with("node-c", options(), Arc::new(access(&[(Direction::In, &root)]))).await;
    let error = no_out.dial(key("node-b"), &at(&b)).await.unwrap_err();
    assert!(matches!(&error, Error::Barred { refused, .. } if refused.code() == NO_RULE), "{error}");
    let nobody = endpoint_with("direct", options(), Arc::new(access(&[]))).await;
    assert_eq!(a.dial(key("direct"), &at(&nobody)).await.unwrap_err().refusal(), Some(Refusal::Policy(NO_RULE)));
}

/// Spec 004 FR-052, spec 003 FR-019: a dial that names another network asks to be admitted there; a
/// peer that presents any other network is refused by the dialing end itself, before its policy is
/// asked, with code 1 and a reason that names the network asked for; the dial that names the peer's own
/// network goes on to the policy (how `Access` judges it: `access::tests`).
#[tokio::test(flavor = "multi_thread")]
async fn a_dial_naming_another_network_is_refused_before_the_policy() {
    let b = endpoint_with("node-b", options(), Arc::new(Judge::new(|_: &crate::admission::Candidate| Ok(None)))).await;
    let asked = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&asked);
    let judged = Judge::new(move |_: &crate::admission::Candidate| {
        counted.fetch_add(1, Ordering::SeqCst);
        Ok(None)
    });
    let a = endpoint_with("node-a", options(), Arc::new(judged)).await;
    let error = a.dial_with(key("node-b"), &at(&b), Dial::default().in_network(key("other-root"))).await.expect_err("node-b presents the root's network");
    assert!(matches!(&error, Error::Barred { refused, .. } if refused.code() == NO_RULE && refused.reason().contains(&key("other-root").to_string())), "{error}");
    assert_eq!(asked.load(Ordering::SeqCst), 0, "the policy is never asked");
    let locators = at(&b);
    let (dialed, accepted) = tokio::join!(a.dial_with(key("node-b"), &locators, Dial::default().in_network(key("root"))), b.accept());
    assert_eq!(dialed.expect("its own network, named").peer().network(), key("root"));
    assert_eq!(accepted.expect("accepted").peer().public_key(), key("node-a"));
    assert_eq!(asked.load(Ordering::SeqCst), 1, "the policy judged the dial it let through");
}

/// 64 connections to `accepting`, the node `name`: 32 from each of `first` and `second`.
async fn sixty_four(first: &Endpoint, second: &Endpoint, accepting: &Endpoint, name: &str) -> Vec<(Connection, Connection)> {
    let mut connections = Vec::with_capacity(64);
    for _ in 0..32 {
        connections.push(connect(first, accepting, name).await);
        connections.push(connect(second, accepting, name).await);
    }
    assert_eq!(accepting.places_used(), 64);
    connections
}

/// How long after `start` every accepted connection of `connections` has ended as revoked with `code`:
/// they end side by side, so waiting for each in turn ends with the last.
async fn all_revoked(connections: &[(Connection, Connection)], code: u16, start: std::time::Instant) -> Duration {
    for (_, accepted) in connections {
        let ended = accepted.closed().await;
        assert!(matches!(&ended, Ended::Revoked { refused } if refused.code() == code), "{ended:?}");
    }
    start.elapsed()
}

/// Spec 003 US2, FR-010, FR-012, SC-001: a revocation list naming an anchor's link closes, in under a
/// second, every one of 64 open connections from the two nodes it issued, as revoked; a new dial is
/// refused with code 2.
#[tokio::test(flavor = "multi_thread")]
async fn a_list_closes_connections_at_once() {
    let policy = three_rules();
    let node = endpoint_with("direct", options(), Arc::new(policy.clone())).await;
    let a = endpoint_with("node-a", options(), Arc::new(three_rules())).await;
    let b = endpoint_with("node-b", options(), Arc::new(three_rules())).await;
    let connections = sixty_four(&a, &b, &node, "direct").await;
    let start = std::time::Instant::now();
    policy.take_list(&list("revoke-anchor")).expect("the list is taken");
    let elapsed = all_revoked(&connections, REVOKED, start).await;
    assert!(elapsed < Duration::from_secs(1), "{elapsed:?}");
    // The places of the closed connections free as their handles go.
    drop(connections);
    let error = a.dial(key("direct"), &at(&node)).await.unwrap_err();
    assert_eq!(error.refusal(), Some(Refusal::Policy(REVOKED)), "{error}");
}

/// Spec 003 FR-012, SC-004: a change of rules closes, in under a second, every one of 64 open
/// connections it no longer allows, as refused by no rule.
#[tokio::test(flavor = "multi_thread")]
async fn a_change_of_rules_closes_connections_at_once() {
    let policy = three_rules();
    let node = endpoint_with("direct", options(), Arc::new(policy.clone())).await;
    let a = endpoint_with("node-a", options(), Arc::new(three_rules())).await;
    let b = endpoint_with("node-b", options(), Arc::new(three_rules())).await;
    let connections = sixty_four(&a, &b, &node, "direct").await;
    let start = std::time::Instant::now();
    policy.set_rules(Vec::new());
    let elapsed = all_revoked(&connections, NO_RULE, start).await;
    assert!(elapsed < Duration::from_secs(1), "{elapsed:?}");
}

/// The tests' options with the members' protocol served.
fn serving() -> Options {
    Options { members: true, ..options() }
}

/// A policy for the test set's root that admits anyone asking for it, for every use: the members' table
/// still asks every record's chain to reach the root.
pub(super) fn everyone() -> Access {
    access(&[(Direction::Control, "anyone"), (Direction::In, "anyone"), (Direction::Out, "anyone")])
}

/// `dialing` opens a connection of the members' protocol to `accepting`, the node `name`, and
/// `accepting` takes it.
async fn link(dialing: &Endpoint, accepting: &Endpoint, name: &str) -> (Connection, Connection) {
    let locators = at(accepting);
    let (dialed, accepted) = tokio::join!(dialing.dial_members(key(name), &locators), accepting.accept_members());
    (dialed.unwrap_or_else(|error| panic!("linking to {name}: {error}")), accepted.expect("an accepted members' connection"))
}

/// Sends `messages` on a new stream of `connection`, and ends it.
pub(super) async fn send_all(connection: &Connection, messages: &[Vec<u8>]) {
    let mut stream = connection.open(0).await.unwrap();
    let messages: Vec<&[u8]> = messages.iter().map(Vec::as_slice).collect();
    stream.send(&messages).await.unwrap();
    stream.finish().unwrap();
}

/// Every message of the next stream the peer of `connection` opens, to its end.
pub(super) async fn receive_all(connection: &Connection) -> Vec<Vec<u8>> {
    let (_, mut stream) = connection.accept().await.unwrap();
    let mut messages = Vec::new();
    while let Some(message) = stream.receive().await.unwrap() {
        messages.push(message);
    }
    messages
}

/// Spec 007 US1, US2, FR-001, FR-010, SC-003: eight members, on loopback, replicate their records
/// through a replication made for the test — each hands its own to the first over the members'
/// protocol, the first hands every record back —; then any of them finds another's whole key by its
/// address, and dials it by its key alone, in under a second. Before the records came, the same dial
/// had no locator.
#[tokio::test(flavor = "multi_thread")]
async fn members_find_and_dial_each_other_by_key_alone() {
    let names = ["node-a", "node-b", "node-c", "direct", "member-relay", "deep-leaf", "lists-1", "lists-2"];
    let mut nodes = Vec::new();
    for name in names {
        nodes.push(endpoint_with(name, serving(), Arc::new(everyone())).await);
    }
    let (hub, last) = (&nodes[0], &nodes[7]);
    assert!(matches!(last.dial(key("node-b"), &[]).await, Err(Error::NoLocator { .. })));
    let mut records = vec![hub.members().own().now().expect("signed at bind")];
    let mut links = Vec::new();
    for (node, name) in nodes.iter().zip(names).skip(1) {
        let (dialed, accepted) = link(node, hub, "node-a").await;
        assert_eq!(dialed.version(), 1);
        send_all(&dialed, &[node.members().own().now().expect("signed at bind")]).await;
        let record = receive_all(&accepted).await.remove(0);
        assert_eq!(hub.members().take(&record), Ok(Taken::Kept), "{name}");
        records.push(record);
        links.push((dialed, accepted));
    }
    let Some(Change::Whole { members, links: open }) = hub.members().watch().next().await else { panic!("the whole table first") };
    assert_eq!((members.len(), open.len()), (8, 7));
    for (node, (dialed, accepted)) in nodes.iter().skip(1).zip(&links) {
        send_all(accepted, &records).await;
        for record in receive_all(dialed).await {
            assert!(matches!(node.members().take(&record), Ok(Taken::Kept | Taken::Same)));
        }
    }
    let found = last.members().get(&key("node-b")).unwrap();
    assert_eq!(found.key(), key("node-b"));
    assert!(!found.locators().is_empty(), "the record names where node-b is reached");
    let accepting = &nodes[1];
    let start = std::time::Instant::now();
    let (dialed, accepted) = tokio::join!(last.dial(found.key(), &[]), accepting.accept());
    let elapsed = start.elapsed();
    assert_eq!(dialed.unwrap().peer().public_key(), key("node-b"));
    assert_eq!(accepted.unwrap().peer().public_key(), key("lists-2"));
    assert!(elapsed < Duration::from_secs(1), "SC-003: {elapsed:?}");
}

/// Spec 007 US5, FR-019: a revocation list handed to one of five members is offered on, carried over
/// the members' protocol by a replication made for the test, judged and taken by every other; each of
/// them closes its connection to the member it revokes as revoked, and drops that member's record.
#[tokio::test(flavor = "multi_thread")]
async fn a_list_reaches_every_member_and_closes_its_connections() {
    let names = ["direct", "node-a", "node-c", "member-relay"];
    let (mut nodes, mut policies) = (Vec::new(), Vec::new());
    for name in names {
        let policy = three_rules();
        nodes.push(endpoint_with(name, serving(), Arc::new(policy.clone())).await);
        policies.push(policy);
    }
    let revoked = endpoint_with("node-b", serving(), Arc::new(three_rules())).await;
    let record = revoked.members().own().now().expect("signed at bind");
    let mut tunnels = Vec::new();
    for node in &nodes {
        assert_eq!(node.members().take(&record), Ok(Taken::Kept));
        tunnels.push(connect(node, &revoked, "node-b").await);
    }
    let mut links = Vec::new();
    for (node, name) in nodes.iter().zip(names).skip(1) {
        links.push(link(&nodes[0], node, name).await);
    }
    let mut offered = policies[0].offered();
    policies[0].take_list(&list("revoke-node-b")).expect("taken");
    let list = offered.next().await.expect("offered on");
    for (dialed, _) in &links {
        send_all(dialed, std::slice::from_ref(&list)).await;
    }
    for ((_, accepted), policy) in links.iter().zip(&policies[1..]) {
        for list in receive_all(accepted).await {
            assert!(policy.judge_list(&list).is_ok());
            policy.take_list(&list).expect("taken");
        }
    }
    for ((to_b, _), node) in tunnels.iter().zip(&nodes) {
        let ended = tokio::time::timeout(Duration::from_secs(5), to_b.closed()).await.expect("closed");
        assert!(matches!(&ended, Ended::Revoked { refused } if refused.code() == REVOKED), "{ended:?}");
        assert!(node.members().get(&key("node-b")).is_err(), "the record is dropped");
    }
}

/// Spec 007 FR-001, FR-002, US6: the members' protocol is served only when the configuration turns it
/// on; under its own name, so that a node naming it otherwise shares none; admitted for `control`
/// alone; its connections never handed to the application, nor the application's to it; each told to
/// the table's subscription as it opens and ends.
#[tokio::test(flavor = "multi_thread")]
async fn the_members_protocol_stands_apart() {
    let off = endpoint_with("direct", options(), Arc::new(three_rules())).await;
    assert!(matches!(off.dial_members(key("node-b"), &[]).await, Err(Error::Unserved)));
    assert!(off.accept_members().await.is_none());
    let b = endpoint_with("node-b", serving(), Arc::new(three_rules())).await;
    let a = endpoint_with("node-a", serving(), Arc::new(three_rules())).await;
    let mut watch = b.members().watch();
    let _ = watch.next().await;
    let (dialed, accepted) = link(&a, &b, "node-b").await;
    assert_eq!((dialed.version(), accepted.peer().public_key()), (1, key("node-a")));
    assert!(tokio::time::timeout(Duration::from_millis(200), b.accept()).await.is_err(), "a members' connection is not the application's");
    assert_eq!(watch.next().await, Some(Change::Opened(key("node-a"))));
    let (_, _) = connect(&a, &b, "node-b").await;
    assert!(tokio::time::timeout(Duration::from_millis(200), b.accept_members()).await.is_err(), "an application's connection is not the members'");
    dialed.close(0);
    drop(accepted);
    let ended = tokio::time::timeout(Duration::from_secs(5), watch.next()).await.expect("told");
    assert_eq!(ended, Some(Change::Ended(key("node-a"))));
    // A node naming the protocol otherwise shares no protocol with it: the accepting end refuses in the
    // handshake, and the dialing end learns it by its alert or at its opening deadline (as for versions).
    let mut events = b.events();
    let named = endpoint_with("node-c", Options { members_alpn: b"mine-members".to_vec(), opening: Duration::from_secs(3), ..serving() }, Arc::new(three_rules())).await;
    let error = named.dial_members(key("node-b"), &at(&b)).await.unwrap_err();
    assert!(matches!(error, Error::Versions { .. } | Error::Timeout { .. }), "{error}");
    loop {
        match tokio::time::timeout(Duration::from_secs(5), events.next()).await.unwrap().unwrap() {
            Event::NotAdmitted { refusal, .. } => break assert_eq!(refusal, Some(Refusal::Protocol)),
            Event::Opened { .. } => panic!("a connection under another protocol's name opened"),
            _ => {}
        }
    }
    let root = format!("root:{}", key("root"));
    let no_control = endpoint_with("member-relay", serving(), Arc::new(access(&[(Direction::In, &root), (Direction::Out, &root)]))).await;
    let error = a.dial_members(key("member-relay"), &at(&no_control)).await.unwrap_err();
    assert_eq!(error.refusal(), Some(Refusal::Policy(NO_RULE)), "{error}");
    let error = no_control.dial_members(key("node-b"), &at(&b)).await.unwrap_err();
    assert!(matches!(&error, Error::Barred { refused, .. } if refused.code() == NO_RULE), "{error}");
    let (to_b, _) = connect(&no_control, &b, "node-b").await;
    assert_eq!(to_b.version(), 1);
}

/// Spec 004, FR-025: a dial by key alone reaches a peer the configuration names; a node told not to read
/// the members' table finds no locator in it, and fails at once.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_named_in_the_configuration_is_dialed_by_key_alone() {
    let b = endpoint_with("node-b", options(), Arc::new(three_rules())).await;
    let found = Found { records: true, peers: vec![Named { key: key("node-b"), locators: at(&b) }] };
    let a = endpoint_with("node-a", Options { found, ..options() }, Arc::new(three_rules())).await;
    let (dialed, accepted) = tokio::join!(a.dial(key("node-b"), &[]), b.accept());
    assert_eq!((dialed.unwrap().peer().public_key(), accepted.unwrap().peer().public_key()), (key("node-b"), key("node-a")));
    let blind = endpoint_with("node-c", Options { found: Found { records: false, peers: Vec::new() }, ..options() }, Arc::new(three_rules())).await;
    assert_eq!(blind.members().take(&b.members().own().now().expect("signed at bind")), Ok(Taken::Kept));
    assert!(matches!(blind.dial(key("node-b"), &[]).await, Err(Error::NoLocator { .. })));
}

/// A policy that judges as `inner` does, and counts the records it is asked to judge (spec 007,
/// FR-022).
struct Counting {
    /// The policy that judges.
    inner: Access,
    /// The records judged.
    records: AtomicUsize,
}

impl Admission for Counting {
    /// `inner`'s verdict, a record counted.
    fn admit(&self, candidate: &crate::admission::Candidate, on: crate::admission::OnVerdict) -> Result<(Option<crate::admission::GroupName>, crate::admission::Hold), Refused> {
        if matches!(candidate.path(), crate::admission::Path::Record) {
            self.records.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.admit(candidate, on)
    }
}

/// Spec 007 FR-022, US7: a table the application builds with no endpoint takes a member's record,
/// judged once; an endpoint bound with it holds the record with the policy asked nothing more, signs
/// the node's record and dials the member by key alone; a second endpoint is refused the table while
/// the first is open, and an endpoint of another network always; the first closed, another binds with
/// the table at once, holds the record, and signs the node's record at its own place.
#[tokio::test(flavor = "multi_thread")]
async fn a_table_built_before_its_endpoint() {
    let b = endpoint_with("node-b", options(), Arc::new(everyone())).await;
    let record = b.members().own().now().expect("signed at bind");
    let policy = Arc::new(Counting { inner: everyone(), records: AtomicUsize::new(0) });
    let members = crate::members::Members::new(key("root"), credentials("node-a"), Arc::clone(&policy) as Arc<dyn Admission>, Box::new(Timeless::new(0)), crate::members::MemoryStore::new());
    assert_eq!(members.take(&record), Ok(Taken::Kept));
    assert_eq!(policy.records.load(Ordering::SeqCst), 1, "judged as it is taken");
    assert_eq!(members.own().now(), None, "no record of the node's own with no endpoint");
    let first = Endpoint::bind_members(options(), backend(), members.clone()).await.expect("bound with the table");
    assert!(first.members().get(&key("node-b")).is_ok(), "the record held");
    let signed = first.members().own().now().expect("the node's record signed");
    let refused = Endpoint::bind_members(options(), backend(), members.clone()).await.expect_err("the table in use");
    assert!(matches!(refused, Error::TableInUse { network } if network == key("root")), "{refused}");
    let elsewhere = Options { network: Some(key("other-root")), ..options() };
    let refused = Endpoint::bind_members(elsewhere, backend(), members.clone()).await.expect_err("another network");
    assert!(matches!(refused, Error::OtherNetwork { table, asked } if table == key("root") && asked == key("other-root")), "{refused}");
    let (dialed, accepted) = tokio::join!(first.dial(key("node-b"), &[]), b.accept());
    assert_eq!((dialed.expect("dialed from the table").peer().public_key(), accepted.expect("accepted").peer().public_key()), (key("node-b"), key("node-a")));
    first.close().await;
    let second = Endpoint::bind_members(options(), backend(), members.clone()).await.expect("the table given back");
    assert!(second.members().get(&key("node-b")).is_ok(), "the record still held");
    assert_ne!(second.members().own().now(), Some(signed), "signed at the second endpoint's place");
    assert_eq!(policy.records.load(Ordering::SeqCst), 1, "no record judged a second time");
}

/// Spec 013 FR-017, US5 scenario 2: relays declared anew are refused whole — over their bounds, under
/// the Web PKI when the backend gives no check for it, or holding a relay another endpoint of the
/// node's key holds —, naming the relay, with the relays in use unchanged and every relay the refused
/// list took given back; and once the endpoint is closed.
#[tokio::test(flavor = "multi_thread")]
async fn relays_declared_anew_are_refused_whole() {
    let relay = |port: u16| crate::relay::Relay { url: crate::relay::RelayUrl::parse(&format!("https://127.0.0.25:{port}")).unwrap(), check: crate::relay::Check::Key(key("relay")) };
    let declared = |home: Vec<crate::relay::Relay>| Options { relays: crate::relay::Relays { home, dial: None, measure: false }, ..options() };
    let node = endpoint_with("node-c", declared(vec![relay(1)]), Arc::new(everyone())).await;
    let held = endpoint_with("node-c", declared(vec![relay(2)]), Arc::new(everyone())).await;
    let before = node.relays();
    let twice = crate::relay::Relays { home: vec![relay(3), relay(3)], dial: None, measure: false };
    assert!(matches!(node.set_relays(twice).await, Err(Error::Relay(crate::relay::Error::Declare { list: "relays.home", .. }))));
    let shared = crate::relay::Relays { home: vec![relay(4), relay(2)], dial: None, measure: false };
    let refused = node.set_relays(shared).await.expect_err("a relay the other endpoint of the key holds");
    assert!(matches!(&refused, Error::Relay(crate::relay::Error::Shared { url, key: holder }) if *url == relay(2).url && *holder == key("node-c")), "{refused}");
    assert_eq!(node.relays(), before, "the relays in use unchanged");
    drop(endpoint_with("node-c", declared(vec![relay(4)]), Arc::new(everyone())).await);
    let bare = endpoint_on("node-a", options(), Arc::new(everyone()), only(vec![exchange("x25519")], vec![suite("aes-128-gcm")])).await;
    let stock = crate::relay::Relay { url: crate::relay::RelayUrl::parse("https://stock.example").unwrap(), check: crate::relay::Check::WebPki };
    let unverifiable = crate::relay::Relays { home: vec![stock.clone()], dial: None, measure: false };
    assert!(matches!(bare.set_relays(unverifiable).await, Err(Error::Unverifiable { url }) if url == stock.url));
    held.close().await;
    assert!(matches!(held.set_relays(crate::relay::Relays::default()).await, Err(Error::Closed)));
}

/// Spec 004 FR-048, US9 scenario 3: a round trip handed to a dial is taken within 1 ms and 333 ms; a
/// dial that hands none starts from the transport's own.
#[test]
fn a_dial_starts_from_a_round_trip_within_its_bounds() {
    assert_eq!(Dial::default().initial_rtt(), None);
    assert_eq!(Dial::with_rtt(Duration::ZERO).initial_rtt(), Some(Dial::SHORTEST));
    assert_eq!(Dial::with_rtt(Duration::from_micros(200)).initial_rtt(), Some(Duration::from_millis(1)));
    assert_eq!(Dial::with_rtt(Duration::from_millis(12)).initial_rtt(), Some(Duration::from_millis(12)));
    assert_eq!(Dial::with_rtt(Duration::from_secs(5)).initial_rtt(), Some(Duration::from_millis(333)));
    assert_eq!(Dial::with_rtt(Dial::LONGEST).initial_rtt(), Some(Dial::LONGEST));
}

/// Spec 004 FR-048, US9 scenario 1: a dial from a round trip opens on the application's protocol and on
/// the members', each connection carrying a message; the first tells the smoothed round trip of its
/// path, which the second dial starts from.
#[tokio::test(flavor = "multi_thread")]
async fn a_dial_from_a_round_trip_opens_on_either_protocol() {
    let a = endpoint_with("node-a", serving(), Arc::new(everyone())).await;
    let b = endpoint_with("node-b", serving(), Arc::new(everyone())).await;
    let locators = at(&b);
    let (dialed, accepted) = tokio::join!(a.dial_with(key("node-b"), &locators, Dial::with_rtt(Duration::from_millis(5))), b.accept());
    let (dialed, accepted) = (dialed.expect("dialed from a round trip"), accepted.expect("accepted"));
    send_all(&dialed, &[b"measured".to_vec()]).await;
    assert_eq!(receive_all(&accepted).await, vec![b"measured".to_vec()]);
    let rtt = dialed.rtt().expect("a path in use");
    assert!(rtt < Dial::LONGEST, "measured on loopback: {rtt:?}");
    println!("a dial from a round trip: {rtt:?} measured on loopback, handed to the next dial");
    let (linked, taken) = tokio::join!(a.dial_members_with(key("node-b"), &locators, Dial::with_rtt(rtt)), b.accept_members());
    let (linked, taken) = (linked.expect("a members' connection dialed from a round trip"), taken.expect("accepted"));
    send_all(&linked, &[b"linked".to_vec()]).await;
    assert_eq!(receive_all(&taken).await, vec![b"linked".to_vec()]);
}

/// A hop on loopback to `to`, and the task that carries through it: what the hop is sent is dropped for
/// `quiet` after its first packet, then carried to `to`; what `to` answers goes back to the last sender.
async fn lossy(to: SocketAddr, quiet: Duration) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let outer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("the hop's outer socket");
    let inner = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("the hop's inner socket");
    inner.connect(to).await.expect("the hop's way on");
    let hop = outer.local_addr().expect("the hop's address");
    let carrying = tokio::spawn(async move {
        let (mut sender, mut first) = (None, None::<std::time::Instant>);
        let (mut up, mut down) = (vec![0u8; 65_536], vec![0u8; 65_536]);
        loop {
            tokio::select! {
                Ok((length, from)) = outer.recv_from(&mut up) => {
                    sender = Some(from);
                    if first.get_or_insert_with(std::time::Instant::now).elapsed() >= quiet {
                        let _ = inner.send(&up[..length]).await;
                    }
                }
                Ok(length) = inner.recv(&mut down) => {
                    if let Some(sender) = sender {
                        let _ = outer.send_to(&down[..length], sender).await;
                    }
                }
            }
        }
    });
    (hop, carrying)
}

/// Spec 004 FR-048, US9 scenario 2, SC-011: every packet the dialing end sends in the first 50 ms of a
/// dial lost, a dial from a round trip of 10 ms sends again within about 100 ms and opens in under
/// 500 ms; one from none sends again only after about a second. Timed: it runs alone.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "timed: it runs alone, after the parallel run"]
async fn a_dial_from_a_round_trip_recovers_a_lost_opening_sooner() {
    let b = endpoint_with("node-b", options(), Arc::new(everyone())).await;
    let mut took = Vec::new();
    for (name, dial) in [("node-a", Dial::with_rtt(Duration::from_millis(10))), ("node-c", Dial::default())] {
        let a = endpoint_with(name, options(), Arc::new(everyone())).await;
        let (hop, carrying) = lossy(at(&b)[0], Duration::from_millis(50)).await;
        let start = std::time::Instant::now();
        let through = [hop];
        let (dialed, accepted) = tokio::join!(a.dial_with(key("node-b"), &through, dial), b.accept());
        took.push(start.elapsed());
        let (dialed, accepted) = (dialed.unwrap_or_else(|error| panic!("{name} dialing through the hop: {error}")), accepted.expect("accepted"));
        send_all(&dialed, &[name.as_bytes().to_vec()]).await;
        assert_eq!(receive_all(&accepted).await, vec![name.as_bytes().to_vec()]);
        carrying.abort();
    }
    println!("the first 50 ms lost: opened {:?} after a dial from 10 ms, {:?} after one from none", took[0], took[1]);
    assert!(took[0] < Duration::from_millis(500), "from 10 ms: {:?}", took[0]);
    assert!(took[1] >= Duration::from_millis(900), "from none: {:?}", took[1]);
}

/// How many "destination unreachable" the kernel sent over IPv4, from its counters.
fn unreachables_sent() -> u64 {
    let counters = std::fs::read_to_string("/proc/net/snmp").expect("the kernel's counters");
    let mut icmp = counters.lines().filter(|line| line.starts_with("Icmp:"));
    let (names, values) = (icmp.next().expect("the names"), icmp.next().expect("the values"));
    let column = names.split_whitespace().position(|name| name == "OutDestUnreachs").expect("the column");
    values.split_whitespace().nth(column).and_then(|value| value.parse().ok()).expect("a count")
}

/// Spec 004 FR-049, US9 scenario 4, SC-012: a peer gone with no close — on a runtime of one thread, which
/// runs nothing once its `block_on` returns, dropped, then its endpoint and connection dropped where no
/// runtime runs, so nothing is left to send a close — has its kernel answer the
/// connection's heartbeats with "port unreachable"; the connection ends only by its silence, no sooner
/// than the idle time — and within a heartbeat after it, since the idle timer starts again when the
/// first heartbeat goes out after the last packet received (RFC 9000 §10.1).
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_gone_ends_by_silence_whatever_its_kernel_answers() {
    let idle = Duration::from_secs(7);
    let timed = Options { idle, ..options() };
    let a = endpoint_with("node-a", timed.clone(), Arc::new(everyone())).await;
    let (reached, locators) = tokio::sync::oneshot::channel();
    let (went, gone) = tokio::sync::oneshot::channel();
    let peer = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("the peer's runtime");
        let held = runtime.block_on(async {
            let b = endpoint_with("node-b", timed, Arc::new(everyone())).await;
            reached.send(at(&b)).expect("the test waits");
            let accepted = b.accept().await.expect("accepted");
            assert_eq!(receive_all(&accepted).await, vec![b"before".to_vec()]);
            (b, accepted)
        });
        drop(runtime);
        drop(held);
        went.send(std::time::Instant::now()).expect("the test waits");
    });
    let locators = locators.await.expect("the peer's locators");
    let before = unreachables_sent();
    let dialed = a.dial(key("node-b"), &locators).await.expect("dialed");
    send_all(&dialed, &[b"before".to_vec()]).await;
    let gone = gone.await.expect("the peer gone");
    let ended = tokio::time::timeout(idle * 3, dialed.closed()).await.expect("ended within three times the idle time");
    let (since, after) = (gone.elapsed(), unreachables_sent());
    println!("a peer gone: {ended:?} {since:?} after, the idle time being {idle:?}; the kernel sent {} unreachables meanwhile", after - before);
    assert_eq!(ended, Ended::Silent);
    assert!(since >= idle - Duration::from_secs(1), "ended {since:?} after the peer went, the idle time being {idle:?}");
    assert!(after > before, "the kernel answered the heartbeats with port unreachable");
    peer.join().expect("the peer's thread");
}

/// Spec 004 FR-050, US10 scenarios 1 and 2, SC-013: the stable profile's bytes of a connection as the
/// endpoint writes and reads them — the protocol's name and version in the ALPN, the admission message
/// of the member's chain, the verdict, every close code of the endpoint's own —, each equal to its
/// published vector and read back as what it says.
#[test]
fn the_stable_profile_bytes_of_a_connection_are_as_published() {
    use crate::members::MEMBERS_VERSION;
    use crate::vectors::{file, key, vector};
    let defaults = Options::default();
    let refusal = |bytes: &[u8]| Refusal::of_code(u64::from_be_bytes(bytes.try_into().expect("a code in 8 bytes")));
    let own = |refused: Refusal| refused.code().expect("a code of the endpoint's own").to_be_bytes().to_vec();
    for (name, bytes) in file("transport") {
        let made = match name.as_str() {
            "alpn-cygnus-1" | "alpn-cygnus-65535" | "alpn-members-1" => {
                let (protocol, version) = match name.as_str() {
                    "alpn-cygnus-1" => (&defaults.alpn, 1),
                    "alpn-cygnus-65535" => (&defaults.alpn, u16::MAX),
                    _ => (&defaults.members_alpn, MEMBERS_VERSION),
                };
                assert_eq!(admit::version_of(protocol, &bytes, &[version]), Some(version), "{name} read back");
                admit::alpn(protocol, version)
            }
            "admission" => {
                let chain = Chain::from_bytes(&vector("chain-member")).expect("the member's chain");
                assert_eq!(admit::presented(&bytes).expect("read back"), admit::Presented { network: key("root"), chain: chain.clone() }, "{name} read back");
                admit::message(&key("root"), &chain)
            }
            "verdict" => [admit::ADMITTED].to_vec(),
            "close-normal" => u64::from(DONE).to_be_bytes().to_vec(),
            "close-too-long" => TOO_LONG.to_be_bytes().to_vec(),
            "close-leaf-not-proven" | "close-garbled" | "close-late" | "close-revoked" | "close-policy-0" | "close-policy-65535" => {
                let refused = match name.as_str() {
                    "close-leaf-not-proven" => Refusal::LeafNotProven,
                    "close-garbled" => Refusal::Garbled,
                    "close-late" => Refusal::Late,
                    "close-revoked" => Refusal::Revoked,
                    "close-policy-0" => Refusal::Policy(0),
                    _ => Refusal::Policy(u16::MAX),
                };
                assert_eq!(refusal(&bytes), Some(refused), "{name} read back");
                own(refused)
            }
            // Checked over a connection, as the other end reads it: a_stream_carries_the_stable_framing.
            "stream" => continue,
            _ => panic!("a vector of transport.hex no test knows: {name}"),
        };
        assert_eq!(made, bytes, "{name}");
    }
    assert_eq!((refusal(&vector("close-normal")), refusal(&vector("close-too-long"))), (None, None), "neither a refusal");
}

/// Spec 013 FR-023, FR-025: the code a member that takes introductions closes an uninvited key's
/// connection with is the profile's vector `close-not-introduced`, and reads back as that refusal.
#[test]
fn an_uninvited_key_is_closed_with_its_own_code() {
    let published = crate::vectors::vector("close-not-introduced");
    assert_eq!(Refusal::NotIntroduced.code().map(u64::to_be_bytes).map(|code| code.to_vec()), Some(published.clone()));
    assert_eq!(Refusal::of_code(u64::from_be_bytes(published.try_into().expect("a code in 8 bytes"))), Some(Refusal::NotIntroduced));
}

/// Spec 004 FR-050, US10 scenario 3: a stream opened with the tag 7, carrying the message "cygnus", the
/// empty message and then the bytes "raw", reaches the other end as the profile's vector `stream` —
/// the tag the accept gives, then every byte as it came.
#[tokio::test(flavor = "multi_thread")]
async fn a_stream_carries_the_stable_framing() {
    let published = crate::vectors::vector("stream");
    let b = endpoint_with("node-b", options(), Arc::new(everyone())).await;
    let a = endpoint_with("node-a", options(), Arc::new(everyone())).await;
    let (to_b, from_a) = connect(&a, &b, "node-b").await;
    let mut sending = to_b.open_one_way(published[0]).await.expect("a stream opened");
    sending.send(&[b"cygnus", b""]).await.expect("two messages sent");
    sending.write(b"raw").await.expect("bytes written");
    sending.finish().expect("the stream finished");
    let (tag, mut receiving) = from_a.accept_one_way().await.expect("a stream accepted");
    let (mut came, mut room) = ([tag].to_vec(), [0u8; 64]);
    while let Some(count) = receiving.read(&mut room).await.expect("read") {
        came.extend_from_slice(&room[..count]);
    }
    assert_eq!(came, published);
}

/// The datagrams a hop carried, each way, and those whose first byte had the fixed bit clear.
#[derive(Debug, Default)]
struct Carried {
    /// From the dialing end.
    up: AtomicUsize,
    /// To the dialing end.
    down: AtomicUsize,
    /// Either way, with the fixed bit (0x40 of the first byte) clear.
    clear: AtomicUsize,
}

impl Carried {
    /// `datagram` counted on `way`, and among the clear ones when its fixed bit is.
    fn count(&self, way: &AtomicUsize, datagram: &[u8]) {
        way.fetch_add(1, Ordering::Relaxed);
        if datagram.first().is_none_or(|first| first & 0x40 == 0) {
            self.clear.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// A hop from an IPv4 socket, where the dialing end sends, to an IPv6 one that reaches `to`: the one
/// path an end bound to IPv4 alone and one bound to IPv6 alone share (research R6 of feature 041). It
/// counts what it carries.
async fn bridge(to: SocketAddr) -> (SocketAddr, Arc<Carried>, tokio::task::JoinHandle<()>) {
    let outer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("the hop's IPv4 socket");
    let inner = tokio::net::UdpSocket::bind("[::1]:0").await.expect("the hop's IPv6 socket");
    inner.connect(to).await.expect("the hop's way on");
    let (hop, carried) = (outer.local_addr().expect("the hop's address"), Arc::new(Carried::default()));
    let counting = carried.clone();
    let carrying = tokio::spawn(async move {
        let (mut sender, mut up, mut down) = (None, vec![0u8; 65_536], vec![0u8; 65_536]);
        loop {
            tokio::select! {
                Ok((length, from)) = outer.recv_from(&mut up) => {
                    sender = Some(from);
                    counting.count(&counting.up, &up[..length]);
                    let _ = inner.send(&up[..length]).await;
                }
                Ok(length) = inner.recv(&mut down) => {
                    if let Some(sender) = sender {
                        counting.count(&counting.down, &down[..length]);
                        let _ = outer.send_to(&down[..length], sender).await;
                    }
                }
            }
        }
    });
    (hop, carried, carrying)
}

/// `bytes` bytes written on a stream of one way `from` opens, then finished.
async fn poured(from: &Connection, bytes: usize) -> Result<(), Error> {
    let (mut sending, block) = (from.open_one_way(1).await?, [0x5a_u8; 16 * 1024]);
    for _ in 0..bytes / block.len() {
        sending.write(&block).await?;
    }
    sending.finish()
}

/// How many bytes came on the first stream of one way `to` accepts, read to its end.
async fn drained(to: &Connection) -> Result<usize, Error> {
    let (_, mut receiving) = to.accept_one_way().await?;
    let (mut came, mut room) = (0, vec![0u8; 64 * 1024]);
    while let Some(count) = receiving.read(&mut room).await? {
        came += count;
    }
    Ok(came)
}

/// Spec 004 FR-051, US10 scenario 4, SC-013: a connection between an end bound to IPv4 alone and one
/// bound to IPv6 alone, carried by a hop that reads every datagram, 2 MiB each way: every datagram, over
/// 1 000 each way, has its fixed bit set — neither end announced the grease, which would have had the
/// other clear it on about half its packets (research R5 of feature 041).
#[tokio::test(flavor = "multi_thread")]
async fn every_packet_keeps_the_fixed_bit() {
    const BYTES: usize = 2 * 1024 * 1024;
    let b = endpoint_with("node-b", Options { listen: "[::1]:0".parse().expect("an address"), ..options() }, Arc::new(everyone())).await;
    let a = endpoint_with("node-a", options(), Arc::new(everyone())).await;
    let (hop, carried, carrying) = bridge(at(&b)[0]).await;
    let through = [hop];
    let (dialed, accepted) = tokio::join!(a.dial(key("node-b"), &through), b.accept());
    let (dialed, accepted) = (dialed.expect("dialed through the hop"), accepted.expect("accepted"));
    let (up, down, to_b, to_a) = tokio::join!(poured(&dialed, BYTES), poured(&accepted, BYTES), drained(&accepted), drained(&dialed));
    up.expect("poured up");
    down.expect("poured down");
    assert_eq!((to_b.expect("drained at b"), to_a.expect("drained at a")), (BYTES, BYTES), "every byte came");
    let (up, down, clear) = (carried.up.load(Ordering::Relaxed), carried.down.load(Ordering::Relaxed), carried.clear.load(Ordering::Relaxed));
    carrying.abort();
    println!("the fixed bit: {up} datagrams up, {down} down, {clear} with it clear");
    assert!(up >= 1000 && down >= 1000, "{up} datagrams up and {down} down: fewer than 1 000 a way");
    assert_eq!(clear, 0, "datagrams with the fixed bit clear");
}
