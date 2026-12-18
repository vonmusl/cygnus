//! The socket suite of the transport: real endpoints on loopback, with the throwaway keys and chains
//! `scripts/chain.sh testset` makes (spec 004). They run in the test container, with no route out.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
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
use crate::random::SharedRandom;
use crate::tls::tests::{counting, credentials, identity, ByHandChaCha, ByHandX25519};
use crate::tls::{CipherSuite, KeyExchange, Profile};

/// The options of the tests: loopback, the rest the defaults.
fn options() -> Options {
    Options { listen: "127.0.0.1:0".parse().unwrap(), ..Options::default() }
}

/// The lists of the tests: the nodes under the root, to depth 2, as the group `regular`.
fn lists() -> Lists {
    Lists::new(Whitelist::new(vec![Group::new(key("root"), 2, group("regular"))]), Blacklist::default())
}

/// The endpoint of the throwaway node `name`, with `options`, admitting by `policy`.
async fn endpoint_with(name: &str, options: Options, policy: Arc<dyn Admission>) -> Endpoint {
    let random: SharedRandom = counting();
    Endpoint::bind(options, credentials(name), policy, random, Box::new(Timeless::new(0))).await.unwrap_or_else(|error| panic!("binding {name}: {error}"))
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
/// proven key, identifier, group, and address and subnet under its own prefix — the default on one end,
/// `02` on the other — under the default profile.
#[tokio::test(flavor = "multi_thread")]
async fn two_endpoints_connect_both_ways() {
    let yggdrasil = Prefix::new(0x02).unwrap();
    let a = endpoint("node-a").await;
    let b = endpoint_with("node-b", Options { prefix: yggdrasil, ..options() }, Arc::new(lists())).await;
    let (to_b, from_a) = connect(&a, &b, "node-b").await;
    assert_eq!(to_b.peer().public_key(), key("node-b"));
    assert_eq!(to_b.peer().address(), key("node-b").id().address(Prefix::DEFAULT));
    assert_eq!(to_b.peer().subnet(), key("node-b").id().subnet().network(Prefix::DEFAULT));
    assert_eq!(from_a.peer().id(), key("node-a").id());
    assert_eq!(from_a.peer().address(), key("node-a").id().address(yggdrasil));
    assert_eq!(from_a.peer().subnet(), key("node-a").id().subnet().network(yggdrasil));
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
    assert!(matches!(error, Error::WrongPeer { asked, .. } if asked == key("node-c").id()), "{error}");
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
    let random: SharedRandom = counting();
    let a = Endpoint::bind(options(), forged, Arc::new(lists()), random, Box::new(Timeless::new(0))).await.unwrap();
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
    assert_eq!(a.dial(key("node-c"), &at(&c)).await.unwrap_err().refusal(), Some(Refusal::Policy(42)));
    let refused = loop {
        match tokio::time::timeout(Duration::from_secs(5), events.next()).await.unwrap().unwrap() {
            Event::NotAdmitted { refusal, .. } => break refusal,
            Event::Opened { .. } => panic!("node-a was admitted"),
            _ => {}
        }
    };
    assert_eq!(refused, Some(Refusal::Policy(42)));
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

/// FR-012: datagrams arrive whole; one over the connection's maximum is refused, naming it.
#[tokio::test(flavor = "multi_thread")]
async fn datagrams_go_whole_or_not_at_all() {
    let (a, b) = (endpoint("node-a").await, endpoint("node-b").await);
    let (to_b, from_a) = connect(&a, &b, "node-b").await;
    let max = to_b.max_datagram_size().expect("datagrams are on");
    assert!(max >= 1000, "{max}");
    to_b.send_datagram(&[5u8; 1000]).unwrap();
    assert_eq!(from_a.read_datagram().await.unwrap(), vec![5u8; 1000]);
    // Far over any path's maximum: the maximum grows as the path's MTU is found.
    let error = to_b.send_datagram(&vec![0u8; 65_536]).unwrap_err();
    assert!(matches!(error, Error::DatagramTooLarge { len: 65_536, max: named, .. } if named >= max), "{error}");
}

/// FR-013: a dial over the connection cap is refused before its handshake, and published.
#[tokio::test(flavor = "multi_thread")]
async fn a_dial_over_the_cap_is_refused() {
    let b = endpoint_with("node-b", Options { connections: 1, ..options() }, Arc::new(lists())).await;
    let mut events = b.events();
    let (a, c) = (endpoint("node-a").await, endpoint("node-c").await);
    let (_held, _accepted) = connect(&a, &b, "node-b").await;
    assert_eq!(b.places_used(), 1);
    assert!(c.dial(key("node-b"), &at(&b)).await.is_err());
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

/// FR-014, 003 FR-003: a connection whose peer the lists block, once open, ends as revoked; a close
/// with a code reaches the other end with it.
#[tokio::test(flavor = "multi_thread")]
async fn connections_end_as_they_should() {
    let lists_b = lists();
    let b = endpoint_with("node-b", options(), Arc::new(lists_b.clone())).await;
    let a = endpoint("node-a").await;
    let (to_b, from_a) = connect(&a, &b, "node-b").await;
    lists_b.set_black(Blacklist::new([key("node-a")], []));
    assert!(matches!(from_a.closed().await, Ended::Revoked { .. }));
    let _ = to_b.closed().await;
    lists_b.set_black(Blacklist::default());
    let (to_b, from_a) = connect(&a, &b, "node-b").await;
    to_b.close(77);
    assert_eq!(from_a.closed().await, Ended::Closed { code: 77, by_peer: true });
}

/// FR-018: what the handshake draws comes from the instance's generator.
#[tokio::test(flavor = "multi_thread")]
async fn the_handshake_draws_from_the_instances_generator() {
    let generator = counting();
    let random: SharedRandom = generator.clone();
    let a = Endpoint::bind(options(), credentials("node-a"), Arc::new(lists()), random, Box::new(Timeless::new(0))).await.unwrap();
    let b = endpoint("node-b").await;
    let before = generator.0.load(Ordering::SeqCst);
    let _ = connect(&a, &b, "node-b").await;
    assert!(generator.0.load(Ordering::SeqCst) > before);
}

/// The tests' options, TLS offering `peers` between peers, and an opening short enough that a dial
/// that cannot succeed ends soon.
fn offering(peers: Profile) -> Options {
    Options { peers, opening: Duration::from_secs(3), ..options() }
}

/// A profile of one key exchange and one suite, then AES-128-GCM, which every list holds for QUIC's
/// Initial packets (004 AD-05).
fn only(kx: KeyExchange, suite: CipherSuite) -> Profile {
    let mut cipher_suites = vec![suite];
    if cipher_suites[0] != CipherSuite::Aes128Gcm {
        cipher_suites.push(CipherSuite::Aes128Gcm);
    }
    Profile { key_exchanges: vec![kx], cipher_suites }
}

/// FR-002, FR-031: two endpoints connect under every built-in key exchange — cygnus's sntrup761 hybrid
/// among them — and under every built-in suite, each the only key exchange both ends offer, or the
/// suite both rank first.
#[tokio::test(flavor = "multi_thread")]
async fn every_built_in_key_exchange_and_suite_connects() {
    let words = ["x25519-mlkem768", "secp256r1-mlkem768", "mlkem768", "mlkem1024", "x25519", "secp256r1", "secp384r1", "sntrup761-x25519"];
    let mut profiles: Vec<Profile> = words.iter().map(|word| only(KeyExchange::from_word(word).unwrap(), CipherSuite::ChaCha20Poly1305)).collect();
    profiles.extend(["chacha20-poly1305", "aes-256-gcm", "aes-128-gcm"].iter().map(|word| only(KeyExchange::X25519MlKem768, CipherSuite::from_word(word).unwrap())));
    for profile in profiles {
        let a = endpoint_with("node-a", offering(profile.clone()), Arc::new(lists())).await;
        let b = endpoint_with("node-b", offering(profile.clone()), Arc::new(lists())).await;
        let (to_b, _) = tokio::time::timeout(Duration::from_secs(10), connect(&a, &b, "node-b")).await.unwrap_or_else(|_| panic!("{profile:?}"));
        assert_eq!(to_b.peer().public_key(), key("node-b"), "{profile:?}");
    }
}

/// FR-002: peers that share no key exchange do not connect. The accepting end refuses in the
/// handshake; the dialing end learns it by the alert when its first message fits one packet — as with
/// X25519 alone —, and otherwise — the transport not passing the alert on when that message spans two
/// packets, as X25519MLKEM768's share makes it — at its opening deadline.
#[tokio::test(flavor = "multi_thread")]
async fn peers_with_no_key_exchange_in_common_are_refused() {
    let cases = [
        (only(KeyExchange::X25519, CipherSuite::ChaCha20Poly1305), only(KeyExchange::Secp256r1, CipherSuite::ChaCha20Poly1305), true),
        (only(KeyExchange::X25519MlKem768, CipherSuite::ChaCha20Poly1305), only(KeyExchange::Secp256r1, CipherSuite::ChaCha20Poly1305), false),
    ];
    for (case, (dialing, accepting, one_packet)) in cases.into_iter().enumerate() {
        let a = endpoint_with("node-a", offering(dialing), Arc::new(lists())).await;
        let b = endpoint_with("node-b", offering(accepting), Arc::new(lists())).await;
        let error = a.dial(key("node-b"), &at(&b)).await.unwrap_err();
        if one_packet {
            assert!(matches!(error, Error::Handshake { .. }), "case {case}: {error}");
        } else {
            assert!(matches!(error, Error::Handshake { .. } | Error::Timeout { .. }), "case {case}: {error}");
        }
    }
}

/// FR-002 (004 AD-05): the dialing end's order decides — a dialer ranking X25519 first gets it from
/// an end that ranks X25519MLKEM768 first, and a dialer ranking ChaCha20-Poly1305 first gets it from
/// an end that ranks AES-256-GCM first.
#[tokio::test(flavor = "multi_thread")]
async fn the_dialing_ends_order_decides() {
    let by_hand = Arc::new(ByHandX25519::default());
    let dialing = Profile { key_exchanges: vec![KeyExchange::Custom(by_hand.clone()), KeyExchange::X25519MlKem768], ..Profile::peers() };
    let a = endpoint_with("node-a", offering(dialing), Arc::new(lists())).await;
    let b = endpoint_with("node-b", offering(Profile::peers()), Arc::new(lists())).await;
    let _ = connect(&a, &b, "node-b").await;
    assert_eq!(by_hand.completed.load(Ordering::SeqCst), 1, "the accepting end agreed X25519, the dialer's first");

    let chacha = Arc::new(ByHandChaCha::default());
    let dialing = Profile { key_exchanges: vec![KeyExchange::X25519MlKem768], cipher_suites: vec![CipherSuite::Custom(chacha.clone()), CipherSuite::Aes256Gcm, CipherSuite::Aes128Gcm] };
    let accepting = Profile { key_exchanges: vec![KeyExchange::X25519MlKem768], cipher_suites: vec![CipherSuite::Aes256Gcm, CipherSuite::ChaCha20Poly1305, CipherSuite::Aes128Gcm] };
    let a = endpoint_with("node-a", offering(dialing), Arc::new(lists())).await;
    let b = endpoint_with("node-b", offering(accepting), Arc::new(lists())).await;
    let _ = connect(&a, &b, "node-b").await;
    assert!(chacha.sealed.load(Ordering::SeqCst) >= 1, "the accepting end agreed ChaCha20-Poly1305, the dialer's first");
}

/// FR-002 (constitution, Principle III): two nodes of the default profile agree X25519MLKEM768,
/// whichever end dials — X25519, ranked second on both, here by hand, is never completed.
#[tokio::test(flavor = "multi_thread")]
async fn two_nodes_of_the_default_agree_the_post_quantum_hybrid() {
    let (on_a, on_b) = (Arc::new(ByHandX25519::default()), Arc::new(ByHandX25519::default()));
    let default_with = |second: &Arc<ByHandX25519>| Profile { key_exchanges: vec![KeyExchange::X25519MlKem768, KeyExchange::Custom(second.clone())], ..Profile::peers() };
    let a = endpoint_with("node-a", offering(default_with(&on_a)), Arc::new(lists())).await;
    let b = endpoint_with("node-b", offering(default_with(&on_b)), Arc::new(lists())).await;
    let _ = connect(&a, &b, "node-b").await;
    let _ = connect(&b, &a, "node-a").await;
    assert_eq!(on_a.completed.load(Ordering::SeqCst) + on_b.completed.load(Ordering::SeqCst), 0, "X25519 agreed between two defaults");
}

/// FR-002 (004 AD-05): two peers that share no suite but AES-128-GCM, which every list holds for QUIC's
/// Initial packets, agree it.
#[tokio::test(flavor = "multi_thread")]
async fn peers_sharing_no_other_suite_agree_aes_128_gcm() {
    let chacha = Arc::new(ByHandChaCha::default());
    let dialing = Profile { key_exchanges: vec![KeyExchange::X25519MlKem768], cipher_suites: vec![CipherSuite::Custom(chacha.clone()), CipherSuite::Aes128Gcm] };
    let accepting = Profile { key_exchanges: vec![KeyExchange::X25519MlKem768], cipher_suites: vec![CipherSuite::Aes256Gcm, CipherSuite::Aes128Gcm] };
    let a = endpoint_with("node-a", offering(dialing), Arc::new(lists())).await;
    let b = endpoint_with("node-b", offering(accepting), Arc::new(lists())).await;
    let (to_b, _) = connect(&a, &b, "node-b").await;
    assert_eq!(to_b.peer().public_key(), key("node-b"));
    assert_eq!(chacha.sealed.load(Ordering::SeqCst), 0, "a suite the accepting end does not offer was agreed");
}

/// FR-032, FR-033: an application's own key exchange and suite carry a connection — here X25519 and
/// ChaCha20-Poly1305 by hand, under their numbers, against the built-in ones on the other end, which
/// agree with them only if cygnus's adapters build the nonces and the header protection as RFC 9001
/// says —, on the dialing end and on the accepting one.
#[tokio::test(flavor = "multi_thread")]
async fn an_applications_own_key_exchange_and_suite_carry_a_connection() {
    let kx = Arc::new(ByHandX25519::default());
    let suite = Arc::new(ByHandChaCha::default());
    let own = only(KeyExchange::Custom(kx.clone()), CipherSuite::Custom(suite.clone()));
    let a = endpoint_with("node-a", offering(own), Arc::new(lists())).await;
    let b = endpoint_with("node-b", offering(only(KeyExchange::X25519, CipherSuite::ChaCha20Poly1305)), Arc::new(lists())).await;
    let (to_b, from_a) = connect(&a, &b, "node-b").await;
    let mut stream = to_b.open(7).await.unwrap();
    stream.send(&[b"by hand"]).await.unwrap();
    stream.finish().unwrap();
    let (_, mut accepted) = from_a.accept().await.unwrap();
    assert_eq!(accepted.receive().await.unwrap().unwrap(), b"by hand");
    assert_eq!(kx.completed.load(Ordering::SeqCst), 1);
    let sealed = suite.sealed.load(Ordering::SeqCst);
    assert!(sealed >= 1);
    let (to_a, _) = connect(&b, &a, "node-a").await;
    assert_eq!(to_a.peer().public_key(), key("node-a"));
    assert_eq!(kx.completed.load(Ordering::SeqCst), 2);
    assert!(suite.sealed.load(Ordering::SeqCst) > sealed);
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
fn access(rules: &[(Direction, &str)]) -> Access {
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
fn everyone() -> Access {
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
async fn send_all(connection: &Connection, messages: &[Vec<u8>]) {
    let mut stream = connection.open(0).await.unwrap();
    let messages: Vec<&[u8]> = messages.iter().map(Vec::as_slice).collect();
    stream.send(&messages).await.unwrap();
    stream.finish().unwrap();
}

/// Every message of the next stream the peer of `connection` opens, to its end.
async fn receive_all(connection: &Connection) -> Vec<Vec<u8>> {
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
    let address = key("node-b").id().address(Prefix::DEFAULT);
    let found = last.members().lookup(address).unwrap();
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
