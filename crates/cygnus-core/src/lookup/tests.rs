//! The tests of the lookup among nodes (spec 007): its messages, records, filters and tree, then trees
//! of real endpoints on loopback, with the throwaway keys and chains `scripts/chain.sh testset` makes —
//! `net-0` to `net-7` among them. They run in the test container, with no route out.

use std::net::{Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use super::filter::Filter;
use super::tree::{Refused, Tree};
use super::wire::{Announcement, Message, Record, Sought, HOPS, MESSAGE};
use super::*;
use crate::chain::tests::key;
use crate::config::{Lookup, LookupPeer, LookupTiming, Options, Table};
use crate::identity::Prefix;
use crate::lists::{Blacklist, Group, GroupName, Lists, Whitelist};
use crate::tls::tests::{counting, credentials};
use crate::transport::Endpoint;

/// The eight nodes of the trees.
const NET: [&str; 8] = ["net-0", "net-1", "net-2", "net-3", "net-4", "net-5", "net-6", "net-7"];

/// The names of `NET`, by their keys, lowest first: the first is the root of a tree of them all.
fn by_key() -> Vec<&'static str> {
    let mut names = NET.to_vec();
    names.sort_by_key(|name| key(name));
    names
}

/// A record of the throwaway node `name`, at `time`, with one IPv4 and one IPv6 locator.
fn record_of(name: &str, time: u64) -> Record {
    Record::signed(&credentials(name), time, &["192.0.2.1:7523".parse().unwrap(), "[2001:db8::1]:7523".parse().unwrap()])
}

/// FR-002, FR-011: every message reads back to itself.
#[test]
fn every_message_reads_back() {
    let mut filter = Filter::empty();
    filter.insert(&key("net-0").id().subnet());
    let mut announcement = Announcement::signed(&credentials("net-0"), 42);
    announcement.path = vec![key("net-1"), key("net-2")];
    let messages = [
        Message::Announcement(announcement),
        Message::Filter(Box::new(filter)),
        Message::Filter(Box::new(Filter::empty())),
        Message::Lookup { id: 7, hops: 3, sought: Sought::Node(key("net-1").id()) },
        Message::Lookup { id: 8, hops: 32, sought: Sought::Subnet(key("net-1").id().subnet()) },
        Message::Lookup { id: 9, hops: 1, sought: Sought::Key(key("net-1")) },
        Message::Answer { id: 9, record: record_of("net-1", 1_000) },
    ];
    for message in messages {
        let bytes = message.encode();
        assert!(bytes.len() <= MESSAGE);
        assert_eq!(Message::decode(&bytes), Ok(message));
    }
}

/// FR-012: a message that is not whole, runs on, or holds a value out of range is refused, saying why.
#[test]
fn malformed_messages_are_refused() {
    let lookup = Message::Lookup { id: 1, hops: 1, sought: Sought::Key(key("net-1")) }.encode();
    let mut long = lookup.clone();
    long.push(0);
    let mut hops = lookup.clone();
    hops[9] = 33;
    let mut what = lookup.clone();
    what[10] = 9;
    let mut zero_key = lookup.clone();
    zero_key[11..27].fill(0);
    let mut subnet = Message::Lookup { id: 1, hops: 1, sought: Sought::Subnet(key("net-1").id().subnet()) }.encode();
    subnet[11] &= 0x7f;
    let mut node = Message::Lookup { id: 1, hops: 1, sought: Sought::Node(key("net-1").id()) }.encode();
    node[11] |= 0x80;
    let answer = Message::Answer { id: 1, record: record_of("net-1", 5) }.encode();
    let mut family = answer.clone();
    family[1 + 8 + 1 + 32 + 8 + 1] = 5;
    let mut locators = answer.clone();
    locators[1 + 8 + 1 + 32 + 8] = 17;
    let mut path = Message::Announcement(Announcement::signed(&credentials("net-0"), 1)).encode();
    let last = path.len() - 1;
    path[last] = 33;
    let mut overlap = Message::Filter(Box::new(Filter::empty())).encode();
    overlap[17] = 0x80;
    let mut flat = vec![0x02];
    flat.extend_from_slice(&[0x7f; 1]);
    flat.extend_from_slice(&[0xff; 15]);
    flat.extend_from_slice(&[0; 16]);
    flat.extend_from_slice(&[0; 8]);
    let cases: [(&[u8], Garbled); 13] = [
        (&[], Garbled::Cut),
        (&[0x09], Garbled::Kind { byte: 0x09 }),
        (&long, Garbled::Long),
        (&lookup[..lookup.len() - 1], Garbled::Cut),
        (&hops, Garbled::Range { field: "hops" }),
        (&what, Garbled::Range { field: "what is sought" }),
        (&zero_key, Garbled::Key),
        (&subnet, Garbled::Range { field: "subnet sought" }),
        (&node, Garbled::Range { field: "identifier sought" }),
        (&family, Garbled::Range { field: "locator's family" }),
        (&locators, Garbled::Range { field: "record's locators" }),
        (&path, Garbled::Range { field: "path" }),
        (&overlap, Garbled::Range { field: "filter's word" }),
    ];
    for (bytes, why) in cases {
        assert_eq!(Message::decode(bytes), Err(why), "{bytes:02x?}");
    }
    assert_eq!(Message::decode(&flat), Err(Garbled::Range { field: "filter's word" }));
    assert_eq!(Message::decode(&vec![0x02; MESSAGE + 1]), Err(Garbled::Long));
}

/// FR-007, FR-008, SC-004: a record verifies whole under its key, and matches only what its key is.
#[test]
fn a_record_verifies_only_whole() {
    let record = record_of("net-1", 77);
    assert!(record.verifies());
    let mut moved = record.clone();
    moved.locators[0] = "192.0.2.2:7523".parse().unwrap();
    assert!(!moved.verifies());
    let mut later = record.clone();
    later.time += 1;
    assert!(!later.verifies());
    let mut other = record.clone();
    other.key = key("net-2");
    assert!(!other.verifies());
    let id = key("net-1").id();
    assert!(Sought::Node(id).matches(&record.key));
    assert!(Sought::Subnet(id.subnet()).matches(&record.key));
    assert!(Sought::Key(key("net-1")).matches(&record.key));
    assert!(!Sought::Node(key("net-2").id()).matches(&record.key));
    assert!(!Sought::Key(key("net-2")).matches(&record.key));
}

/// FR-005: a filter holds what was put in it, and what was merged into it; the empty one holds none of
/// them; every form reads back.
#[test]
fn a_filter_holds_what_it_was_given() {
    let subnets: Vec<_> = NET.iter().map(|name| key(name).id().subnet()).collect();
    let mut low = Filter::empty();
    let mut high = Filter::empty();
    for (at, subnet) in subnets.iter().enumerate() {
        if at < 4 { low.insert(subnet) } else { high.insert(subnet) }
    }
    assert!(subnets[..4].iter().all(|subnet| low.holds(subnet)));
    assert!(subnets[4..].iter().all(|subnet| !low.holds(subnet)));
    low.merge(&high);
    assert!(subnets.iter().all(|subnet| low.holds(subnet)));
    assert!(subnets.iter().all(|subnet| !Filter::empty().holds(subnet)));
    let mut full = vec![0x02];
    full.extend_from_slice(&[0; 16]);
    full.extend_from_slice(&[0xff; 16]);
    let Ok(Message::Filter(all)) = Message::decode(&full) else { panic!("a full filter") };
    assert!(subnets.iter().all(|subnet| all.holds(subnet)));
    for filter in [low, *all, Filter::empty()] {
        assert_eq!(Message::decode(&Message::Filter(Box::new(filter.clone())).encode()), Ok(Message::Filter(Box::new(filter))));
    }
}

/// FR-008, SC-004: an answer is taken only when its key signed it, matches what was sought, and it is
/// not older than the record kept; a forged, mismatched or older one is ignored.
#[test]
fn only_good_answers_are_taken() {
    let sought = Sought::Node(key("net-1").id());
    let good = record_of("net-1", 100);
    let mut tampered = good.clone();
    tampered.time += 1;
    let other = record_of("net-2", 100);
    let older = record_of("net-1", 50);
    for bad in [tampered.clone(), other.clone()] {
        assert!(super::node::answers(credentials("net-0"), sought, None, vec![bad]).is_none());
    }
    assert!(super::node::answers(credentials("net-0"), sought, Some(good.clone()), vec![older]).is_none());
    let taken = super::node::answers(credentials("net-0"), sought, None, vec![tampered, other, good.clone()]);
    assert!(matches!(taken, Some(Ok(found)) if found.key == key("net-1") && found.record == Some(good)));
}

/// A link may send `RATE` messages at once, and `RATE` more each second.
#[test]
fn a_link_sends_at_most_its_rate() {
    let start = Instant::now();
    let later = start + Duration::from_secs(1);
    let burst = RATE as usize + 1;
    let times: Vec<Instant> = std::iter::repeat_n(start, burst).chain(std::iter::repeat_n(later, burst)).collect();
    let passed = super::node::passes(&times);
    let expected: Vec<bool> = (0..2 * burst).map(|at| at % burst != burst - 1).collect();
    assert_eq!(passed, expected);
}

/// The tree of the node `name`, knowing no link, with a lifetime of 3 s.
fn tree_of(name: &str) -> Tree {
    Tree::new(key(name), Duration::from_secs(3), Announcement::signed(&credentials(name), 1))
}

/// `root`'s announcement at `sequence`, as passed along `path`.
fn announced(root: &str, sequence: u64, path: &[&str]) -> Announcement {
    let mut announcement = Announcement::signed(&credentials(root), sequence);
    announcement.path = path.iter().map(|name| key(name)).collect();
    announcement
}

/// FR-003: a node takes the lowest root it hears as its own, the link that offers it as parent, and
/// announces it with its own key appended; it is the child of its parent's view.
#[test]
fn the_lowest_key_is_the_root() {
    let names = by_key();
    let (root, me) = (names[0], names[1]);
    let now = Instant::now();
    let mut tree = tree_of(me);
    assert!(tree.is_root());
    tree.hear(key(root), announced(root, 5, &[]), now).unwrap();
    assert!(tree.choose(now, || unreachable!("no root of its own")));
    assert_eq!((tree.own().root, tree.parent()), (key(root), Some(key(root))));
    assert_eq!(tree.own().path, vec![key(me)]);
    let mut above = tree_of(root);
    above.hear(key(me), tree.own().clone(), now).unwrap();
    assert!(!above.choose(now, || unreachable!("it is the root already")));
    assert!(above.is_root() && above.is_child(&key(me)) && above.on_tree(&key(me)));
}

/// FR-004, SC-004: a forged, older, looping, misplaced or over-long announcement is refused.
#[test]
fn refused_announcements() {
    let names = by_key();
    let (root, me, peer, other) = (names[0], names[3], names[4], names[5]);
    let now = Instant::now();
    let mut tree = tree_of(me);
    let mut forged = announced(root, 9, &[peer]);
    forged.sequence = 10;
    assert_eq!(tree.hear(key(peer), forged, now), Err(Refused::Signature));
    tree.hear(key(peer), announced(root, 9, &[peer]), now).unwrap();
    assert_eq!(tree.hear(key(peer), announced(root, 8, &[peer]), now), Err(Refused::Older));
    assert_eq!(tree.hear(key(peer), announced(root, 9, &[other, peer]), now), Ok(()));
    assert_eq!(tree.hear(key(peer), announced(root, 9, &[peer, peer]), now), Err(Refused::Repeated));
    assert_eq!(tree.hear(key(peer), announced(root, 9, &[root, peer]), now), Err(Refused::Repeated));
    assert_eq!(tree.hear(key(peer), announced(root, 9, &[other]), now), Err(Refused::NotFromPeer));
    assert_eq!(tree.hear(key(peer), announced(root, 9, &[]), now), Err(Refused::NotFromPeer));
    let mut long = announced(root, 9, &[]);
    long.path = vec![key(other); HOPS + 1];
    assert_eq!(tree.hear(key(peer), long, now), Err(Refused::TooLong));
}

/// FR-004: a path through the node never makes its parent, and a root unheard for its lifetime is
/// dropped, the node then its own root.
#[test]
fn loops_and_silent_roots_make_no_parent() {
    let names = by_key();
    let (root, me, child) = (names[0], names[1], names[2]);
    let now = Instant::now();
    let mut tree = tree_of(me);
    tree.hear(key(child), announced(root, 3, &[me, child]), now).unwrap();
    tree.choose(now, || unreachable!("it is its own root"));
    assert!(tree.is_root() && tree.parent().is_none());
    tree.hear(key(root), announced(root, 4, &[]), now).unwrap();
    tree.choose(now, || unreachable!("it follows the root"));
    assert_eq!(tree.parent(), Some(key(root)));
    let later = now + Duration::from_secs(4);
    assert!(tree.choose(later, || Announcement::signed(&credentials(me), 2)));
    assert!(tree.is_root() && tree.parent().is_none());
}

/// FR-003: the parent stays unless another link's path is at least two hops shorter.
#[test]
fn the_parent_stays_unless_much_shorter() {
    let names = by_key();
    let (root, me, far, near, a, b) = (names[0], names[7], names[1], names[2], names[3], names[4]);
    let now = Instant::now();
    let mut tree = tree_of(me);
    tree.hear(key(far), announced(root, 1, &[a, b, far]), now).unwrap();
    tree.choose(now, || unreachable!());
    assert_eq!(tree.parent(), Some(key(far)));
    tree.hear(key(near), announced(root, 1, &[a, near]), now).unwrap();
    tree.choose(now, || unreachable!());
    assert_eq!(tree.parent(), Some(key(far)), "one hop shorter is not enough");
    tree.hear(key(near), announced(root, 1, &[near]), now).unwrap();
    tree.choose(now, || unreachable!());
    assert_eq!(tree.parent(), Some(key(near)), "two hops shorter takes the place");
}

/// The intervals of the trees on loopback: a 1 s interval, a 3 s lifetime, a short back-off.
const FAST: LookupTiming = LookupTiming {
    interval: Duration::from_secs(1),
    lifetime: Duration::from_secs(3),
    lasting: Duration::from_secs(300),
    first_backoff: Duration::from_millis(100),
    last_backoff: Duration::from_secs(1),
};

/// The lists of the trees: the nodes under the root, to depth 2.
fn lists() -> Lists {
    Lists::new(Whitelist::new(vec![Group::new(key("root"), 2, GroupName(0))]), Blacklist::default())
}

/// Any port of loopback.
const ANY: &str = "127.0.0.1:0";

/// The endpoint of the throwaway node `name` listening at `listen`, no table, 3 s to open — a dial with
/// no protocol in common only times out (spec 004) —, linking to `peers`, with
/// the lookup on or off as `enabled` says.
async fn node_with(name: &str, listen: &str, peers: Vec<LookupPeer>, enabled: bool) -> Endpoint {
    let lookup = Lookup { enabled, peers, deadline: Duration::from_secs(2), ..Lookup::default() };
    let options = Options { listen: listen.parse().unwrap(), table: Table { enabled: false, bootstrap: Vec::new() }, port_mapping: false, opening: Duration::from_secs(3), lookup, ..Options::default() };
    let random: crate::random::SharedRandom = counting();
    Endpoint::bind_timed(options, credentials(name), std::sync::Arc::new(lists()), random, FAST).await.unwrap_or_else(|error| panic!("binding {name}: {error}"))
}

/// The endpoint of the throwaway node `name` on any port of loopback, linking to `peers`.
async fn node(name: &str, peers: Vec<LookupPeer>) -> Endpoint {
    node_with(name, ANY, peers, true).await
}

/// The lookup peer `endpoint` is, the node `name`.
fn peer(endpoint: &Endpoint, name: &str) -> LookupPeer {
    LookupPeer { key: key(name), locators: endpoint.local() }
}

/// Waits, at most `limit`, until every one of `endpoints` follows the root `root`, one alone — the root
/// — has no parent, and `links` links in all are on the tree, seen from both ends; then a moment more
/// for the filters.
async fn settled(endpoints: &[&Endpoint], root: &str, links: usize, limit: Duration) {
    let until = Instant::now() + limit;
    loop {
        let states: Vec<State> = endpoints.iter().map(|endpoint| endpoint.lookup_state().unwrap().now()).collect();
        let rooted = states.iter().all(|state| state.root == key(root));
        let parented = states.iter().filter(|state| state.parent.is_none()).count() == 1;
        let on_tree: usize = states.iter().map(|state| state.links.iter().filter(|link| link.on_tree).count()).sum();
        if rooted && parented && on_tree == 2 * links {
            tokio::time::sleep(Duration::from_millis(300)).await;
            return;
        }
        assert!(Instant::now() < until, "no settled tree within {limit:?}: {states:#?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A line of the eight nodes, each linked to the one before it.
async fn line() -> Vec<Endpoint> {
    let mut endpoints: Vec<Endpoint> = Vec::new();
    for (at, name) in NET.iter().enumerate() {
        let peers = if at == 0 { Vec::new() } else { vec![peer(&endpoints[at - 1], NET[at - 1])] };
        endpoints.push(node(name, peers).await);
    }
    endpoints
}

/// US1, FR-001, FR-003, FR-005 to FR-009, SC-001: in a line of eight nodes the tree settles on the
/// lowest key; a lookup by address from one end gives the other end's key in under 500 ms, both ways;
/// by an address in its subnet too; an address no node holds fails at the deadline.
#[tokio::test(flavor = "multi_thread")]
async fn a_line_of_eight_finds_its_ends() {
    let endpoints = line().await;
    let all: Vec<&Endpoint> = endpoints.iter().collect();
    settled(&all, by_key()[0], 7, Duration::from_secs(20)).await;
    let (first, last) = (&endpoints[0], &endpoints[7]);
    for (asker, sought) in [(last, "net-0"), (first, "net-7")] {
        let began = Instant::now();
        let found = asker.lookup(key(sought).id().address(Prefix::DEFAULT)).await.unwrap_or_else(|error| panic!("{sought}: {error}"));
        let took = began.elapsed();
        assert_eq!(found, key(sought));
        assert!(took < Duration::from_millis(500), "the lookup of {sought} took {took:?}");
    }
    let in_subnet = Ipv6Addr::from(u128::from(key("net-3").id().subnet().network(Prefix::DEFAULT)) + 1);
    assert_eq!(last.lookup(in_subnet).await.unwrap(), key("net-3"));
    let stranger = key("node-a").id().address(Prefix::DEFAULT);
    let began = Instant::now();
    assert!(matches!(first.lookup(stranger).await, Err(Error::NotFound { .. })));
    assert!(began.elapsed() >= Duration::from_secs(2));
    assert!(matches!(first.lookup("2001:db8::1".parse().unwrap()).await, Err(Error::NotCygnusAddress { .. })));
}

/// US2, FR-010, SC-002: with the public table off, a node three links away is dialed by its key alone,
/// at the locators the lookup found, in under 1 s.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_three_links_away_is_dialed_by_key() {
    let mut endpoints: Vec<Endpoint> = Vec::new();
    for (at, name) in NET[..4].iter().enumerate() {
        let peers = if at == 0 { Vec::new() } else { vec![peer(&endpoints[at - 1], NET[at - 1])] };
        endpoints.push(node(name, peers).await);
    }
    let all: Vec<&Endpoint> = endpoints.iter().collect();
    let mut four = NET[..4].to_vec();
    four.sort_by_key(|name| key(name));
    settled(&all, four[0], 3, Duration::from_secs(20)).await;
    let began = Instant::now();
    let (dialed, accepted) = tokio::join!(endpoints[3].dial(key("net-0"), &[]), endpoints[0].accept());
    let took = began.elapsed();
    let dialed = dialed.unwrap_or_else(|error| panic!("dialing net-0 by its key: {error}"));
    assert_eq!(dialed.peer().public_key(), key("net-0"));
    assert_eq!(accepted.expect("net-0 accepts").peer().public_key(), key("net-3"));
    assert!(took < Duration::from_secs(1), "the dial took {took:?}");
}

/// US3, FR-003, FR-004, SC-003: a ring of five agrees on one root; when the root stops, the others
/// agree on the next lowest within the lifetime and 10 s, and find one another again.
#[tokio::test(flavor = "multi_thread")]
async fn a_ring_mends_when_its_root_stops() {
    let names = &NET[..5];
    let mut endpoints: Vec<Endpoint> = Vec::new();
    for (at, name) in names.iter().enumerate() {
        let mut peers = if at == 0 { Vec::new() } else { vec![peer(&endpoints[at - 1], names[at - 1])] };
        if at == 4 {
            peers.push(peer(&endpoints[0], names[0]));
        }
        endpoints.push(node(name, peers).await);
    }
    let mut sorted = names.to_vec();
    sorted.sort_by_key(|name| key(name));
    let all: Vec<&Endpoint> = endpoints.iter().collect();
    settled(&all, sorted[0], 4, Duration::from_secs(20)).await;
    let root_at = names.iter().position(|name| *name == sorted[0]).unwrap();
    let root = endpoints.remove(root_at);
    root.close().await;
    drop(root);
    let rest: Vec<&Endpoint> = endpoints.iter().collect();
    settled(&rest, sorted[1], 3, FAST.lifetime + Duration::from_secs(10)).await;
    let alive: Vec<&str> = names.iter().copied().filter(|name| *name != sorted[0]).collect();
    for (at, endpoint) in endpoints.iter().enumerate() {
        let sought = alive[(at + 2) % alive.len()];
        assert_eq!(endpoint.lookup(key(sought).id().address(Prefix::DEFAULT)).await.unwrap(), key(sought));
    }
}

/// FR-001: a stranger cannot link, and the node it dials keeps no link with it; with the lookup off a
/// node speaks no lookup at all; two nodes that name each other keep one link.
#[tokio::test(flavor = "multi_thread")]
async fn only_admitted_lookups_link_once() {
    let hub = node("net-0", Vec::new()).await;
    let stranger = node("stranger", vec![peer(&hub, "net-0")]).await;
    let off = node_with("net-1", ANY, Vec::new(), false).await;
    let knocking = node("net-2", vec![peer(&off, "net-1")]).await;
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        let refused = stranger.lookup_state().unwrap().now().unlinked.iter().any(|(peer, _)| *peer == key("net-0"));
        let unspoken = knocking.lookup_state().unwrap().now().unlinked.iter().any(|(peer, _)| *peer == key("net-1"));
        if refused && unspoken {
            break;
        }
        assert!(Instant::now() < until, "the refusals were not seen");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(hub.lookup_state().unwrap().now().links.is_empty());
    assert!(off.lookup_state().is_none());
    assert!(matches!(off.lookup(key("net-7").id().address(Prefix::DEFAULT)).await, Err(Error::Disabled { .. })));
    let (first, second) = free_ports();
    let at = |port: u16| vec![SocketAddr::from(([127, 0, 0, 1], port))];
    let (listen_a, listen_b) = (at(first)[0].to_string(), at(second)[0].to_string());
    let (a, b) = tokio::join!(
        node_with("net-3", &listen_a, vec![LookupPeer { key: key("net-4"), locators: at(second) }], true),
        node_with("net-4", &listen_b, vec![LookupPeer { key: key("net-3"), locators: at(first) }], true),
    );
    let lower = if key("net-3") < key("net-4") { "net-3" } else { "net-4" };
    settled(&[&a, &b], lower, 1, Duration::from_secs(20)).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    for endpoint in [&a, &b] {
        assert_eq!(endpoint.lookup_state().unwrap().now().links.len(), 1, "one link per peer");
    }
}

/// Two ports of loopback free a moment ago, found by binding and letting go.
fn free_ports() -> (u16, u16) {
    let first = std::net::UdpSocket::bind(ANY).unwrap();
    let second = std::net::UdpSocket::bind(ANY).unwrap();
    (first.local_addr().unwrap().port(), second.local_addr().unwrap().port())
}
