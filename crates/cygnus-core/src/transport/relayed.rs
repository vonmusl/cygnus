//! The relays' suite of the transport (spec 013): iroh's own relay server, as released, run on
//! loopback with the throwaway relays' keys and certificates `scripts/chain.sh testset` makes, and
//! real endpoints that go through it. Each test runs its relays at loopback addresses of its own, so
//! the tests run side by side. Where two peers must have no direct path, one listens on IPv6 alone and
//! the other on IPv4 alone: the relay is then the one way between them.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use iroh::EndpointId;
use iroh_relay::server::{Access as Admit, AccessControl, CertConfig, ClientRequest, ConnectionId, RelayConfig, Server, ServerConfig, TlsConfig};

use super::tests::{access, endpoint_with, everyone, lists, receive_all, send_all};
use super::*;
use crate::access::Direction;
use crate::chain::tests::key;
use crate::config::Options;
use crate::members::Taken;
use crate::relay::{Check, Relay, RelayRef, RelayUrl, Relays};
use crate::tls::tests::relay_server_config;

/// The keys of the nodes a stock relay served, in the order they came, and of those whose connection
/// ended, in the order they left.
#[derive(Debug, Default)]
pub(super) struct Served {
    /// The nodes that came.
    came: Mutex<Vec<PublicKey>>,
    /// The nodes whose connection ended.
    left: Mutex<Vec<PublicKey>>,
}

impl AccessControl for Served {
    /// Every node allowed, its key written down.
    async fn on_connect(&self, request: &ClientRequest) -> Admit {
        self.came.lock().unwrap().push(PublicKey::from_bytes(*request.endpoint_id().as_bytes()));
        Admit::Allow
    }

    /// The node whose connection ended, written down.
    fn on_disconnect(&self, endpoint_id: EndpointId, _connection_id: ConnectionId) {
        self.left.lock().unwrap().push(PublicKey::from_bytes(*endpoint_id.as_bytes()));
    }
}

impl Served {
    /// Whether the node of `name` came.
    pub(super) fn saw(&self, name: &str) -> bool {
        self.came.lock().unwrap().contains(&key(name))
    }

    /// How many times the node of `name` came.
    fn times(&self, name: &str) -> usize {
        self.came.lock().unwrap().iter().filter(|came| **came == key(name)).count()
    }

    /// Whether a connection of the node of `name` ended.
    pub(super) fn lost(&self, name: &str) -> bool {
        self.left.lock().unwrap().contains(&key(name))
    }
}

/// A stock relay, as released, and what it served.
pub(super) struct Stock {
    /// The server.
    pub(super) server: Server,
    /// Where it serves.
    pub(super) url: RelayUrl,
    /// The nodes it served.
    pub(super) served: Arc<Served>,
}

/// iroh's relay server at `ip` on a free port, proving the key of the throwaway relay `name` with its
/// self-signed certificate.
pub(super) async fn stock(name: &str, ip: &str) -> Stock {
    let ip: IpAddr = ip.parse().expect("an address");
    let served = Arc::new(Served::default());
    let mut relay = RelayConfig::new(SocketAddr::new(ip, 0));
    relay.tls = Some(TlsConfig::new(SocketAddr::new(ip, 0), CertConfig::Manual { server_config: relay_server_config(name) }));
    relay.access = Arc::clone(&served) as _;
    let mut config = ServerConfig::default();
    config.relay = Some(relay);
    let server = Server::spawn(config).await.unwrap_or_else(|error| panic!("the relay {name}: {error}"));
    let url = RelayUrl::parse(&format!("https://{}", server.https_addr().expect("served over TLS"))).expect("its URL");
    Stock { server, url, served }
}

/// `stock`, declared by the key of the throwaway relay `name`.
pub(super) fn pinned(stock: &Stock, name: &str) -> Relay {
    Relay { url: stock.url.clone(), check: Check::Key(key(name)) }
}

/// The options of a node on `listen` with `home` as its home relays.
fn homed(listen: &str, home: Vec<Relay>) -> Options {
    Options { listen: listen.parse().expect("an address"), relays: Relays { home, dial: None, measure: false }, ..Options::default() }
}

/// Waits, for at most `limit`, until `done` holds, saying `what` when it never does.
pub(super) async fn until(limit: Duration, what: &str, mut done: impl FnMut() -> bool) {
    let start = std::time::Instant::now();
    while !done() {
        assert!(start.elapsed() < limit, "{what}, after {limit:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The first event of `events` that `wanted` takes, within `limit`.
pub(super) async fn event<T>(events: &mut Events, limit: Duration, what: &str, mut wanted: impl FnMut(Event) -> Option<T>) -> T {
    let found = async {
        loop {
            if let Some(found) = wanted(events.next().await.expect("the endpoint is open")) {
                return found;
            }
        }
    };
    tokio::time::timeout(limit, found).await.unwrap_or_else(|_| panic!("{what}, after {limit:?}"))
}

/// What `f` gives within `limit`.
pub(super) async fn within<T>(limit: Duration, what: &str, f: impl Future<Output = T>) -> T {
    tokio::time::timeout(limit, f).await.unwrap_or_else(|_| panic!("{what}, after {limit:?}"))
}

/// The home relay of `endpoint`, once it is at `url`. iroh names its home relay as soon as it starts
/// connecting to it, so the relay may not have served the node yet.
pub(super) async fn home_at(endpoint: &Endpoint, url: &RelayUrl, limit: Duration) {
    until(limit, &format!("at home at {url}"), || endpoint.home().is_some_and(|home| home.url == *url)).await;
}

/// Hands the newest record of `from`, the node `name`, to `to`'s table, once that record names the relay
/// `relay` (FR-002, spec 007 FR-011).
pub(super) async fn hand_over(from: &Endpoint, name: &str, to: &Endpoint, relay: &RelayRef) {
    until(Duration::from_secs(10), &format!("{name}'s record names {relay}"), || from.members().get(&key(name)).is_ok_and(|member| member.relays() == std::slice::from_ref(relay))).await;
    let record = from.members().own().now().expect("signed");
    assert!(matches!(to.members().take(&record), Ok(Taken::Kept)), "{name}'s record taken");
}

/// FR-003, FR-015, SC-005, FR-013: two peers of the default profile with no direct path — one on IPv6
/// alone, the other on IPv4 alone — each at home at a stock relay pinned by its key, meet through it by
/// key alone: the dial goes to the relay the peer's record names, the messages go whole, both ends say
/// their path is that relay, and the relay served them both.
#[tokio::test(flavor = "multi_thread")]
async fn peers_meet_through_a_stock_relay() {
    let relay = stock("relay", "127.0.0.3").await;
    let b = endpoint_with("node-b", homed("127.0.0.1:0", vec![pinned(&relay, "relay")]), Arc::new(lists())).await;
    let a = endpoint_with("node-a", homed("[::1]:0", vec![pinned(&relay, "relay")]), Arc::new(lists())).await;
    home_at(&b, &relay.url, Duration::from_secs(10)).await;
    hand_over(&b, "node-b", &a, &RelayRef::Key(key("relay"))).await;
    let mut events = a.events();
    let (dialed, accepted) = within(Duration::from_secs(10), "the relayed dial", async { tokio::join!(a.dial(key("node-b"), &[]), b.accept()) }).await;
    let (dialed, accepted) = (dialed.expect("dialed through the relay"), accepted.expect("accepted through the relay"));
    assert_eq!((dialed.peer().public_key(), accepted.peer().public_key()), (key("node-b"), key("node-a")));
    send_all(&dialed, &[b"through".to_vec(), vec![7; 4096]]).await;
    assert_eq!(receive_all(&accepted).await, vec![b"through".to_vec(), vec![7; 4096]]);
    let through = RelayInfo { url: relay.url.clone(), key: Some(key("relay")), rules: false };
    assert_eq!(dialed.route(), Some(Route::Relay(through.clone())));
    assert_eq!(accepted.route(), Some(Route::Relay(through.clone())));
    let route = event(&mut events, Duration::from_secs(5), "the path published", |event| match event {
        Event::Path { key: peer, route } if peer == key("node-b") => Some(route),
        _ => None,
    })
    .await;
    assert_eq!(route, Route::Relay(through));
    assert!(relay.served.saw("node-a") && relay.served.saw("node-b"));
}

/// FR-013: a direct connection says so, with the address it reaches the peer at.
#[tokio::test(flavor = "multi_thread")]
async fn a_direct_path_says_where_it_goes() {
    let b = endpoint_with("node-b", homed("127.0.0.1:0", Vec::new()), Arc::new(lists())).await;
    let a = endpoint_with("node-a", homed("127.0.0.1:0", Vec::new()), Arc::new(lists())).await;
    let mut events = a.events();
    let locators = b.local();
    let (dialed, _accepted) = tokio::join!(a.dial(key("node-b"), &locators), b.accept());
    let dialed = dialed.expect("dialed");
    let Some(Route::Direct(at)) = dialed.route() else { panic!("a direct path") };
    assert!(b.local().contains(&at), "{at}");
    let route = event(&mut events, Duration::from_secs(5), "the path published", |event| match event {
        Event::Path { route, .. } => Some(route),
        _ => None,
    })
    .await;
    assert_eq!(route, Route::Direct(at));
}

/// FR-001, spec 004 FR-034: a relay whose certificate proves another key than the one declared, and a
/// self-signed one declared under the Web PKI, are refused at their handshake: the node never comes to
/// them, and goes home to the relay that proves its key.
#[tokio::test(flavor = "multi_thread")]
async fn a_relay_proving_another_key_is_refused() {
    let (wrong, right) = (stock("relay-b", "127.0.0.4").await, stock("relay", "127.0.0.5").await);
    let by_key = endpoint_with("node-c", homed("127.0.0.1:0", vec![pinned(&wrong, "relay"), pinned(&right, "relay")]), Arc::new(lists())).await;
    let stock_pki = Relay { url: wrong.url.clone(), check: Check::WebPki };
    let by_pki = endpoint_with("direct", homed("127.0.0.1:0", vec![stock_pki, pinned(&right, "relay")]), Arc::new(lists())).await;
    home_at(&by_key, &right.url, Duration::from_secs(10)).await;
    home_at(&by_pki, &right.url, Duration::from_secs(10)).await;
    until(Duration::from_secs(10), "both served by the relay that proves its key", || right.served.saw("node-c") && right.served.saw("direct")).await;
    assert!(wrong.served.came.lock().unwrap().is_empty(), "the refused relay served no one");
}

/// US4, FR-002, SC-003: a member with two home relays whose relay stops moves to the other — within
/// iroh's next report, every 20 to 26 seconds —, says so, signs its record anew naming it, and a peer
/// dialing it by key reaches it there.
#[tokio::test(flavor = "multi_thread")]
async fn a_member_moves_when_its_relay_is_lost() {
    let (first, second) = (stock("relay", "127.0.0.6").await, stock("relay-b", "127.0.0.7").await);
    let both = || vec![pinned(&first, "relay"), pinned(&second, "relay-b")];
    let b = endpoint_with("node-b", homed("127.0.0.1:0", both()), Arc::new(lists())).await;
    let a = endpoint_with("node-a", homed("[::1]:0", both()), Arc::new(lists())).await;
    until(Duration::from_secs(10), "node-b at home", || b.home().is_some()).await;
    let lost = b.home().expect("at home").url;
    let (stopped, kept, kept_key) = if lost == first.url { (first, second, "relay-b") } else { (second, first, "relay") };
    let mut events = b.events();
    stopped.server.shutdown().await.expect("stopped");
    let moved = event(&mut events, Duration::from_secs(60), "node-b moved", |event| match event {
        Event::Home(Some(home)) if home.url == kept.url => Some(home),
        _ => None,
    })
    .await;
    assert_eq!(moved.key, Some(key(kept_key)));
    hand_over(&b, "node-b", &a, &RelayRef::Key(key(kept_key))).await;
    let (dialed, accepted) = within(Duration::from_secs(10), "the dial after the move", async { tokio::join!(a.dial(key("node-b"), &[]), b.accept()) }).await;
    let (dialed, _accepted) = (dialed.expect("reached at its new relay"), accepted.expect("accepted"));
    assert!(matches!(dialed.route(), Some(Route::Relay(info)) if info.url == kept.url));
}

/// FR-001, FR-002 (Q3), AD-01: a member whose chain grants it the role `relay`, whose record says where
/// it serves, is taken as a relay where a rule of the direction `relay` allows it — listed, marked as
/// applying the network's rules, and a home candidate the node goes to —; when the rules no longer
/// allow it, it is left: unlisted, and named by the node's record no more; and, the last home
/// candidate gone, the transport gives it up as its home relay and ends its connection to it once a
/// minute has passed with nothing sent through it — here, within the minute.
#[tokio::test(flavor = "multi_thread")]
async fn an_announced_relay_is_taken_and_left() {
    let served = stock("member-relay", "127.0.0.8").await;
    let serving = Options { listen: "127.0.0.1:0".parse().unwrap(), serves: Some(served.url.clone()), ..Options::default() };
    let relay = endpoint_with("member-relay", serving, Arc::new(everyone())).await;
    let root = format!("root:{}", key("root"));
    let rules = [(Direction::Control, "anyone"), (Direction::In, "anyone"), (Direction::Out, "anyone"), (Direction::Relay, root.as_str())];
    let policy = access(&rules);
    let node = endpoint_with("node-c", homed("127.0.0.1:0", Vec::new()), Arc::new(policy.clone())).await;
    let mut events = node.events();
    let record = relay.members().own().now().expect("signed");
    assert!(relay.members().get(&key("member-relay")).is_ok_and(|member| member.serves() == Some(&served.url)));
    assert!(matches!(node.members().take(&record), Ok(Taken::Kept)));
    let taken = event(&mut events, Duration::from_secs(5), "the relay taken", |event| match event {
        Event::Relay { key: member, url, announced } if member == key("member-relay") => Some((url, announced)),
        _ => None,
    })
    .await;
    assert_eq!(taken, (served.url.clone(), Announced::Taken));
    let info = RelayInfo { url: served.url.clone(), key: Some(key("member-relay")), rules: true };
    assert_eq!(node.relays(), vec![info.clone()]);
    home_at(&node, &served.url, Duration::from_secs(10)).await;
    assert_eq!(node.home(), Some(info));
    until(Duration::from_secs(10), "served by the announced relay", || served.served.saw("node-c")).await;
    until(Duration::from_secs(5), "the record names the announced relay", || node.members().get(&key("node-c")).is_ok_and(|member| member.relays() == [RelayRef::Key(key("member-relay"))])).await;
    policy.set_rules(rules[..3].iter().map(|(direction, selector)| access(&[(*direction, selector)]).rules().remove(0)).collect());
    let left = event(&mut events, Duration::from_secs(5), "the relay left", |event| match event {
        Event::Relay { key: member, announced: Announced::Left(why), .. } if member == key("member-relay") => Some(why),
        _ => None,
    })
    .await;
    assert!(left.contains("revoked"), "{left}");
    assert!(node.relays().is_empty());
    until(Duration::from_secs(5), "the record names no relay", || node.members().get(&key("node-c")).is_ok_and(|member| member.relays().is_empty())).await;
    let left_at = std::time::Instant::now();
    until(Duration::from_secs(70), "the left relay's connection ended", || served.served.lost("node-c")).await;
    println!("an announced relay left: its connection ended {:?} after", left_at.elapsed());
}

/// FR-012: two endpoints of one key in one process never hold one relay. The second bind is refused,
/// naming the relay and the key, and the relay is free again once the first endpoint is gone.
#[tokio::test(flavor = "multi_thread")]
async fn one_key_holds_a_relay_once() {
    let url = RelayUrl::parse("https://127.0.0.9:1").expect("a URL");
    let declared = || homed("127.0.0.1:0", vec![Relay { url: url.clone(), check: Check::Key(key("relay")) }]);
    let first = endpoint_with("node-c", declared(), Arc::new(lists())).await;
    let bind = || Endpoint::bind(declared(), crate::tls::tests::credentials("node-c"), Arc::new(lists()), crate::test_backend::backend(), Box::new(crate::order::Timeless::new(0)));
    let refused = bind().await.expect_err("a second endpoint of node-c on the same relay");
    assert!(matches!(&refused, Error::Relay(crate::relay::Error::Shared { url: held, key: holder }) if *held == url && *holder == key("node-c")), "{refused}");
    first.close().await;
    drop(first);
    bind().await.expect("the relay given back");
}

/// Every event `events` holds now, and those that come within a fifth of a second.
async fn drained(events: &mut Events) -> Vec<Event> {
    let mut held = Vec::new();
    while let Ok(Some(event)) = tokio::time::timeout(Duration::from_millis(200), events.next()).await {
        held.push(event);
    }
    held
}

/// FR-017, US5 scenario 1, SC-007: a member at home at one relay, with a connection open to a peer,
/// given a list that names only another relay, is at home at the other and its record names it within
/// 10 seconds; the relay left is listed no more; the connection carries messages after, and ended no
/// connection.
#[tokio::test(flavor = "multi_thread")]
async fn declared_relays_are_replaced_while_the_node_runs() {
    let (first, second) = (stock("relay", "127.0.0.20").await, stock("relay-b", "127.0.0.21").await);
    let b = endpoint_with("node-b", homed("127.0.0.1:0", vec![pinned(&first, "relay")]), Arc::new(lists())).await;
    let a = endpoint_with("node-a", homed("127.0.0.1:0", Vec::new()), Arc::new(lists())).await;
    home_at(&b, &first.url, Duration::from_secs(10)).await;
    let locators = b.local();
    let (dialed, accepted) = tokio::join!(a.dial(key("node-b"), &locators), b.accept());
    let (dialed, accepted) = (dialed.expect("dialed"), accepted.expect("accepted"));
    let mut events = b.events();
    let started = std::time::Instant::now();
    b.set_relays(Relays { home: vec![pinned(&second, "relay-b")], dial: None, measure: false }).await.expect("the new relays taken");
    home_at(&b, &second.url, Duration::from_secs(10)).await;
    until(Duration::from_secs(10), "the record names the new relay", || b.members().get(&key("node-b")).is_ok_and(|member| member.relays() == [RelayRef::Key(key("relay-b"))])).await;
    let took = started.elapsed();
    println!("relays replaced: at home at the new relay, and named by the record, {took:?} after");
    assert!(took < Duration::from_secs(10), "SC-007: {took:?}");
    assert_eq!(b.relays(), vec![RelayInfo { url: second.url.clone(), key: Some(key("relay-b")), rules: false }]);
    until(Duration::from_secs(10), "served by the new relay", || second.served.saw("node-b")).await;
    send_all(&accepted, &[b"after".to_vec()]).await;
    assert_eq!(receive_all(&dialed).await, vec![b"after".to_vec()]);
    let ended: Vec<Event> = drained(&mut events).await.into_iter().filter(|event| matches!(event, Event::Ended { .. })).collect();
    assert!(ended.is_empty(), "no connection ended: {ended:?}");
}

/// FR-018, FR-019, US6, SC-006, AD-02: a node that only measures, with two home candidates — one that
/// runs, one where nothing listens —, reports within 10 seconds of its bind the round trip to the one
/// that runs and the other unreached; its record names no relay, though the transport as released
/// takes one as its home; a second subscription gives the latest report at once; declared again to be
/// found, with no new endpoint, its record names the relay; and its subscriptions end when it closes.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_that_only_measures_reports_its_relays() {
    let running = stock("relay", "127.0.0.22").await;
    let down = Relay { url: RelayUrl::parse("https://127.0.0.23:1").expect("a URL"), check: Check::Key(key("relay-b")) };
    let declared = |measure| Relays { home: vec![pinned(&running, "relay"), down.clone()], dial: None, measure };
    let started = std::time::Instant::now();
    let node = endpoint_with("node-c", Options { relays: declared(true), ..homed("127.0.0.1:0", Vec::new()) }, Arc::new(lists())).await;
    let mut reports = node.reports();
    let report = within(Duration::from_secs(10), "a report that reaches the running relay", async {
        loop {
            let report = reports.next().await.expect("the endpoint is open");
            if report.relays.iter().any(|reached| reached.relay.url == running.url && reached.reached()) {
                return report;
            }
        }
    })
    .await;
    println!("a node that only measures: reported {:?} after its bind: {report:?}", started.elapsed());
    let urls: Vec<&RelayUrl> = report.relays.iter().map(|reached| &reached.relay.url).collect();
    assert_eq!(urls, [&running.url, &down.url], "every home candidate, in order");
    let (up, unreached) = (&report.relays[0], &report.relays[1]);
    assert_eq!(up.relay, RelayInfo { url: running.url.clone(), key: Some(key("relay")), rules: false });
    assert!(up.https.is_some() && up.latency().is_some_and(|latency| latency < Duration::from_secs(3)), "{up:?}");
    assert!(!unreached.reached(), "{unreached:?}");
    assert_eq!(within(Duration::from_secs(1), "the latest report", node.reports().next()).await.as_ref(), Some(&report));
    home_at(&node, &running.url, Duration::from_secs(10)).await;
    assert!(node.members().get(&key("node-c")).is_ok_and(|member| member.relays().is_empty()), "its record names no relay");
    node.set_relays(declared(false)).await.expect("declared to be found");
    until(Duration::from_secs(10), "the record names the relay", || node.members().get(&key("node-c")).is_ok_and(|member| member.relays() == [RelayRef::Key(key("relay"))])).await;
    node.close().await;
    within(Duration::from_secs(5), "the subscription's end", async { while reports.next().await.is_some() {} }).await;
}

/// Spec 004 FR-047, US8, SC-010: two endpoints of one key in one process — a local one with no relay,
/// holding connections with four peers, and a global one at a relay — are kept apart: the global one is
/// closed and bound again twice, each time served by its relay at once, while the local one's four
/// connections stay open and carry messages both ways after; the local one lists no relay, cannot
/// dial by key alone a member only the global table holds, and publishes nothing of the other — no
/// relay, no home, no connection opened, ended or refused; only the moves of its own connections'
/// direct paths.
#[tokio::test(flavor = "multi_thread")]
async fn two_endpoints_of_one_key_are_kept_apart() {
    let relay = stock("relay", "127.0.0.24").await;
    let local = endpoint_with("node-a", homed("127.0.0.1:0", Vec::new()), Arc::new(everyone())).await;
    let names = ["node-b", "node-c", "direct", "member-relay"];
    let mut peers = Vec::new();
    for name in names {
        peers.push(endpoint_with(name, homed("127.0.0.1:0", Vec::new()), Arc::new(everyone())).await);
    }
    let mut connections = Vec::new();
    for peer in &peers {
        let locators = local.local();
        let (dialed, accepted) = tokio::join!(peer.dial(key("node-a"), &locators), local.accept());
        connections.push((dialed.expect("dialed the local endpoint"), accepted.expect("accepted by the local endpoint")));
    }
    let mut events = local.events();
    let only_global = peers[0].members().own().now().expect("signed");
    for round in 0..3 {
        let global = endpoint_with("node-a", homed("127.0.0.1:0", vec![pinned(&relay, "relay")]), Arc::new(everyone())).await;
        home_at(&global, &relay.url, Duration::from_secs(10)).await;
        until(Duration::from_secs(10), "the global endpoint served by its relay", || relay.served.times("node-a") > round).await;
        assert!(matches!(global.members().take(&only_global), Ok(Taken::Kept)));
        assert!(global.members().get(&key("node-b")).is_ok() && local.members().get(&key("node-b")).is_err(), "each its own table");
        assert!(matches!(local.dial(key("node-b"), &[]).await, Err(Error::NoLocator { .. })), "the local endpoint finds nothing in the global table");
        assert!(local.relays().is_empty() && local.home().is_none());
        if round < 2 {
            global.close().await;
        }
    }
    for ((dialed, accepted), name) in connections.iter().zip(names) {
        send_all(dialed, &[name.as_bytes().to_vec()]).await;
        assert_eq!(receive_all(accepted).await, vec![name.as_bytes().to_vec()]);
        send_all(accepted, &[b"back".to_vec()]).await;
        assert_eq!(receive_all(dialed).await, vec![b"back".to_vec()]);
    }
    let published = drained(&mut events).await;
    let foreign: Vec<&Event> = published.iter().filter(|event| !matches!(event, Event::Path { key: peer, route: Route::Direct(_) } if names.iter().any(|name| key(name) == *peer))).collect();
    assert!(foreign.is_empty(), "the local endpoint published nothing of the global one: {foreign:?}");
}

/// FR-001, FR-014: an announced relay is refused, typed, when no rule of the direction `relay` allows
/// it, and when its member's chain does not grant it the role `relay`; neither is listed or used.
#[tokio::test(flavor = "multi_thread")]
async fn an_announced_relay_not_allowed_is_refused() {
    let serving = |url: &str| Options { listen: "127.0.0.1:0".parse().unwrap(), serves: Some(RelayUrl::parse(url).expect("a URL")), ..Options::default() };
    let relay = endpoint_with("member-relay", serving("https://127.0.0.10:1"), Arc::new(everyone())).await;
    let member = endpoint_with("node-b", serving("https://127.0.0.11:1"), Arc::new(everyone())).await;
    let node = endpoint_with("node-c", homed("127.0.0.1:0", Vec::new()), Arc::new(everyone())).await;
    let mut events = node.events();
    for from in [&relay, &member] {
        assert!(matches!(node.members().take(&from.members().own().now().expect("signed")), Ok(Taken::Kept)));
    }
    let mut refused = Vec::new();
    while refused.len() < 2 {
        refused.push(
            event(&mut events, Duration::from_secs(5), "a relay refused", |event| match event {
                Event::Relay { announced: Announced::Refused(error), .. } => Some(error),
                _ => None,
            })
            .await,
        );
    }
    assert!(refused.iter().any(|error| matches!(error, crate::relay::Error::Judged { key: k, refused, .. } if *k == key("member-relay") && refused.code() == crate::access::NO_RULE)), "{refused:?}");
    assert!(refused.iter().any(|error| matches!(error, crate::relay::Error::NotRelay { key: k, .. } if *k == key("node-b"))), "{refused:?}");
    assert!(node.relays().is_empty());
}

/// Edge case 1, FR-002, FR-014: a peer at home at a relay that is none of this node's dial relays, whose
/// locators do not answer — it listens on IPv4 alone, this node on IPv6 alone —, is not reached: the dial
/// fails when the opening time is up, naming the peer's relays and this node's dial relays.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_with_no_relay_in_common_is_unreachable() {
    let relay = stock("relay", "127.0.0.12").await;
    let b = endpoint_with("node-b", homed("127.0.0.1:0", vec![pinned(&relay, "relay")]), Arc::new(lists())).await;
    let alone = Options { listen: "[::1]:0".parse().unwrap(), opening: Duration::from_secs(2), ..Options::default() };
    let a = endpoint_with("node-a", alone, Arc::new(lists())).await;
    home_at(&b, &relay.url, Duration::from_secs(10)).await;
    hand_over(&b, "node-b", &a, &RelayRef::Key(key("relay"))).await;
    let error = within(Duration::from_secs(10), "the dial's end", a.dial(key("node-b"), &[])).await.expect_err("no path to node-b");
    let named = [RelayRef::Key(key("relay"))];
    assert!(matches!(&error, Error::Relay(crate::relay::Error::Unreachable { key: peer, peer: relays, dial }) if *peer == key("node-b") && relays.0 == named && dial.0.is_empty()), "{error}");
    assert!(!relay.served.saw("node-a"), "node-a went through no relay");
}
