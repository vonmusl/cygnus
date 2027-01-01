//! The introductions' suite of the transport (spec 013, US7, FR-020 to FR-024, SC-008): iroh's own
//! relay server, as released, on loopback, and four real endpoints — an asker of one network, an
//! introducer's outer endpoint in that network and its inner one in the member's, and the member, which
//! takes introductions at the relay. The member listens on IPv4 alone and the asker on IPv6 alone, so
//! the relay is the one way between them; the introducer's endpoints reach each side directly. Each
//! test runs its relay at a loopback address of its own, so the tests run side by side.

use std::sync::Arc;
use std::time::{Duration, Instant};

use super::relayed::{event, hand_over, home_at, pinned, stock, until, within, Stock};
use super::*;
use crate::access::{Access, Direction, Rule};
use crate::chain::tests::key;
use crate::config::{Introductions, Options};
use crate::introduce::Why;
use crate::lists::Blacklist;
use crate::members::Taken;
use crate::relay::{RelayRef, Relays};

/// The policy of the network of root `root`, declaring the other roots `roots`, with a rule for each of
/// `rules`: a direction, and the key of the throwaway node it allows — a record taken in the members'
/// table is judged in the direction `control`.
fn policy(root: &str, roots: &[&str], rules: &[(Direction, &str)]) -> Access {
    let rules = rules.iter().map(|(direction, name)| Rule::new(*direction, vec![format!("key:{}", key(name)).parse().expect("a selector")], None, Vec::new()).expect("a rule")).collect();
    Access::new(key(root), roots.iter().map(|root| key(root)).collect(), rules, Blacklist::default())
}

/// The options of a node on `listen` that speaks the introduction protocol, each introduction
/// waiting `wait`.
fn speaking(listen: &str, wait: Duration) -> Options {
    let introductions = Introductions { speaks: true, wait, ..Introductions::default() };
    Options { listen: listen.parse().expect("an address"), introductions, ..Options::default() }
}

/// The four ends of an introduction, the relay, and the member's policy.
struct Four {
    /// The stock relay the member takes introductions at.
    relay: Stock,
    /// The asker, `stranger`, of the network of `other-root`.
    asker: Endpoint,
    /// The introducer's outer endpoint, `node-a`, in the asker's network.
    outer: Arc<Endpoint>,
    /// The introducer's inner endpoint, `node-a`, in the member's network.
    inner: Arc<Endpoint>,
    /// The member, `node-b`, of the network of `root`.
    member: Endpoint,
    /// The member's policy.
    rules: Access,
    /// The introducer, while it lives.
    introducer: Introducer,
}

/// The four ends of an introduction, at a stock relay on `ip`, each introduction waiting `wait`: the
/// member takes introductions there and admits `node-a` to introduce and `stranger` to come in; the
/// introducer's inner endpoint holds the member's record; the asker declares the relay and may dial the
/// member as a member of `root`.
async fn four(ip: &str, wait: Duration) -> Four {
    let relay = stock("relay", ip).await;
    let at = pinned(&relay, "relay");
    let mut taking = speaking("127.0.0.1:0", wait);
    taking.introductions.relays = vec![at.clone()];
    let rules = policy("root", &[], &[(Direction::Introduce, "node-a"), (Direction::In, "stranger")]);
    let member = tests::endpoint_with("node-b", taking, Arc::new(rules.clone())).await;
    let inner = Arc::new(tests::endpoint_with("node-a", speaking("127.0.0.1:0", wait), Arc::new(policy("root", &[], &[(Direction::Introduce, "node-b"), (Direction::Control, "node-b")]))).await);
    let record = member.members().own().now().expect("signed");
    let taken = inner.members().take(&record);
    assert!(matches!(taken, Ok(Taken::Kept)), "the member's record taken by the inner endpoint: {taken:?}");
    let outer_options = Options { network: Some(key("other-root")), ..speaking("[::1]:0", wait) };
    let outer = Arc::new(tests::endpoint_with("node-a", outer_options, Arc::new(policy("other-root", &[], &[(Direction::Introduce, "stranger")]))).await);
    let mut asking = speaking("[::1]:0", wait);
    asking.relays = Relays { home: Vec::new(), dial: Some(vec![at]), measure: false };
    let asker = tests::endpoint_with("stranger", asking, Arc::new(policy("other-root", &["root"], &[(Direction::Introduce, "node-a"), (Direction::Out, "node-b")]))).await;
    let introducer = outer.introduce(Arc::clone(&inner)).expect("both speak the protocol");
    Four { relay, asker, outer, inner, member, rules, introducer }
}

/// The asker of `four` introduced to the member at the relay: the introducer dialed at its outer
/// endpoint's locators.
async fn introduced(four: &Four) -> Introduction {
    let introducing = four.asker.dial_introducer(key("node-a"), &four.outer.local()).await.expect("the introducer reached");
    introducing.introduce(key("node-b"), &four.relay.url).await.expect("introduced")
}

/// The asker of `four` dials the member as `introduction` says, and the member accepts.
async fn meet(four: &Four, introduction: &Introduction) -> (Connection, Connection) {
    let (dialed, accepted) = within(Duration::from_secs(10), "the introduced dial", async { tokio::join!(four.asker.dial_introduced(introduction, Dial::default()), four.member.accept()) }).await;
    (dialed.expect("the member dialed at the relay"), accepted.expect("the asker accepted"))
}

/// Whether the member of `four` is at no relay and its record names none.
fn gone(four: &Four) -> bool {
    four.member.home().is_none() && four.member.members().get(&key("node-b")).is_ok_and(|member| member.relays().is_empty())
}

/// The refusal the peer closed `connection` with, once it is closed, when it is one of the endpoint's.
fn closed_with(connection: &Connection) -> Option<Refusal> {
    match connection.live.link.quic.close_reason()? {
        iroh::endpoint::ConnectionError::ApplicationClosed(close) => Refusal::of_code(close.error_code.into_inner()),
        _ => None,
    }
}

/// US7 scenarios 1 to 3, FR-021, FR-022, FR-024, SC-008, spec 004 FR-052: the asker learns the inner
/// network's members from the introducer, its own key left out; asks for an introduction to one at a
/// relay it declares; the member goes home there, its record naming it, and the introducer names the
/// member's network; the asker dials the member there as a member of that network, in under 5 seconds
/// from the ask; the connection carries messages both ways through the relay, and the member's policy
/// was told the introducer; once it ends, the member leaves the relay within 10 seconds, its record
/// naming none.
#[tokio::test(flavor = "multi_thread")]
async fn an_asker_reaches_a_member_through_an_introducer() {
    let four = four("127.0.0.30", Duration::from_secs(30)).await;
    assert!(gone(&four), "at no relay before the introduction");
    let introducing = four.asker.dial_introducer(key("node-a"), &four.outer.local()).await.expect("the introducer reached");
    assert_eq!(introducing.peer().public_key(), key("node-a"));
    assert_eq!(introducing.members().await.expect("the members"), vec![key("node-b")]);
    let asked = Instant::now();
    let introduction = introducing.introduce(key("node-b"), &four.relay.url).await.expect("introduced");
    assert_eq!((introduction.member(), introduction.network(), introduction.relay()), (key("node-b"), key("root"), &four.relay.url));
    assert_eq!(four.member.home().map(|home| home.url), Some(four.relay.url.clone()), "at home at the relay once it answered");
    until(Duration::from_secs(5), "the member's record names the relay", || four.member.members().get(&key("node-b")).is_ok_and(|member| member.relays() == [RelayRef::Key(key("relay"))])).await;
    let (dialed, accepted) = meet(&four, &introduction).await;
    let reached = asked.elapsed();
    println!("an introduced member reached {reached:?} after the ask");
    assert!(reached < Duration::from_secs(5), "{reached:?}");
    assert_eq!((dialed.peer().public_key(), dialed.peer().network()), (key("node-b"), key("root")));
    assert_eq!((accepted.peer().public_key(), accepted.peer().network()), (key("stranger"), key("root")));
    tests::send_all(&dialed, &[b"introduced".to_vec()]).await;
    assert_eq!(tests::receive_all(&accepted).await, vec![b"introduced".to_vec()]);
    tests::send_all(&accepted, &[b"and back".to_vec()]).await;
    assert_eq!(tests::receive_all(&dialed).await, vec![b"and back".to_vec()]);
    assert!(matches!(dialed.route(), Some(Route::Relay(info)) if info.url == four.relay.url), "through the relay, the one way between them");
    assert!(four.relay.served.saw("node-b") && four.relay.served.saw("stranger"));
    introducing.close();
    dialed.close(0);
    drop((dialed, accepted));
    let ended = Instant::now();
    until(Duration::from_secs(10), "the member left the relay", || gone(&four)).await;
    println!("the member left the relay {:?} after the connection ended", ended.elapsed());
    drop(four.introducer);
}

/// FR-023, US7 scenario 4: while the member takes introductions, a member of its own network that comes
/// through the relay with no introduction is refused before the member's policy reads it, with the code
/// *not introduced*; so is a key of another network introduced to no one, even directly; a member of its
/// own network that comes directly is judged by the policy as before.
#[tokio::test(flavor = "multi_thread")]
async fn an_uninvited_key_is_refused() {
    let four = four("127.0.0.31", Duration::from_secs(30)).await;
    let _introduction = introduced(&four).await;
    let mut events = four.member.events();
    let through = Options { listen: "[::1]:0".parse().unwrap(), relays: Relays { home: Vec::new(), dial: Some(vec![pinned(&four.relay, "relay")]), measure: false }, ..Options::default() };
    let node_c = tests::endpoint_with("node-c", through, Arc::new(policy("root", &[], &[(Direction::Out, "node-b"), (Direction::Control, "node-b")]))).await;
    hand_over(&four.member, "node-b", &node_c, &RelayRef::Key(key("relay"))).await;
    let refused = within(Duration::from_secs(10), "node-c's dial", node_c.dial(key("node-b"), &[])).await.expect_err("not introduced");
    assert_eq!(refused.refusal(), Some(Refusal::NotIntroduced), "{refused}");
    let told = event(&mut events, Duration::from_secs(5), "the refusal published", |event| match event {
        Event::NotAdmitted { refusal, .. } => Some(refusal),
        _ => None,
    })
    .await;
    assert_eq!(told, Some(Refusal::NotIntroduced));
    let other = tests::endpoint_with("other-anchor", Options { listen: "127.0.0.1:0".parse().unwrap(), network: Some(key("root")), ..Options::default() }, Arc::new(tests::everyone())).await;
    let refused = other.dial(key("node-b"), &four.member.local()).await.expect_err("another network's key, introduced to no one");
    assert_eq!(refused.refusal(), Some(Refusal::NotIntroduced), "{refused}");
    let direct = tests::endpoint_with("node-c", Options { listen: "127.0.0.1:0".parse().unwrap(), ..Options::default() }, Arc::new(tests::everyone())).await;
    let refused = direct.dial(key("node-b"), &four.member.local()).await.expect_err("no rule for node-c");
    assert_eq!(refused.refusal(), Some(Refusal::Policy(crate::access::NO_RULE)), "judged by the policy: {refused}");
}

/// FR-020, FR-021, FR-022, FR-024: an introduction at a relay the asker does not declare is refused
/// before anything is asked; one at a relay the member does not list, or to a key the introducer's
/// inner table does not hold, is refused with its reason; an asker no rule of the introducer's allows
/// is refused at admission, and one that does not speak the protocol asks nothing; and once the
/// introducer is dropped — and a later one that took its place —, its outer endpoint serves no request.
#[tokio::test(flavor = "multi_thread")]
async fn introductions_are_refused_with_their_reason() {
    let four = four("127.0.0.32", Duration::from_secs(30)).await;
    let other = stock("relay-b", "127.0.0.33").await;
    let introducing = four.asker.dial_introducer(key("node-a"), &four.outer.local()).await.expect("the introducer reached");
    let refused = introducing.introduce(key("node-b"), &other.url).await.expect_err("a relay the asker does not declare");
    assert!(matches!(&refused, Error::NotDeclared { url } if *url == other.url), "{refused}");
    four.asker.set_relays(Relays { home: Vec::new(), dial: Some(vec![pinned(&four.relay, "relay"), pinned(&other, "relay-b")]), measure: false }).await.expect("declared");
    let why = |error: Error| match error {
        Error::Introduction { why, .. } => why,
        other => panic!("{other}"),
    };
    assert_eq!(why(introducing.introduce(key("node-b"), &other.url).await.expect_err("not listed")), Why::NotListed);
    assert_eq!(why(introducing.introduce(key("node-c"), &four.relay.url).await.expect_err("no such member")), Why::NoSuchMember);
    assert!(gone(&four), "the member went nowhere");
    let unruled = tests::endpoint_with("direct", Options { network: Some(key("other-root")), ..speaking("[::1]:0", Duration::from_secs(30)) }, Arc::new(policy("other-root", &[], &[(Direction::Introduce, "node-a")]))).await;
    let refused = unruled.dial_introducer(key("node-a"), &four.outer.local()).await.expect_err("no rule of the introducer's allows it");
    assert_eq!(refused.refusal(), Some(Refusal::Policy(crate::access::NO_RULE)), "{refused}");
    let plain = tests::endpoint_with("node-c", Options { listen: "[::1]:0".parse().unwrap(), network: Some(key("other-root")), ..Options::default() }, Arc::new(tests::everyone())).await;
    assert!(matches!(plain.dial_introducer(key("node-a"), &four.outer.local()).await, Err(Error::Unspoken)));
    let later = four.outer.introduce(Arc::clone(&four.inner)).expect("both speak the protocol");
    drop(four.introducer);
    assert_eq!(introducing.members().await.expect("the later introducer answers"), [key("node-b")]);
    drop(later);
    assert_eq!(why(introducing.members().await.expect_err("no introducer now")), Why::Unserved);
    assert_eq!(why(introducing.introduce(key("node-b"), &four.relay.url).await.expect_err("no introducer now")), Why::Unserved);
}

/// FR-022, US7 scenario 5, SC-008: an introduction no dial comes for within the wait lapses, and the
/// member, holding none, leaves the relay, its record naming none, within 10 seconds of the wait's end.
#[tokio::test(flavor = "multi_thread")]
async fn an_introduction_lapses_when_no_dial_comes() {
    let four = four("127.0.0.34", Duration::from_secs(1)).await;
    let _introduction = introduced(&four).await;
    home_at(&four.member, &four.relay.url, Duration::from_secs(5)).await;
    let waited = Instant::now();
    until(Duration::from_secs(11), "the member left the relay", || gone(&four)).await;
    println!("a lapsed introduction: the member left {:?} after it answered", waited.elapsed());
}

/// FR-022, US7 scenario 7: the member's policy revoking the introducer ends its introductions and
/// closes the connections they let in with the code *not introduced*; the member leaves the relay.
#[tokio::test(flavor = "multi_thread")]
async fn revoking_the_introducer_ends_its_introductions() {
    let four = four("127.0.0.35", Duration::from_secs(30)).await;
    let introduction = introduced(&four).await;
    let (dialed, accepted) = meet(&four, &introduction).await;
    four.rules.set_rules(policy("root", &[], &[(Direction::In, "stranger")]).rules());
    let ended = within(Duration::from_secs(5), "the introduced connection closed", dialed.closed()).await;
    assert!(matches!(ended, Ended::Failed), "{ended:?}");
    assert_eq!(closed_with(&dialed), Some(Refusal::NotIntroduced));
    drop(accepted);
    until(Duration::from_secs(10), "the member left the relay", || gone(&four)).await;
}
