//! The tests of the default admission policy (spec 003): the rules, every direction, selector and role;
//! the qualifiers and a path that moves; the revocations, before any rule; and the revocation lists,
//! over the throwaway keys, chains and lists `scripts/chain.sh testset` makes with openssl — and lists
//! this file writes and signs itself, which one test proves the same bytes as openssl's.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::*;
use crate::admission::{Purpose, Side};
use crate::chain::tests::{chain, key, text};
use crate::chain::LinkId;
use crate::identity::{hex_bytes, IdentityKey};
use crate::cose::cbor;
use crate::order::Order;

/// The names of the throwaway nodes the rules are tried on: a member under an anchor, in `staff`; a
/// member under the root; a relay; a member and relay; a member of another network.
const NAMES: [&str; 5] = ["node-a", "direct", "relay", "member-relay", "stranger"];

/// The directions a connection is judged in.
const DIRECTIONS: [Direction; 5] = [Direction::Control, Direction::In, Direction::Out, Direction::Relay, Direction::Introduce];

/// The path on which candidates come, unless a test moves it.
fn direct(address: &str) -> Path {
    Path::Direct(address.parse().expect("an address and a port"))
}

/// The candidate `name` for a connection of `direction`, asking for the test set's root, on `path`.
fn candidate(name: &str, direction: Direction, path: Path) -> Candidate {
    let (purpose, side) = match direction {
        Direction::Control => (Purpose::Members, Side::Dialing),
        Direction::In => (Purpose::Application { version: 1 }, Side::Accepting),
        Direction::Out => (Purpose::Application { version: 1 }, Side::Dialing),
        Direction::Relay => panic!("a relay is judged by judge_relay, never admitted"),
        Direction::Introduce => (Purpose::Introduce, Side::Accepting),
    };
    Candidate::new(key(name), chain(name), key("root"), purpose, side, path)
}

/// The policy for the test set's root, with `rules`, the other network's root matched by `any-root`.
fn policy(rules: Vec<Rule>) -> Access {
    Access::new(key("root"), vec![key("other-root")], rules, Blacklist::default())
}

/// The rule of `direction` with the selectors written as `selectors`, unqualified.
fn rule(direction: Direction, selectors: &[String]) -> Rule {
    let selectors = selectors.iter().map(|text| text.parse().unwrap_or_else(|error| panic!("{text}: {error}"))).collect();
    Rule::new(direction, selectors, None, Vec::new()).expect("a rule")
}

/// The group `access` admits `name` into in `direction` on a direct path — none for a relay —, or the
/// code it refuses it with.
fn judged(access: &Access, name: &str, direction: Direction) -> Result<Option<String>, u16> {
    if direction == Direction::Relay {
        return access.judge_relay(&key(name), &chain(name)).map(|()| None).map_err(|refused| refusal(&refused).code());
    }
    let candidate = candidate(name, direction, direct("192.0.2.1:7523"));
    access.admit(&candidate, Box::new(|_| {})).map(|(group, _)| group.map(|group| group.as_str().to_string())).map_err(|refused| refused.code())
}

/// The verdicts a watched connection hears, as short texts, and the callback that records them.
fn heard() -> (Arc<Mutex<Vec<String>>>, OnVerdict) {
    let heard = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&heard);
    let on: OnVerdict = Box::new(move |verdict| {
        let said = match verdict {
            Verdict::Revoked(refused) => format!("revoked {}", refused.code()),
            Verdict::Regrouped(group) => format!("regrouped {group:?}"),
        };
        kept.lock().expect("the verdicts").push(said);
    });
    (heard, on)
}

/// Every order of `items`.
pub(crate) fn orders<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
    if items.len() <= 1 {
        return vec![items.to_vec()];
    }
    let mut all = Vec::new();
    for (place, item) in items.iter().enumerate() {
        let mut rest = items.to_vec();
        rest.remove(place);
        for mut order in orders(&rest) {
            order.insert(0, item.clone());
            all.push(order);
        }
    }
    all
}

/// FR-007 to FR-009, SC-003: every selector in every direction matches exactly the keys it names — a
/// chain selector only a leaf granted `member` for control, in and out, `relay` for the relay
/// direction; `key:` and `anyone` whatever the roles —, and a rule of one direction allows nothing in
/// another.
#[test]
fn every_selector_asks_its_role_in_its_direction() {
    let everyone: &[&str] = &NAMES;
    // A selector, the names it admits as members, and the names it admits as relays.
    let table: [(String, &[&str], &[&str]); 6] = [
        (format!("root:{}", key("root")), &["node-a", "direct", "member-relay"], &["relay", "member-relay"]),
        (format!("authority:{} depth 1", key("anchor")), &["node-a"], &[]),
        ("group:staff".to_string(), &["node-a"], &[]),
        (format!("key:{}", key("relay")), &["relay"], &["relay"]),
        ("any-root".to_string(), &["node-a", "direct", "member-relay", "stranger"], &["relay", "member-relay"]),
        ("anyone".to_string(), everyone, everyone),
    ];
    for direction in DIRECTIONS {
        for (selector, members, relays) in &table {
            let access = policy(vec![rule(direction, std::slice::from_ref(selector))]);
            let allowed = if direction == Direction::Relay { relays } else { members };
            for name in NAMES {
                let outcome = judged(&access, name, direction);
                assert_eq!(outcome.is_ok(), allowed.contains(&name), "{selector} in {direction}: {name} {outcome:?}");
                assert!(outcome.is_ok() || outcome == Err(NO_RULE), "{selector} in {direction}: {name} {outcome:?}");
            }
            for other in DIRECTIONS.into_iter().filter(|other| *other != direction) {
                for name in NAMES {
                    assert_eq!(judged(&access, name, other), Err(NO_RULE), "{selector} in {direction}, judged in {other}: {name}");
                }
            }
        }
    }
}

/// FR-007: a peer is admitted into the first group its leaf's link grants as its chain validates to the
/// network's root, or into none — a key outside the network, or one granted no group.
#[test]
fn the_group_comes_from_the_chain_to_the_root() {
    let access = policy(vec![rule(Direction::In, &["anyone".to_string()])]);
    assert_eq!(judged(&access, "node-a", Direction::In), Ok(Some("staff".to_string())));
    assert_eq!(judged(&access, "node-b", Direction::In), Ok(Some("lab".to_string())));
    assert_eq!(judged(&access, "node-c", Direction::In), Ok(Some("staff".to_string())));
    assert_eq!(judged(&access, "direct", Direction::In), Ok(None));
    assert_eq!(judged(&access, "stranger", Direction::In), Ok(None));
}

/// SC-003: the rules allow and never deny, so every order of the same rules judges every key in every
/// direction alike.
#[test]
fn the_order_of_the_rules_never_matters() {
    let rules = vec![
        rule(Direction::In, &[format!("root:{}", key("root"))]),
        rule(Direction::Out, &[format!("key:{}", key("relay")), "group:staff".to_string()]),
        rule(Direction::Control, &["any-root".to_string()]),
        rule(Direction::Relay, &[format!("authority:{} depth 1", key("root"))]),
    ];
    let judgements = |access: &Access| -> Vec<Result<Option<String>, u16>> { DIRECTIONS.iter().flat_map(|direction| NAMES.iter().map(move |name| judged(access, name, *direction))).collect() };
    let first = judgements(&policy(rules.clone()));
    assert!(first.iter().any(Result::is_ok) && first.iter().any(Result::is_err), "{first:?}");
    for order in orders(&rules) {
        assert_eq!(judgements(&policy(order)), first);
    }
}

/// FR-011: a rule's qualifiers all hold — the path direct or relayed, the peer's outer address in one
/// of the networks named, an IPv4 address mapped into IPv6 read as IPv4 —; a path cygnus cannot place
/// satisfies none; a relay rule takes none, and a network's host bits must be zero.
#[test]
fn qualifiers_ask_for_the_path() {
    let anyone = vec!["anyone".parse().expect("a selector")];
    let underlay = vec!["192.0.2.0/24".parse().expect("a network"), "2001:db8::/32".parse().expect("a network")];
    let direct_in = policy(vec![Rule::new(Direction::In, anyone.clone(), Some(Via::Direct), underlay.clone()).expect("a rule")]);
    let relayed = policy(vec![Rule::new(Direction::In, anyone.clone(), Some(Via::Relay), Vec::new()).expect("a rule")]);
    let somewhere = policy(vec![Rule::new(Direction::In, anyone.clone(), None, underlay.clone()).expect("a rule")]);
    let admitted = |access: &Access, path: Path| access.admit(&candidate("node-a", Direction::In, path), Box::new(|_| {})).map(|_| ()).map_err(|refused| refused.code());
    for (path, direct_ok, relayed_ok) in [
        (direct("192.0.2.1:7523"), true, false),
        (direct("[::ffff:192.0.2.9]:7523"), true, false),
        (direct("[2001:db8::1]:7523"), true, false),
        (direct("198.51.100.1:7523"), false, false),
        (direct("[2001:db9::1]:7523"), false, false),
        (Path::Relayed, false, true),
        (Path::Unknown, false, false),
    ] {
        assert_eq!(admitted(&direct_in, path), if direct_ok { Ok(()) } else { Err(NO_RULE) }, "{path:?}");
        assert_eq!(admitted(&somewhere, path), if direct_ok { Ok(()) } else { Err(NO_RULE) }, "{path:?}");
        assert_eq!(admitted(&relayed, path), if relayed_ok { Ok(()) } else { Err(NO_RULE) }, "{path:?}");
    }
    assert!(matches!(Rule::new(Direction::Relay, anyone.clone(), Some(Via::Direct), Vec::new()), Err(Error::Rule { .. })));
    assert!(matches!(Rule::new(Direction::Relay, anyone, None, underlay), Err(Error::Rule { .. })));
    assert!(matches!(Rule::new(Direction::In, Vec::new(), None, Vec::new()), Err(Error::Rule { .. })));
    for wrong in ["192.0.2.1/24", "192.0.2.0/33", "2001:db8::/129", "192.0.2.0", "here/8"] {
        assert!(matches!(wrong.parse::<Prefix>(), Err(Error::Prefix { .. })), "{wrong}");
    }
    let everything: Prefix = "0.0.0.0/0".parse().expect("a network");
    assert!(everything.contains("203.0.113.5".parse().expect("an address")) && !everything.contains("2001:db8::1".parse().expect("an address")));
}

/// FR-011, FR-012: an open connection is judged again when its path moves and when the rules change,
/// revoked once it is no longer allowed, and stays revoked; a hold let go is judged no more.
#[test]
fn a_connection_is_judged_again_as_its_path_moves() {
    let underlay = vec!["192.0.2.0/24".parse().expect("a network")];
    let access = policy(vec![Rule::new(Direction::In, vec![Selector::Anyone], Some(Via::Direct), underlay).expect("a rule")]);
    let (moving, on) = heard();
    let (_, hold) = access.admit(&candidate("node-a", Direction::In, direct("192.0.2.1:7523")), on).expect("admitted");
    hold.moved(&direct("192.0.2.7:9000"));
    assert!(moving.lock().unwrap().is_empty());
    hold.moved(&Path::Relayed);
    hold.moved(&direct("192.0.2.1:7523"));
    assert_eq!(*moving.lock().unwrap(), ["revoked 1"]);
    let (changed, on) = heard();
    let (_, kept) = access.admit(&candidate("node-b", Direction::In, direct("192.0.2.2:7523")), on).expect("admitted");
    let (gone, on) = heard();
    let (_, dropped) = access.admit(&candidate("node-c", Direction::In, direct("192.0.2.3:7523")), on).expect("admitted");
    drop(dropped);
    access.set_rules(vec![rule(Direction::Out, &["anyone".to_string()])]);
    assert_eq!(*changed.lock().unwrap(), ["revoked 1"]);
    assert!(gone.lock().unwrap().is_empty());
    assert_eq!(*moving.lock().unwrap(), ["revoked 1"]);
    drop(kept);
}

/// FR-002, FR-014: the revocations come first and always win — the key, any link of the chain, or any
/// key that signed one —, then the network, then the rules.
#[test]
fn revocations_come_before_the_rules() {
    let access = policy(vec![rule(Direction::In, &["anyone".to_string()])]);
    let anchors_link = chain("node-a").links()[1].id();
    for (blacklist, revoked) in [
        (Blacklist::new([key("node-a")], []), &["node-a"][..]),
        (Blacklist::new([], [anchors_link]), &["node-a", "node-b"][..]),
        (Blacklist::new([key("anchor")], []), &["node-a", "node-b"][..]),
        (Blacklist::new([key("root")], []), &["node-a", "node-b", "node-c", "direct"][..]),
    ] {
        access.set_blacklist(blacklist);
        for name in ["node-a", "node-b", "node-c", "direct", "stranger"] {
            let expected = if revoked.contains(&name) { Err(REVOKED) } else { Ok(()) };
            assert_eq!(judged(&access, name, Direction::In).map(|_| ()), expected, "{name}");
        }
    }
    access.set_blacklist(Blacklist::new([key("node-a")], []));
    let elsewhere = |name: &str| Candidate::new(key(name), chain(name), key("other-root"), Purpose::Application { version: 1 }, Side::Accepting, direct("192.0.2.1:1"));
    assert_eq!(access.admit(&elsewhere("node-a"), Box::new(|_| {})).map(|_| ()).unwrap_err().code(), REVOKED);
    let refused = access.admit(&elsewhere("node-b"), Box::new(|_| {})).map(|_| ()).unwrap_err();
    assert_eq!(refused.code(), NO_RULE);
    assert!(refused.reason().contains("network"), "{}", refused.reason());
}

/// FR-019, spec 004 FR-052: a peer the node dials may be of a network the dial names, when the policy
/// declares its root and a rule of `out` allows it; the same peer is refused in any other direction, and
/// a network the policy does not declare is refused on every side.
#[test]
fn a_dial_may_name_a_declared_network() {
    let access = policy(vec![rule(Direction::Out, &[format!("key:{}", key("stranger"))]), rule(Direction::In, &[format!("key:{}", key("stranger"))])]);
    let asked = |network: &str, direction: Direction| {
        let (purpose, side) = if direction == Direction::Out { (Purpose::Application { version: 1 }, Side::Dialing) } else { (Purpose::Application { version: 1 }, Side::Accepting) };
        let candidate = Candidate::new(key("stranger"), chain("stranger"), key(network), purpose, side, direct("192.0.2.1:1"));
        access.admit(&candidate, Box::new(|_| {})).map(|(group, _)| group)
    };
    assert_eq!(asked("other-root", Direction::Out).map_err(|refused| refused.code()), Ok(None), "a declared root, dialled");
    let refused = asked("other-root", Direction::In).unwrap_err();
    assert!(refused.code() == NO_RULE && refused.reason().contains("network"), "the same network, accepted: {}", refused.reason());
    let refused = asked("admin-root", Direction::Out).unwrap_err();
    assert!(refused.code() == NO_RULE && refused.reason().contains("network"), "a root not declared: {}", refused.reason());
    let unruled = policy(Vec::new());
    let candidate = Candidate::new(key("stranger"), chain("stranger"), key("other-root"), Purpose::Application { version: 1 }, Side::Dialing, direct("192.0.2.1:1"));
    assert_eq!(unruled.admit(&candidate, Box::new(|_| {})).map(|_| ()).unwrap_err().code(), NO_RULE, "no rule of out");
}

/// FR-018: the introduction protocol's connections are judged by `introduce`, on either side, and
/// refused with no rule; a candidate carries its introducer for the policy to read (FR-020).
#[test]
fn introductions_are_judged_by_their_own_direction() {
    let access = policy(vec![rule(Direction::Introduce, &[format!("key:{}", key("node-a"))])]);
    for side in [Side::Accepting, Side::Dialing] {
        let judged = |name: &str| access.admit(&Candidate::new(key(name), chain(name), key("root"), Purpose::Introduce, side, direct("192.0.2.1:1")), Box::new(|_| {})).map(|_| ()).map_err(|refused| refused.code());
        assert_eq!(judged("node-a"), Ok(()), "{side:?}");
        assert_eq!(judged("node-b"), Err(NO_RULE), "{side:?}");
    }
    let candidate = Candidate::new(key("node-b"), chain("node-b"), key("root"), Purpose::Application { version: 1 }, Side::Accepting, direct("192.0.2.1:1"));
    assert_eq!(candidate.introduced(), None);
    assert_eq!(candidate.introduced_by(Some(key("node-a"))).introduced(), Some(key("node-a")));
}

/// The bytes of the test set's revocation list `name` (its `.revocations`, in hexadecimal).
pub(crate) fn list(name: &str) -> Vec<u8> {
    hex_bytes(text(&format!("{name}.revocations")).trim()).unwrap_or_else(|| panic!("{name}.revocations is not hexadecimal"))
}

/// FR-010, US2: a list is taken from a signer only when it is newer than the one it holds from it, and
/// replaces it whole; the revocations in force are the union of each signer's newest list; every open
/// connection is judged again at once.
#[test]
fn the_newest_list_of_each_signer_is_held() {
    let access = policy(vec![rule(Direction::In, &["anyone".to_string()])]);
    let (node_b, on) = heard();
    let (_, _hold) = access.admit(&candidate("node-b", Direction::In, direct("192.0.2.2:1")), on).expect("admitted");
    access.take_list(&list("revoke-anchor")).expect("taken");
    assert_eq!((judged(&access, "node-a", Direction::In), judged(&access, "node-b", Direction::In)), (Err(REVOKED), Err(REVOKED)));
    assert_eq!(*node_b.lock().unwrap(), ["revoked 2"]);
    access.take_list(&list("revoke-node-b")).expect("taken");
    assert_eq!((judged(&access, "node-a", Direction::In).is_ok(), judged(&access, "node-b", Direction::In)), (true, Err(REVOKED)));
    assert!(matches!(access.take_list(&list("revoke-older")), Err(Error::ListNotNewer { .. })));
    assert!(matches!(access.take_list(&list("revoke-node-b")), Err(Error::ListNotNewer { .. })));
    access.take_list(&list("revoke-node-c")).expect("taken");
    for (name, expected) in [("node-b", Err(REVOKED)), ("node-c", Err(REVOKED)), ("deep-leaf", Err(REVOKED)), ("node-a", Ok(()))] {
        assert_eq!(judged(&access, name, Direction::In).map(|_| ()), expected, "{name}");
    }
    assert_eq!(access.lists().len(), 2);
    access.take_list(&list("revoke-nothing")).expect("an empty list is taken");
    assert!(judged(&access, "node-b", Direction::In).is_ok());
    let held: Vec<Order> = access.lists().iter().map(RevocationList::order).collect();
    assert_eq!(held, [Order { epoch: 2, count: 0 }, Order { epoch: 7, count: 1 }]);
    assert_eq!(access.revoked().len(), 2);
}

/// FR-010: a list of another network, by a key not granted `lists` by a chain to the root, by the root
/// itself, or whose signature does not verify is refused, saying why, and changes nothing.
#[test]
fn a_list_is_refused_saying_why() {
    let access = policy(Vec::new());
    assert!(matches!(access.take_list(&list("revoke-elsewhere")), Err(Error::ListNetwork { .. })));
    assert!(matches!(access.take_list(&list("revoke-by-member")), Err(Error::ListSigner { .. })));
    assert!(matches!(access.take_list(&list("revoke-by-stranger")), Err(Error::ListSigner { .. })));
    assert!(matches!(access.take_list(&list("revoke-by-root")), Err(Error::ListClaim { claim, .. }) if claim == "cy-chain"));
    assert!(matches!(access.take_list(&list("revoke-unsigned")), Err(Error::ListSignature { .. })));
    assert!(matches!(access.take_list(&vec![0; MAX_LIST + 1]), Err(Error::ListTooLarge { found }) if found == MAX_LIST + 1));
    assert!(matches!(access.take_list(&[0xff]), Err(Error::ListEncoding { .. })));
    let link = hex_bytes(text("node-a.link").trim()).expect("a link");
    assert!(matches!(access.take_list(&link), Err(Error::ListHeader { .. })));
    assert!(access.lists().is_empty() && access.revoked().is_empty());
}

/// The head of an item of type `major` and argument `argument`, alone: an unsigned integer (0), a
/// negative one (1), or the head of a longer item.
fn cb_head(major: u8, argument: u64) -> Vec<u8> {
    let mut out = Vec::new();
    cbor::write_head(&mut out, major, argument);
    out
}

/// `bytes` as a CBOR byte string.
fn cb_bytes(bytes: &[u8]) -> Vec<u8> {
    cbor::bytes(bytes)
}

/// `text` as a CBOR text string.
fn cb_text(text: &str) -> Vec<u8> {
    cbor::text(text)
}

/// `items`, each already CBOR, as a CBOR array.
fn cb_array(items: &[Vec<u8>]) -> Vec<u8> {
    cbor::array(items)
}

/// The `entries`, each key and value already CBOR, as a CBOR map in the deterministic order.
fn cb_map(entries: Vec<(Vec<u8>, Vec<u8>)>) -> Vec<u8> {
    cbor::map(entries)
}

/// The claims of a list for `network`, of `order`, revoking `keys` and `links`, by the signer of
/// `chain` — each list left out when empty, as cygnus's tooling writes them.
fn claims(network: &PublicKey, order: (u64, u64), keys: &[PublicKey], links: &[LinkId], chain: &Chain) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut claims = vec![
        (cb_text("cy-network"), cb_bytes(&network.to_bytes())),
        (cb_text("cy-order"), cb_array(&[cb_head(0, order.0), cb_head(0, order.1)])),
        (cb_text("cy-chain"), cb_bytes(&chain.to_bytes())),
    ];
    if !keys.is_empty() {
        claims.push((cb_text("cy-keys"), cb_array(&keys.iter().map(|key| cb_bytes(&key.to_bytes())).collect::<Vec<_>>())));
    }
    if !links.is_empty() {
        claims.push((cb_text("cy-links"), cb_array(&links.iter().map(|link| cb_bytes(&link.to_bytes())).collect::<Vec<_>>())));
    }
    claims
}

/// The revocation list of `claims`, signed by the throwaway node `signer` with ed25519-dalek.
fn signed(signer: &str, claims: Vec<(Vec<u8>, Vec<u8>)>) -> Vec<u8> {
    let protected = cb_map(vec![(cb_head(0, 1), cb_head(1, 7)), (cb_head(0, 16), cb_text("cygnus-revocations-v1"))]);
    let payload = cb_map(claims);
    let structure = cb_array(&[cb_text("Signature1"), cb_bytes(&protected), cb_bytes(&[]), cb_bytes(&payload)]);
    let key = IdentityKey::from_pkcs8_pem(&text(&format!("{signer}.key.pem"))).expect("a key");
    [vec![0xd2], cb_head(4, 4), cb_bytes(&protected), cb_map(Vec::new()), cb_bytes(&payload), cb_bytes(&key.sign(&structure))].concat()
}

/// Spec 007, FR-015, FR-019: a list is judged as it would be taken, and nothing kept; every list taken
/// from then on — from the replication or from the application — is offered on, once, in the order
/// taken, and none refused; a subscriber that falls behind is given every list held again.
#[tokio::test]
async fn lists_are_judged_and_offered_on() {
    let access = policy(vec![rule(Direction::In, &["anyone".to_string()])]);
    let mut offered = access.offered();
    assert!(access.judge_list(&list("revoke-node-b")).is_ok());
    assert!(access.lists().is_empty() && judged(&access, "node-b", Direction::In).is_ok(), "judging keeps nothing");
    access.take_list(&list("revoke-node-b")).expect("taken");
    assert!(matches!(access.judge_list(&list("revoke-node-b")), Err(Error::ListNotNewer { .. })));
    assert!(matches!(access.judge_list(&list("revoke-older")), Err(Error::ListNotNewer { .. })));
    assert!(matches!(access.judge_list(&list("revoke-elsewhere")), Err(Error::ListNetwork { .. })));
    assert!(matches!(access.judge_list(&list("revoke-unsigned")), Err(Error::ListSignature { .. })));
    assert!(access.take_list(&list("revoke-older")).is_err());
    access.take_list(&list("revoke-node-c")).expect("taken");
    assert_eq!(offered.next().await, Some(list("revoke-node-b")));
    assert_eq!(offered.next().await, Some(list("revoke-node-c")));
    assert!(tokio::time::timeout(Duration::from_millis(50), offered.next()).await.is_err(), "a refused list is not offered");
    let lists_1 = chain("lists-1");
    for count in 0..80 {
        access.take_list(&signed("lists-1", claims(&key("root"), (10, count), &[], &[], &lists_1))).expect("taken");
    }
    let mut again = Vec::new();
    while let Ok(Some(list)) = tokio::time::timeout(Duration::from_millis(50), offered.next()).await {
        again.push(list);
    }
    let held: Vec<Vec<u8>> = access.lists().iter().map(|list| list.to_bytes().to_vec()).collect();
    assert_eq!(again, held, "every list held, after falling behind");
}

/// FR-010, US2: a list openssl signed is byte for byte the list ed25519-dalek signs from the same
/// claims — the tooling and the code read one format.
#[test]
fn openssl_and_dalek_sign_the_same_list() {
    let root = key("root");
    let by_dalek = signed("lists-1", claims(&root, (1, 2), &[key("node-b")], &[], &chain("lists-1")));
    assert_eq!(by_dalek, list("revoke-node-b"));
    let anchors_link = chain("node-a").links()[1].id();
    let by_dalek = signed("lists-1", claims(&root, (1, 1), &[], &[anchors_link], &chain("lists-1")));
    assert_eq!(by_dalek, list("revoke-anchor"));
    let parsed = RevocationList::from_bytes(&by_dalek).expect("a list");
    assert_eq!((parsed.network(), parsed.order(), parsed.links(), parsed.signer()), (root, Order { epoch: 1, count: 1 }, &[anchors_link][..], key("lists-1")));
}

/// FR-010 and the table *The bytes of a revocation list*: a claim no one names, one missing, an empty
/// or repeated entry, more than 1 024 entries, a key cygnus refuses, an order that is not two numbers,
/// a chain that does not read — each refused before its signature is believed.
#[test]
fn a_list_out_of_its_shape_is_refused() {
    let (root, signer) = (key("root"), chain("lists-1"));
    let base = || claims(&root, (1, 1), &[key("node-a")], &[], &signer);
    let with = |claim: &str, value: Vec<u8>| -> Vec<u8> {
        let mut claims: Vec<_> = base().into_iter().filter(|(key, _)| *key != cb_text(claim)).collect();
        claims.push((cb_text(claim), value));
        signed("lists-1", claims)
    };
    let without = |claim: &str| signed("lists-1", base().into_iter().filter(|(key, _)| *key != cb_text(claim)).collect());
    let refused = |bytes: Vec<u8>| RevocationList::from_bytes(&bytes).expect_err("a list out of its shape");
    let claim_of = |error: Error| match error {
        Error::ListClaim { claim, .. } => claim,
        other => panic!("{other}"),
    };
    assert_eq!(claim_of(refused(with("cy-extra", cb_head(0, 1)))), "cy-extra");
    assert_eq!(claim_of(refused(without("cy-order"))), "cy-order");
    assert_eq!(claim_of(refused(without("cy-network"))), "cy-network");
    assert_eq!(claim_of(refused(with("cy-keys", cb_array(&[])))), "cy-keys");
    let twice = cb_bytes(&key("node-a").to_bytes());
    assert_eq!(claim_of(refused(with("cy-keys", cb_array(&[twice.clone(), twice])))), "cy-keys");
    assert_eq!(claim_of(refused(with("cy-order", cb_array(&[cb_head(0, 1), cb_head(0, 1), cb_head(0, 1)])))), "cy-order");
    assert_eq!(claim_of(refused(with("cy-order", cb_array(&[cb_head(0, 1), cb_head(1, 0)])))), "cy-order");
    assert_eq!(claim_of(refused(with("cy-links", cb_array(&[cb_bytes(&[0; 15])])))), "cy-links");
    let many = |count: usize, from: u32| (from..from + count as u32).map(|n| cb_bytes(&[&n.to_be_bytes()[..], &[1; 28]].concat())).collect::<Vec<_>>();
    assert_eq!(claim_of(refused(with("cy-keys", cb_array(&many(MAX_ENTRIES + 1, 0))))), "cy-keys");
    let links: Vec<_> = (0..600u32).map(|n| cb_bytes(&[&n.to_be_bytes()[..], &[2; 12]].concat())).collect();
    let mut over = base();
    over.retain(|(key, _)| *key != cb_text("cy-keys"));
    over.push((cb_text("cy-keys"), cb_array(&many(500, 0))));
    over.push((cb_text("cy-links"), cb_array(&links)));
    assert_eq!(claim_of(refused(signed("lists-1", over))), "cy-links");
    let small_order = cb_bytes(&[&[1][..], &[0; 31]].concat());
    assert!(matches!(refused(with("cy-keys", cb_array(&[small_order]))), Error::ListKey { .. }));
    assert!(matches!(refused(with("cy-chain", cb_bytes(&[0x81]))), Error::ListChain { .. }));
    assert!(RevocationList::from_bytes(&signed("lists-1", base())).is_ok());
}

/// FR-010: a network holds the lists of at most 16 signers; a seventeenth is refused, naming the bound,
/// and a signer already held still replaces its list.
#[test]
fn seventeen_signers_are_one_too_many() {
    let access = policy(Vec::new());
    for n in 1..=MAX_SIGNERS {
        access.take_list(&list(&format!("many-{n:02}"))).unwrap_or_else(|error| panic!("many-{n:02}: {error}"));
    }
    assert!(matches!(access.take_list(&list("many-17")), Err(Error::ListSigners { .. })));
    let newer = signed("many-01", claims(&key("root"), (1, 1), &[key("node-a")], &[], &chain("many-01")));
    access.take_list(&newer).expect("a held signer's newer list");
    assert_eq!((access.lists().len(), judged(&policy(Vec::new()), "node-a", Direction::In)), (MAX_SIGNERS, Err(NO_RULE)));
    assert!(access.revoked().contains(&key("node-a")));
}

/// FR-015, US2 scenario 4: a list that revokes its own signer, the network's root, a key that issued
/// on its signer's chain, or a link of that chain is refused whole before it is held, saying which and
/// what it is there, and changes nothing; a list naming another signer's path is still taken.
#[test]
fn a_list_naming_its_own_path_is_refused() {
    let access = policy(vec![rule(Direction::In, &["anyone".to_string()])]);
    let path = chain("lists-3");
    let anchor = path.links()[1].id();
    let own = path.links()[0].id();
    let cases: [(&[PublicKey], &[LinkId], Revocation, &str); 5] = [
        (&[key("lists-3")], &[], Revocation::Key(key("lists-3")), "its own signer"),
        (&[key("direct"), key("root")], &[], Revocation::Key(key("root")), "the network's root"),
        (&[key("lists-anchor")], &[], Revocation::Key(key("lists-anchor")), "an issuer on its signer's chain"),
        (&[], &[anchor], Revocation::Link(anchor), "a link of its signer's chain"),
        (&[], &[own], Revocation::Link(own), "a link of its signer's chain"),
    ];
    for (keys, links, entry, what) in cases {
        let bytes = signed("lists-3", claims(&key("root"), (1, 1), keys, links, &path));
        match access.take_list(&bytes) {
            Err(Error::ListOwnPath { signer, entry: named, what: said }) => {
                assert_eq!((signer, named, said), (key("lists-3"), entry, what));
            }
            other => panic!("{entry}: {other:?}"),
        }
        assert!(matches!(access.judge_list(&bytes), Err(Error::ListOwnPath { .. })));
        let refused = access.take_list(&bytes).expect_err("refused").to_string();
        assert!(refused.contains(&entry.to_string()) && refused.contains(what), "{refused}");
    }
    assert!(access.lists().is_empty() && access.revoked().is_empty());
    assert!(judged(&access, "direct", Direction::In).is_ok());
    access.take_list(&list("revoke-lists-anchor")).expect("another signer's path is not its own");
}

/// FR-010: a list whose signer's path holds a key or link that another held list revokes is held and
/// counts for nothing, whatever arrives after it; a signer the application revokes says nothing at all,
/// so its lists revoke neither keys nor other signers.
#[test]
fn a_revoked_signer_counts_for_nothing() {
    let access = policy(vec![rule(Direction::In, &["anyone".to_string()])]);
    access.take_list(&list("revoke-direct")).expect("taken");
    assert_eq!(judged(&access, "direct", Direction::In), Err(REVOKED));
    access.take_list(&list("revoke-lists-anchor")).expect("taken");
    assert!(judged(&access, "direct", Direction::In).is_ok(), "the list of a signer under a revoked link still counts");
    let next = signed("lists-3", claims(&key("root"), (2, 0), &[key("direct")], &[], &chain("lists-3")));
    access.take_list(&next).expect("a revoked signer's newer list is held");
    assert!(judged(&access, "direct", Direction::In).is_ok(), "a revoked signer's newer list counts");
    assert_eq!(access.lists().len(), 2);
    // The application revokes lists-1: its list says nothing, and lists-3's counts again.
    access.set_blacklist(Blacklist::new([key("lists-1")], []));
    assert_eq!(judged(&access, "direct", Direction::In), Err(REVOKED));
    access.set_blacklist(Blacklist::default());
    assert!(judged(&access, "direct", Direction::In).is_ok());
}

/// FR-010, the edge cases: two signers that revoke each other both count for nothing, whichever list
/// arrives first — every node holding the same lists counts them alike —; the application settles it
/// by revoking one of them.
#[test]
fn signers_that_revoke_each_other_both_count_for_nothing() {
    let names = ["revoke-node-b", "revoke-node-c", "revoke-lists-2", "revoke-lists-1"];
    let mut outcomes = Vec::new();
    for order in orders(&names) {
        let access = policy(vec![rule(Direction::In, &["anyone".to_string()])]);
        for name in &order {
            // A list older than its signer's held one is refused, whichever came first.
            match access.take_list(&list(name)) {
                Ok(()) | Err(Error::ListNotNewer { .. }) => {}
                Err(error) => panic!("{name}: {error}"),
            }
        }
        let held: Vec<Order> = access.lists().iter().map(RevocationList::order).collect();
        outcomes.push((held.len(), access.revoked().is_empty()));
        assert!(judged(&access, "node-b", Direction::In).is_ok() && judged(&access, "node-c", Direction::In).is_ok(), "{order:?}");
        access.set_blacklist(Blacklist::new([key("lists-2")], []));
        assert!(!access.revoked().contains(&key("lists-1")) && judged(&access, "node-b", Direction::In).is_ok(), "{order:?}");
    }
    assert!(outcomes.iter().all(|outcome| *outcome == (2, true)), "{outcomes:?}");
}

/// Spec 003 FR-017, SC-006: the stable profile's revocation list taken as a list of its network — its
/// signer the lists key with its chain, its order (1, 2), revoking exactly the key `revoked` and the
/// link `30…3f` —, its bytes given back unchanged.
#[test]
fn the_stable_profile_list_is_taken_as_published() {
    use crate::vectors::{file, key, vector};
    for (name, bytes) in file("revocations") {
        assert_eq!(name, "list", "a vector of revocations.hex no test knows: {name}");
        let list = RevocationList::from_bytes(&bytes).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(list.to_bytes(), bytes.as_slice(), "{name} given back");
        let link = LinkId::from_bytes(core::array::from_fn(|at| 0x30 + at as u8));
        assert_eq!((list.network(), list.signer(), list.chain().to_bytes(), list.order()), (key("root"), key("lists"), vector("chain-lists"), Order::new(1, 2)), "{name}: whose, by whom, of which order");
        assert_eq!((list.keys(), list.links()), (&[key("revoked")][..], &[link][..]), "{name}: what it revokes");
        let access = Access::new(key("root"), Vec::new(), Vec::new(), Blacklist::default());
        access.take_list(&bytes).unwrap_or_else(|error| panic!("{name} taken: {error}"));
        assert_eq!(access.lists().iter().map(|held| held.to_bytes().to_vec()).collect::<Vec<_>>(), core::slice::from_ref(&bytes), "{name} held as it came");
    }
}
