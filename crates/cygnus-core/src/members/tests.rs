//! Tests of the members' table (spec 007, FR-009, FR-011 to FR-018, FR-020 to FR-022; spec 003, FR-011),
//! over the throwaway keys and chains `scripts/chain.sh testset` makes: records signed with
//! ed25519-dalek, judged by the default policy, taken in every order, revoked, bounded, looked up by key,
//! kept in another store, judged again at the start and timed.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use super::*;
use crate::access::tests::{list, orders};
use crate::access::{Access, Direction, Prefix as Underlay, Rule, Via, NO_RULE, REVOKED};
use crate::chain::tests::key;
use crate::identity::IdentityKey;
use crate::lists::Blacklist;
use crate::order::Timeless;
use crate::record::tests::{fields, signed};

/// Where the node of a test says it is reached, unless the test moves it.
const HOME: &str = "192.0.2.1:7523";

/// `text` as a locator.
fn at(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

/// The rule that admits, for the members' protocol, every member of the test set's root.
fn control() -> Rule {
    Rule::new(Direction::Control, vec![format!("root:{}", key("root")).parse().unwrap()], None, Vec::new()).unwrap()
}

/// The policy for the test set's root, with `rules` and `blacklist`.
fn policy(rules: Vec<Rule>, blacklist: Blacklist) -> Access {
    Access::new(key("root"), Vec::new(), rules, blacklist)
}

/// A store that keeps the records' bytes alone, as a replicated collection does, and reads them back
/// each time it is asked (FR-021).
#[derive(Debug, Default)]
struct Bytes(BTreeMap<PublicKey, Vec<u8>>);

impl Store for Bytes {
    type Held<'a> = Box<Record>;

    /// The record of `key`, read back from its bytes.
    fn get(&self, key: &PublicKey) -> Option<Box<Record>> {
        self.0.get(key).and_then(|bytes| Record::from_stored(bytes).ok()).map(Box::new)
    }

    /// The bytes of `record`, under its key.
    fn keep(&mut self, record: Record) {
        self.0.insert(record.key(), record.to_bytes().to_vec());
    }

    /// The bytes under `key` taken out.
    fn remove(&mut self, key: &PublicKey) {
        self.0.remove(key);
    }

    /// How many records' bytes it holds.
    fn len(&self) -> usize {
        self.0.len()
    }

    /// Its keys, in order.
    fn keys(&self) -> impl Iterator<Item = PublicKey> + '_ {
        self.0.keys().copied()
    }
}

/// The table of the node `name` in the network of `root`, judging by `access`, of at most `bound`
/// records kept in `store`, in use as an endpoint would use it, its own record signed at [`HOME`].
fn table_over<S: Store>(name: &str, root: &str, access: &Access, bound: usize, store: S) -> InUse<S> {
    let credentials = crate::tls::tests::credentials(name);
    let members = Members::bounded(key(root), credentials, Arc::new(access.clone()), Box::new(Timeless::new(0)), bound, store);
    let used = members.used().expect("no other use");
    used.place(&Place { locators: [at(HOME)].to_vec(), ..Place::default() });
    used
}

/// The table of the node `name` in the network of `root`, judging by `access`, of at most `bound`
/// records, in memory, its own record signed at [`HOME`].
fn table_in(name: &str, root: &str, access: &Access, bound: usize) -> InUse<MemoryStore> {
    table_over(name, root, access, bound, MemoryStore::new())
}

/// The table of the node `name` in the test set's root's network, judging by `access`.
fn table(name: &str, access: &Access) -> InUse<MemoryStore> {
    table_in(name, "root", access, MAX_MEMBERS)
}

/// The record `name` signs of itself in the test set's root's network, at `epoch.count`, reached at
/// `locators`.
fn record(name: &str, (epoch, count): (u64, u64), locators: &[&str]) -> Vec<u8> {
    signed(name, &fields(name, "root", Order::new(epoch, count), locators))
}

/// Every member of `members`, as the subscription's first change gives them.
async fn whole<S: Store>(members: &Members<S>) -> Vec<Member> {
    match members.watch().next().await {
        Some(Change::Whole { members, .. }) => members,
        other => panic!("the whole table first, not {other:?}"),
    }
}

/// FR-015, FR-016, SC-004: the same records, taken in every order and each twice, leave the same table
/// — the newest record of each key, the node's own beside them; a record taken again changes nothing.
#[tokio::test]
async fn records_in_any_order_leave_one_table() {
    let access = policy(vec![control()], Blacklist::default());
    let records = [
        record("node-a", (1, 0), &["192.0.2.7:7523"]),
        record("node-a", (1, 1), &["192.0.2.8:7523"]),
        record("node-b", (1, 0), &["[2001:db8::2]:7523"]),
        record("node-c", (2, 0), &["192.0.2.9:7523", "192.0.2.10:7523"]),
        record("member-relay", (1, 0), &["192.0.2.11:7523"]),
    ];
    let mut tables = Vec::new();
    for order in orders(&records) {
        let members = table("direct", &access);
        for bytes in order.iter().chain(order.iter()) {
            let taken = members.take(bytes);
            assert!(matches!(taken, Ok(Taken::Kept | Taken::Same) | Err(Error::NotNewer { .. })), "{taken:?}");
        }
        tables.push(whole(&members).await);
    }
    let first = &tables[0];
    assert!(tables.iter().all(|table| table == first));
    let keys: Vec<PublicKey> = first.iter().map(Member::key).collect();
    let mut expected = vec![key("node-a"), key("node-b"), key("node-c"), key("member-relay"), key("direct")];
    expected.sort();
    assert_eq!(keys, expected);
    let a = first.iter().find(|member| member.key() == key("node-a")).unwrap();
    assert_eq!((a.order(), a.locators()), (Order::new(1, 1), &[at("192.0.2.8:7523")][..]));
    let own = first.iter().find(|member| member.key() == key("direct")).unwrap();
    assert_eq!(own.locators(), &[at(HOME)]);
}

/// FR-012, FR-016, SC-005: a forged, foreign, revoked, older or oversized record is refused, saying
/// why; judging gives the same verdict as taking and keeps nothing.
#[tokio::test]
async fn every_bad_record_is_refused() {
    let access = policy(vec![control()], Blacklist::new(vec![key("node-c")], Vec::new()));
    let members = table("direct", &access);
    let good = record("node-a", (1, 1), &["192.0.2.7:7523"]);
    let mut forged = good.clone();
    let last = forged.len() - 1;
    forged[last] ^= 1;
    let elsewhere = signed("stranger", &fields("stranger", "other-root", Order::new(1, 0), &[]));
    let mut stranger = fields("stranger", "other-root", Order::new(1, 0), &[]);
    stranger.network = key("root");
    let posing = signed("stranger", &stranger);
    let relay = record("relay", (1, 0), &[]);
    let revoked = record("node-c", (1, 0), &[]);
    let large = vec![0u8; MAX_RECORD + 1];
    for (name, bytes) in [("forged", &forged), ("elsewhere", &elsewhere), ("posing", &posing), ("relay", &relay), ("revoked", &revoked), ("large", &large)] {
        let judged = members.judge(bytes).map(|()| Taken::Kept);
        let taken = members.take(bytes);
        let fault = match &taken {
            Err(Error::Signature { op: Operation::Take, key: who }) => *who == key("node-a"),
            Err(Error::Network { found, .. }) => *found == key("other-root"),
            Err(Error::Chain { key: who, .. }) => *who == key("stranger"),
            Err(Error::Refused { refused, key: who, .. }) if *who == key("relay") => refused.code() == NO_RULE,
            Err(Error::Refused { refused, key: who, .. }) if *who == key("node-c") => refused.code() == REVOKED,
            Err(Error::Malformed { why: Malformed::TooLarge { size, limit }, .. }) => (*size, *limit) == (MAX_RECORD + 1, MAX_RECORD),
            _ => false,
        };
        assert!(fault, "{name}: {taken:?}");
        assert_eq!(judged.map_err(|error| error.to_string().replacen("judge", "take", 1)), taken.map_err(|error| error.to_string()), "{name}");
    }
    assert_eq!(members.judge(&good), Ok(()));
    assert!(members.get(&key("node-a")).is_err(), "judging keeps nothing");
    assert_eq!(members.take(&good), Ok(Taken::Kept));
    assert_eq!(members.take(&good), Ok(Taken::Same));
    let older = record("node-a", (1, 0), &[]);
    assert_eq!(members.take(&older), Err(Error::NotNewer { op: Operation::Take, key: key("node-a"), held: Order::new(1, 1), found: Order::new(1, 0) }));
    assert!(matches!(members.judge(&good), Err(Error::NotNewer { op: Operation::Judge, .. })));
    assert_eq!(whole(&members).await.len(), 2);
}

/// The next `count` changes of `watch`, each a record dropped: its key and the refusal's code, sorted.
async fn dropped(watch: &mut Watch, count: usize) -> Vec<(PublicKey, u16)> {
    let mut dropped = Vec::new();
    for _ in 0..count {
        let Some(Change::Dropped { key, why: Dropped::Revoked(refused) }) = watch.next().await else { panic!("a record dropped") };
        dropped.push((key, refused.code()));
    }
    dropped.sort();
    dropped
}

/// FR-016, FR-018, FR-019: a revocation list, a link revoked above a member, and a rule taken away
/// each drop the records they bar at once, telling the subscription why; a record dropped is refused
/// when it comes again. A member that is silent — no connection, nothing since — keeps its record.
#[tokio::test]
async fn revocations_drop_records_and_bar_them() {
    let access = policy(vec![control()], Blacklist::default());
    let members = table("direct", &access);
    for name in ["node-a", "node-b", "node-c", "member-relay"] {
        assert_eq!(members.take(&record(name, (1, 0), &[])), Ok(Taken::Kept), "{name}");
    }
    let mut watch = members.watch();
    let Some(Change::Whole { members: all, links }) = watch.next().await else { panic!("the whole table first") };
    assert_eq!((all.len(), links.len()), (5, 0));
    access.take_list(&list("revoke-anchor")).unwrap();
    let mut both = vec![(key("node-a"), REVOKED), (key("node-b"), REVOKED)];
    both.sort();
    assert_eq!(dropped(&mut watch, 2).await, both);
    assert!(matches!(members.take(&record("node-b", (2, 0), &[])), Err(Error::Refused { .. })));
    assert!(matches!(members.get(&key("node-b")), Err(Error::NoKey { .. })));
    access.take_list(&list("revoke-node-c")).unwrap();
    assert_eq!(dropped(&mut watch, 1).await, vec![(key("node-c"), REVOKED)]);
    access.set_rules(Vec::new());
    assert_eq!(dropped(&mut watch, 1).await, vec![(key("member-relay"), NO_RULE)]);
    assert_eq!(whole(&members).await.iter().map(Member::key).collect::<Vec<_>>(), vec![key("direct")]);
}

/// Spec 003, FR-011: a member's record is judged by the rule's selectors alone — `via` and `underlay`
/// ask for a path, and a record has none —, while the members' connections are still judged with them.
#[tokio::test]
async fn no_qualifier_is_asked_of_a_record() {
    let selector = format!("root:{}", key("root")).parse().unwrap();
    let qualified = Rule::new(Direction::Control, vec![selector], Some("direct".parse::<Via>().unwrap()), vec!["198.51.100.0/24".parse::<Underlay>().unwrap()]).unwrap();
    let members = table("direct", &policy(vec![qualified], Blacklist::default()));
    assert_eq!(members.take(&record("node-a", (1, 0), &["192.0.2.7:7523"])), Ok(Taken::Kept));
}

/// FR-017: a table holds its bound — the node's own record among them —; a record of a new key above
/// it is refused, and the subscription told once per key; a newer record of a key held still replaces
/// it.
#[tokio::test]
async fn the_bound_refuses_a_new_key_and_tells_once() {
    let members = table_in("direct", "root", &policy(vec![control()], Blacklist::default()), 3);
    let mut watch = members.watch();
    let _ = watch.next().await;
    assert_eq!(members.take(&record("node-a", (1, 0), &[])), Ok(Taken::Kept));
    assert_eq!(members.take(&record("node-b", (1, 0), &[])), Ok(Taken::Kept));
    let refused = Err(Error::Full { op: Operation::Take, key: key("node-c"), bound: 3 });
    assert_eq!(members.take(&record("node-c", (1, 0), &[])), refused);
    assert_eq!(members.take(&record("node-c", (1, 1), &[])), refused);
    assert_eq!(members.judge(&record("node-c", (1, 2), &[])), Err(Error::Full { op: Operation::Judge, key: key("node-c"), bound: 3 }));
    assert_eq!(members.take(&record("node-a", (1, 1), &[])), Ok(Taken::Kept));
    let mut changes = Vec::new();
    while let Ok(Some(change)) = tokio::time::timeout(Duration::from_millis(50), watch.next()).await {
        changes.push(change);
    }
    let full = changes.iter().filter(|change| matches!(change, Change::Full { key: refused, bound: 3 } if *refused == key("node-c"))).count();
    assert_eq!(full, 1, "{changes:?}");
    assert_eq!(whole(&members).await.len(), 3);
}

/// FR-017, FR-021: the table of the full bound — 4 096 records, the node's own place among them —
/// refuses the 4 097th key, and still takes a newer record of a key it follows; the bound counts what
/// the table follows, never what the store holds beside it.
#[test]
fn four_thousand_and_ninety_six_and_one() {
    let sign = |n: u32, order: u64| {
        let mut seed = [7u8; 32];
        seed[..4].copy_from_slice(&n.to_be_bytes());
        let fields = Fields { network: key("root"), order: Order::new(order, 0), locators: Vec::new(), relays: Vec::new(), serves: None, chain: crate::chain::Chain::empty() };
        Record::signed(&fields, &IdentityKey::from_seed(seed))
    };
    let mut state = State {
        store: MemoryStore::new(),
        bound: MAX_MEMBERS,
        kept: BTreeMap::new(),
        ordering: Box::new(Timeless::new(0)),
        own: Signed { order: None, bytes: None, place: Place::default() },
        told: BTreeSet::new(),
        links: BTreeMap::new(),
        refused: Vec::new(),
        used: None,
        uses: 0,
        owed: false,
    };
    for n in 9000..9100 {
        state.store.keep(sign(n, 1));
    }
    for n in 1..4096 {
        let record = sign(n, 1);
        assert_eq!(state.fits(&record), Ok(()), "record {n}");
        state.kept.insert(record.key(), Kept { order: record.order(), hold: Hold::none() });
        state.store.keep(record);
    }
    assert_eq!(state.kept.len() + 1, MAX_MEMBERS);
    assert_eq!(state.fits(&sign(4096, 1)), Err(Unput::Full));
    assert_eq!(state.fits(&sign(17, 2)), Ok(()));
    assert_eq!(state.fits(&sign(17, 1)), Err(Unput::NotNewer { held: Order::new(1, 0) }));
}

/// FR-009, FR-013: a lookup by key answers from the table alone — a member's, the node's own among
/// them —, and fails at once, naming the key, when no record matches.
#[tokio::test]
async fn lookups_answer_from_the_table() {
    let members = table("direct", &policy(vec![control()], Blacklist::default()));
    members.take(&record("node-a", (1, 0), &["192.0.2.7:7523"])).unwrap();
    let found = members.get(&key("node-a")).unwrap();
    assert_eq!((found.key(), found.order(), found.locators()), (key("node-a"), Order::new(1, 0), &[at("192.0.2.7:7523")][..]));
    assert_eq!(members.get(&key("direct")).unwrap().locators(), &[at(HOME)]);
    assert_eq!(members.get(&key("node-b")), Err(Error::NoKey { key: key("node-b") }));
    assert_eq!(Error::NoKey { key: key("node-b") }.to_string(), format!("look up: no record of node {}", key("node-b")));
}

/// FR-021: a store of the application's own — one that keeps bytes alone and reads them back — holds
/// the same table as the store in memory, each record once; a record the store holds that the table
/// did not judge is never given by a lookup.
#[tokio::test]
async fn a_store_of_its_own_holds_the_same_table() {
    let access = policy(vec![control()], Blacklist::default());
    let records = [
        record("node-a", (1, 0), &["192.0.2.7:7523"]),
        record("node-a", (1, 1), &["192.0.2.8:7523"]),
        record("node-b", (1, 0), &["[2001:db8::2]:7523"]),
        record("node-c", (2, 0), &[]),
    ];
    let memory = table("direct", &access);
    let bytes = table_over("direct", "root", &access, MAX_MEMBERS, Bytes::default());
    for record in &records {
        assert_eq!(memory.take(record), bytes.take(record));
    }
    assert_eq!(whole(&memory).await, whole(&bytes).await);
    assert_eq!(bytes.0.state().store.len(), 4, "node-a, node-b, node-c and the node's own, each once");
    let unjudged = record("node-a", (1, 2), &["192.0.2.66:7523"]);
    bytes.0.state().store.0.insert(key("node-a"), unjudged.clone());
    assert!(matches!(bytes.get(&key("node-a")), Err(Error::NoKey { .. })), "a record the table did not judge is not given");
    assert_eq!(bytes.take(&unjudged), Ok(Taken::Kept), "taking it judges it");
    assert_eq!(bytes.get(&key("node-a")).unwrap().order(), Order::new(1, 2));
}

/// FR-021, User Story 1: every record a store holds as the node starts is judged again — one of another
/// network, one revoked, one forged and one held under another key are each taken out of the store,
/// and told with why —; the good one is followed as any record taken.
#[tokio::test]
async fn what_a_store_holds_at_start_is_judged_again() {
    let access = policy(vec![control()], Blacklist::new(vec![key("node-c")], Vec::new()));
    let mut held = Bytes::default();
    let good = record("node-a", (1, 0), &["192.0.2.7:7523"]);
    let mut forged = record("node-b", (1, 0), &[]);
    let last = forged.len() - 1;
    forged[last] ^= 1;
    held.0.insert(key("node-a"), good.clone());
    held.0.insert(key("node-b"), forged);
    held.0.insert(key("node-c"), record("node-c", (1, 0), &[]));
    held.0.insert(key("stranger"), signed("stranger", &fields("stranger", "other-root", Order::new(1, 0), &[])));
    held.0.insert(key("member-relay"), good.clone());
    let members = table_over("direct", "root", &access, MAX_MEMBERS, held);
    let refused = members.refused_at_start();
    let why = |who: &str| refused.iter().find(|(key, _)| *key == crate::chain::tests::key(who)).map(|(_, why)| why.clone());
    assert!(matches!(why("node-b"), Some(Error::Signature { op: Operation::Start, .. })), "{refused:?}");
    assert!(matches!(why("node-c"), Some(Error::Refused { op: Operation::Start, refused, .. }) if refused.code() == REVOKED), "{refused:?}");
    assert!(matches!(why("stranger"), Some(Error::Network { op: Operation::Start, .. })), "{refused:?}");
    assert_eq!(why("member-relay"), Some(Error::Misplaced { key: key("member-relay"), found: key("node-a") }));
    assert_eq!(refused.len(), 4);
    assert_eq!(members.get(&key("node-a")).unwrap().locators(), &[at("192.0.2.7:7523")]);
    assert_eq!(members.take(&good), Ok(Taken::Same));
    let keys: Vec<PublicKey> = members.0.state().store.keys().collect();
    let mut expected = vec![key("node-a"), key("direct")];
    expected.sort();
    assert_eq!(keys, expected);
}

/// FR-011, FR-021: the node's own record, held by its store as it starts, gives its order: the node
/// signs past it; one its key did not sign is taken out, and told.
#[tokio::test]
async fn the_own_record_held_at_start_is_signed_past() {
    let access = policy(vec![control()], Blacklist::default());
    let mut held = Bytes::default();
    held.0.insert(key("node-a"), record("node-a", (7, 2), &["192.0.2.99:7523"]));
    let members = table_over("node-a", "root", &access, MAX_MEMBERS, held);
    assert!(members.refused_at_start().is_empty());
    let own = members.get(&key("node-a")).unwrap();
    assert_eq!((own.order(), own.locators()), (Order::new(7, 3), &[at(HOME)][..]));
    let mut forged = record("node-a", (9, 0), &[]);
    let last = forged.len() - 1;
    forged[last] ^= 1;
    let mut held = Bytes::default();
    held.0.insert(key("node-a"), forged);
    let members = table_over("node-a", "root", &access, MAX_MEMBERS, held);
    assert_eq!(members.refused_at_start(), vec![(key("node-a"), Error::Signature { op: Operation::Start, key: key("node-a") })]);
    assert_eq!(members.get(&key("node-a")).unwrap().order(), Order::new(0, 1), "the ordering's first order, nothing passed");
}

/// FR-011, FR-020, research R3: the node signs its record again only when its locators change; a
/// record of its own key brought back whose order is not below its own — a node that lost its epoch —
/// makes it pass that order and sign anew at once; the same record as its own changes nothing; an older
/// one, or one its key did not sign, is refused.
#[tokio::test]
async fn the_own_record_is_signed_past_one_brought_back() {
    let members = table("node-a", &policy(vec![control()], Blacklist::default()));
    let mut own = members.own();
    let first = own.now().expect("signed at once");
    members.place(&Place { locators: [at(HOME), at(HOME)].to_vec(), ..Place::default() });
    assert_eq!(own.now(), Some(first.clone()), "the same locators sign nothing");
    assert_eq!(members.take(&first), Ok(Taken::Same));
    let lost = record("node-a", (5, 3), &["192.0.2.99:7523"]);
    assert_eq!(members.judge(&lost), Ok(()));
    assert_eq!(own.now(), Some(first.clone()), "judging signs nothing");
    assert_eq!(members.take(&lost), Ok(Taken::Passed));
    let anew = own.changed().await.expect("a new record");
    let held = members.get(&key("node-a")).unwrap();
    assert_eq!((held.order(), held.locators()), (Order::new(5, 4), &[at(HOME)][..]));
    assert_eq!(anew, record("node-a", (5, 4), &[HOME]));
    assert!(matches!(members.take(&lost), Err(Error::NotNewer { held, .. }) if held == Order::new(5, 4)));
    let twin = record("node-a", (5, 4), &["192.0.2.98:7523"]);
    assert_eq!(members.take(&twin), Ok(Taken::Passed), "a record of the same order, not the node's own, is passed too");
    assert_eq!(members.get(&key("node-a")).unwrap().order(), Order::new(5, 5));
    let mut forged = record("node-a", (9, 0), &[]);
    let last = forged.len() - 1;
    forged[last] ^= 1;
    assert_eq!(members.take(&forged), Err(Error::Signature { op: Operation::Take, key: key("node-a") }));
}

/// FR-022: a table no endpoint uses takes a member's record and refuses a forged one, and signs nothing
/// of its own; one use at a time; a use given back signs nothing, and the table outlives it; a record
/// of the node's key newer than its own, taken while no endpoint uses the table, is passed and signed
/// past by the next use, even at the place the last record names.
#[tokio::test]
async fn a_table_before_its_endpoint() {
    let access = policy(vec![control()], Blacklist::default());
    let members = Members::new(key("root"), crate::tls::tests::credentials("node-a"), Arc::new(access), Box::new(Timeless::new(0)), MemoryStore::new());
    assert_eq!(members.network(), key("root"));
    assert_eq!(members.take(&record("node-b", (1, 0), &["192.0.2.7:7523"])), Ok(Taken::Kept));
    let mut forged = record("node-c", (1, 0), &[]);
    let last = forged.len() - 1;
    forged[last] ^= 1;
    assert_eq!(members.take(&forged), Err(Error::Signature { op: Operation::Take, key: key("node-c") }));
    assert_eq!(members.own().now(), None, "nothing signed with no endpoint");
    let first = members.used().expect("no other use");
    assert!(members.used().is_none(), "one use at a time");
    first.place(&Place { locators: vec![at(HOME)], ..Place::default() });
    let signed = members.own().now().expect("signed once in use");
    first.release();
    assert!(members.get(&key("node-b")).is_ok(), "the table outlives its use");
    first.place(&Place { locators: vec![at("192.0.2.2:7523")], ..Place::default() });
    assert_eq!(members.own().now(), Some(signed.clone()), "a use given back signs nothing");
    assert_eq!(members.take(&record("node-a", (5, 3), &["192.0.2.99:7523"])), Ok(Taken::Passed));
    assert_eq!(members.own().now(), Some(signed), "passed, and not signed, with no endpoint");
    let second = members.used().expect("given back");
    second.place(&Place { locators: vec![at(HOME)], ..Place::default() });
    let held = members.get(&key("node-a")).unwrap();
    assert_eq!((held.order(), held.locators()), (Order::new(5, 4), &[at(HOME)][..]), "signed past at the same place");
}

/// FR-013: the subscription gives the whole table first, then each change; one that falls behind is
/// given the whole table again, never a gap; it shows no record's bytes.
#[tokio::test]
async fn the_subscription_gives_the_whole_then_changes() {
    let members = table("direct", &policy(vec![control()], Blacklist::default()));
    let mut watch = members.watch();
    assert!(matches!(watch.next().await, Some(Change::Whole { members, links }) if members.len() == 1 && links.is_empty()));
    members.take(&record("node-a", (1, 0), &[])).unwrap();
    assert!(matches!(watch.next().await, Some(Change::Taken(member)) if member.key() == key("node-a")));
    members.linked(key("node-a"), true);
    assert_eq!(watch.next().await, Some(Change::Opened(key("node-a"))));
    let mut behind = members.watch();
    let _ = behind.next().await;
    for n in 0..300u16 {
        members.place(&Place { locators: [SocketAddr::new([192, 0, 2, 1].into(), 1000 + n)].to_vec(), ..Place::default() });
    }
    let Some(Change::Whole { members: all, links }) = behind.next().await else { panic!("the whole table again") };
    assert_eq!((all.len(), links), (2, vec![key("node-a")]));
    let own = all.iter().find(|member| member.key() == key("direct")).unwrap();
    assert_eq!(own.locators(), &[SocketAddr::new([192, 0, 2, 1].into(), 1299)]);
    members.linked(key("node-a"), false);
    loop {
        match behind.next().await {
            Some(Change::Ended(ended)) => break assert_eq!(ended, key("node-a")),
            Some(Change::Taken(_)) => {}
            other => panic!("{other:?}"),
        }
    }
}

/// FR-011, FR-013: the node's place names the home relay it is at and the relay server it runs; a
/// change of either is signed anew, the same place is not; the subscription shows both.
#[tokio::test]
async fn the_place_names_relays_and_the_subscription_shows_them() {
    let members = table("direct", &policy(vec![control()], Blacklist::default()));
    let (relay, serves) = (crate::relay::RelayRef::Key(key("relay")), crate::relay::RelayUrl::parse("https://relay.example").unwrap());
    let place = Place { locators: vec![at("192.0.2.1:7523")], relays: vec![relay.clone()], serves: Some(serves.clone()) };
    let mut watch = members.watch();
    assert!(matches!(watch.next().await, Some(Change::Whole { .. })));
    members.place(&place);
    let Some(Change::Taken(own)) = watch.next().await else { panic!("the own record signed anew") };
    assert_eq!((own.relays(), own.serves()), (std::slice::from_ref(&relay), Some(&serves)));
    let order = members.get(&key("direct")).unwrap().order();
    members.place(&place);
    assert_eq!(members.get(&key("direct")).unwrap().order(), order, "the same place is not signed again");
    members.place(&Place { relays: Vec::new(), ..place.clone() });
    let moved = members.get(&key("direct")).unwrap();
    assert!(moved.relays().is_empty() && moved.order() > order, "a move off the relay is signed anew");
    members.place(&Place { relays: Vec::new(), serves: None, ..place });
    assert_eq!(members.get(&key("direct")).unwrap().serves(), None, "a server stopped is signed anew");
}

/// The times of `run` over `times` runs: the mean, and the slowest of the fastest tenth — what the host
/// can do, which a busy scheduler running the other tests beside it cannot hide.
fn timed(times: u32, mut run: impl FnMut(u32)) -> (Duration, Duration) {
    let mut each: Vec<Duration> = (0..times)
        .map(|n| {
            let start = Instant::now();
            run(n);
            start.elapsed()
        })
        .collect();
    let mean = each.iter().sum::<Duration>() / times;
    each.sort();
    (mean, each[each.len() / 10])
}

/// SC-001, SC-002, research R16 and R9 of the keys-only work: the times of taking a record — the first
/// of its key, whose chain of two links is checked whole, and a newer one, whose links the table
/// already knows —, of a record of four links, the longest chain, and of a lookup by key, over 1 000
/// runs each; of judging again, at the start, a store of four records, over 250; with the time of one
/// signature check, the floor no build goes under; reported as they are, the mean and the fastest
/// tenth. A newer record and a lookup take under one millisecond on this host in every build. Timed
/// alone, after the rest of the suite: beside it, it would measure the others' load.
#[tokio::test]
#[ignore = "timed: tests/native.sh runs it alone, after the rest"]
async fn taking_and_looking_up_are_timed() {
    let access = policy(vec![control()], Blacklist::default());
    let tables: Vec<InUse<MemoryStore>> = (0..1000).map(|_| table("direct", &access)).collect();
    let first = record("node-a", (1, 0), &["192.0.2.7:7523"]);
    let seen = timed(1000, |n| assert_eq!(tables[n as usize].take(&first), Ok(Taken::Kept)));
    let members = &tables[0];
    let newer: Vec<Vec<u8>> = (1..=1000).map(|n| record("node-a", (1, n), &["192.0.2.7:7523"])).collect();
    let renewed = timed(1000, |n| assert_eq!(members.take(&newer[n as usize]), Ok(Taken::Kept)));
    let sought = key("node-a");
    let looking = timed(1000, |_| assert!(members.get(&sought).is_ok()));
    let mut started = Bytes::default();
    for name in ["node-a", "node-b", "node-c", "member-relay"] {
        started.0.insert(key(name), record(name, (1, 0), &["192.0.2.7:7523"]));
    }
    let (root, credentials, policy) = (key("root"), crate::tls::tests::credentials("direct"), Arc::new(access.clone()));
    let starting = timed(250, |_| {
        let members = Members::new(root, credentials.clone(), policy.clone(), Box::new(Timeless::new(0)), Bytes(started.0.clone()));
        assert!(members.refused_at_start().is_empty());
    });
    let anyone = Rule::new(Direction::Control, vec!["anyone".parse().unwrap()], None, Vec::new()).unwrap();
    let long_access = Access::new(key("long-root"), Vec::new(), vec![anyone], Blacklist::default());
    let long: Vec<InUse<MemoryStore>> = (0..1000).map(|_| table_in("direct", "long-root", &long_access, MAX_MEMBERS)).collect();
    let four = signed("long-leaf", &fields("long-leaf", "long-root", Order::new(1, 0), &[]));
    let longest = timed(1000, |n| assert_eq!(long[n as usize].take(&four), Ok(Taken::Kept)));
    let signer = crate::record::tests::identity("node-a");
    let signature = signer.sign(b"a message");
    let check = timed(1000, |_| assert!(key("node-a").verifies(b"a message", &signature)));
    eprintln!("(mean, fastest tenth) SC-001: a first record of two links taken in {seen:?}, a newer one in {renewed:?}, a first of four links in {longest:?}; SC-002: a lookup by key in {looking:?}; FR-021: a start judging four records in {starting:?}; one signature checked in {check:?}");
    assert!(renewed.1 < Duration::from_millis(1), "SC-001, a newer record: {renewed:?}");
    assert!(looking.1 < Duration::from_millis(1), "SC-002: {looking:?}");
}
