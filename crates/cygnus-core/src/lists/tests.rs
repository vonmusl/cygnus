//! The tests of the lists, over the throwaway keys and chains of `scripts/chain.sh testset`.

use std::sync::Mutex;

use super::*;
use crate::admission::tests::{candidate, group};
use crate::admission::Purpose;
use crate::chain::tests::{chain, key};

/// The whitelist of the tests: the regular nodes under the root to depth 2, the administrators under
/// their root to depth 1.
fn whitelist() -> Whitelist {
    Whitelist::new(vec![Group::new(key("root"), 2, group("regular")), Group::new(key("admin-root"), 1, group("admin"))])
}

/// The lists of the tests, with `black` blocked.
fn lists(black: Blacklist) -> Lists {
    Lists::new(whitelist(), black)
}

/// What the lists say of the node `name`, presenting its own chain.
fn admit(lists: &Lists, name: &str) -> Result<GroupName, Refused> {
    lists.judge(&key(name), &chain(name))
}

/// FR-001: a peer is admitted into the first group its chain fits.
#[test]
fn a_peer_takes_the_first_group_it_fits() {
    let lists = lists(Blacklist::default());
    assert_eq!(admit(&lists, "node-a"), Ok(group("regular")));
    assert_eq!(admit(&lists, "admin"), Ok(group("admin")));
}

/// FR-001: a peer whose chain fits no group is refused; an empty whitelist admits no one.
#[test]
fn a_peer_of_no_group_is_refused() {
    assert_eq!(admit(&lists(Blacklist::default()), "stranger"), Err(Refused::NoGroup));
    let empty = Lists::new(Whitelist::default(), Blacklist::default());
    assert_eq!(admit(&empty, "node-a"), Err(Refused::NoGroup));
}

/// FR-002: blocking the leaf, its anchor or the group's authority refuses the peer, naming how far
/// above it the key signed.
#[test]
fn a_blocked_key_anywhere_on_the_path_refuses() {
    for (blocked, above) in [(key("node-a"), 0), (key("anchor"), 1), (key("root"), 2)] {
        let refused = admit(&lists(Blacklist::new([blocked], [])), "node-a");
        assert_eq!(refused, Err(Refused::Blocked { group: group("regular"), above, key: blocked }));
    }
}

/// FR-002: blocking the anchor's link refuses the peers below it, naming the link and how far above the
/// peer's own it is; blocking the peer's own link refuses it alone.
#[test]
fn a_blocked_link_on_the_path_refuses() {
    let anchors = chain("node-a").links()[1].id();
    assert_eq!(admit(&lists(Blacklist::new([], [anchors])), "node-a"), Err(Refused::BlockedLink { group: group("regular"), above: 1, link: anchors }));
    assert!(admit(&lists(Blacklist::new([], [anchors])), "node-b").is_err());
    let own = chain("node-a").links()[0].id();
    let refused = admit(&lists(Blacklist::new([], [own])), "node-a").unwrap_err();
    assert!(refused.to_string().contains(&own.to_string()), "{refused}");
    assert_eq!(admit(&lists(Blacklist::new([], [own])), "node-c"), Ok(group("regular")));
}

/// FR-002: blocking an anchor refuses every peer it signed, and no other.
#[test]
fn blocking_an_anchor_refuses_what_it_signed() {
    let lists = lists(Blacklist::new([key("anchor")], []));
    assert!(admit(&lists, "node-b").is_err());
    assert_eq!(admit(&lists, "node-c"), Ok(group("regular")));
}

/// FR-003: a change of the blacklist revokes an open connection whose path holds the key, at once; a
/// change of the whitelist regroups another.
#[test]
fn changes_judge_open_connections_again() {
    let lists = lists(Blacklist::default());
    let verdicts = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&verdicts);
    let (admitted, _held) = Admission::admit(&lists, &candidate("node-a", Purpose::Application { version: 2 }), Box::new(move |verdict| seen.lock().unwrap().push(verdict))).unwrap();
    assert_eq!(admitted, Some(group("regular")));
    lists.set_white(Whitelist::new(vec![Group::new(key("root"), 2, group("seven"))]));
    lists.set_black(Blacklist::new([key("anchor")], []));
    lists.set_black(Blacklist::default());
    let verdicts = verdicts.lock().unwrap();
    assert_eq!(verdicts.len(), 2, "regrouped once, revoked once, and never readmitted: {verdicts:?}");
    assert_eq!(verdicts[0], Verdict::Regrouped(Some(group("seven"))));
    assert!(matches!(&verdicts[1], Verdict::Revoked(refused) if refused.code() == BLOCKED && refused.reason().contains(&key("anchor").id().to_string())));
}

/// FR-003: a connection whose hold is dropped is judged no more.
#[test]
fn a_dropped_connection_is_judged_no_more() {
    let lists = lists(Blacklist::default());
    let calls = Arc::new(Mutex::new(0));
    let counted = Arc::clone(&calls);
    let (_, held) = Admission::admit(&lists, &candidate("node-a", Purpose::Application { version: 1 }), Box::new(move |_| *counted.lock().unwrap() += 1)).unwrap();
    drop(held);
    lists.set_black(Blacklist::new([key("node-a")], []));
    assert_eq!(*calls.lock().unwrap(), 0);
}

/// FR-002: the reason of a refusal names the blocked node.
#[test]
fn a_refusal_names_the_blocked_node() {
    let blocked = key("node-a");
    let text = admit(&lists(Blacklist::new([blocked], [])), "node-a").unwrap_err().to_string();
    assert!(text.contains(&blocked.id().to_string()), "{text}");
}

/// FR-006: the lists are an admission policy, judging every version alike, refusing with code 1 a chain
/// that fits no group and with code 2 a blocked path.
#[test]
fn the_lists_are_a_policy() {
    let policy = lists(Blacklist::new([key("node-b")], []));
    for purpose in [Purpose::Application { version: 1 }, Purpose::Application { version: 2 }] {
        let (admitted, _) = Admission::admit(&policy, &candidate("node-a", purpose), Box::new(|_| {})).unwrap();
        assert_eq!(admitted, Some(group("regular")));
        let stranger = Admission::admit(&policy, &candidate("stranger", purpose), Box::new(|_| {})).map(|(group, _)| group).unwrap_err();
        assert_eq!(stranger.code(), NO_GROUP);
        let blocked = Admission::admit(&policy, &candidate("node-b", purpose), Box::new(|_| {})).map(|(group, _)| group).unwrap_err();
        assert_eq!(blocked.code(), BLOCKED);
    }
}
