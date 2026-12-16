//! The tests of the lists, over the throwaway keys and chains of `scripts/chain.sh testset`.

use std::sync::Mutex;

use super::*;
use crate::admission::Purpose;
use crate::chain::tests::{chain, key};

/// The whitelist of the tests: the regular nodes under the root to depth 2, the administrators under
/// their root to depth 1.
fn whitelist() -> Whitelist {
    Whitelist::new(vec![Group::new(key("root"), 2, GroupName(0)), Group::new(key("admin-root"), 1, GroupName(1))])
}

/// The lists of the tests, with `black` blocked.
fn lists(black: Blacklist) -> Lists {
    Lists::new(whitelist(), black)
}

/// What the lists say of the node `name`, presenting its own chain.
fn admit(lists: &Lists, name: &str) -> Result<GroupName, Refused> {
    lists.judge(&key(name), &chain(name))
}

/// The node `name` as a candidate of a connection for `purpose`.
fn candidate(name: &str, purpose: Purpose) -> Candidate {
    Candidate::new(key(name), chain(name), purpose)
}

/// FR-001: a peer is admitted into the first group its chain fits.
#[test]
fn a_peer_takes_the_first_group_it_fits() {
    let lists = lists(Blacklist::default());
    assert_eq!(admit(&lists, "node-a"), Ok(GroupName(0)));
    assert_eq!(admit(&lists, "admin"), Ok(GroupName(1)));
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
        let refused = admit(&lists(Blacklist::new([blocked])), "node-a");
        assert_eq!(refused, Err(Refused::Blocked { group: GroupName(0), above, key: blocked }));
    }
}

/// FR-002: blocking an anchor refuses every peer it signed, and no other.
#[test]
fn blocking_an_anchor_refuses_what_it_signed() {
    let lists = lists(Blacklist::new([key("anchor")]));
    assert!(admit(&lists, "node-b").is_err());
    assert_eq!(admit(&lists, "node-c"), Ok(GroupName(0)));
}

/// FR-003: a change of the blacklist revokes an open connection whose path holds the key, at once; a
/// change of the whitelist regroups another.
#[test]
fn changes_judge_open_connections_again() {
    let lists = lists(Blacklist::default());
    let verdicts = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&verdicts);
    let (group, _held) = Admission::admit(&lists, &candidate("node-a", Purpose::Application { version: 2 }), Box::new(move |verdict| seen.lock().unwrap().push(verdict))).unwrap();
    assert_eq!(group, GroupName(0));
    lists.set_white(Whitelist::new(vec![Group::new(key("root"), 2, GroupName(7))]));
    lists.set_black(Blacklist::new([key("anchor")]));
    lists.set_black(Blacklist::default());
    let verdicts = verdicts.lock().unwrap();
    assert_eq!(verdicts.len(), 2, "regrouped once, revoked once, and never readmitted: {verdicts:?}");
    assert_eq!(verdicts[0], Verdict::Regrouped(GroupName(7)));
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
    lists.set_black(Blacklist::new([key("node-a")]));
    assert_eq!(*calls.lock().unwrap(), 0);
}

/// FR-002: the reason of a refusal names the blocked node.
#[test]
fn a_refusal_names_the_blocked_node() {
    let blocked = key("node-a");
    let text = admit(&lists(Blacklist::new([blocked])), "node-a").unwrap_err().to_string();
    assert!(text.contains(&blocked.id().to_string()), "{text}");
}

/// FR-006: the lists are an admission policy, judging every version alike, refusing with code 1 a chain
/// that fits no group and with code 2 a blocked path.
#[test]
fn the_lists_are_a_policy() {
    let policy = lists(Blacklist::new([key("node-b")]));
    for purpose in [Purpose::Application { version: 1 }, Purpose::Application { version: 2 }] {
        let (group, _) = Admission::admit(&policy, &candidate("node-a", purpose), Box::new(|_| {})).unwrap();
        assert_eq!(group, GroupName(0));
        let stranger = Admission::admit(&policy, &candidate("stranger", purpose), Box::new(|_| {})).map(|(group, _)| group).unwrap_err();
        assert_eq!(stranger.code(), NO_GROUP);
        let blocked = Admission::admit(&policy, &candidate("node-b", purpose), Box::new(|_| {})).map(|(group, _)| group).unwrap_err();
        assert_eq!(blocked.code(), BLOCKED);
    }
}
