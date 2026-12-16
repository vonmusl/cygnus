//! The tests of admission policies: the stack and the function policy (spec 004, FR-028 to FR-030).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use super::*;
use crate::chain::tests::{chain, key};

/// A candidate of the throwaway node `name`, for `purpose`.
fn candidate(name: &str, purpose: Purpose) -> Candidate {
    Candidate::new(key(name), chain(name), purpose)
}

/// A policy of a function admitting every candidate into `group`.
fn admits(group: u8) -> Arc<dyn Admission> {
    Arc::new(Judge::new(move |_: &Candidate| Ok(GroupName(group))))
}

/// A policy of a function refusing every candidate with `code`.
fn refuses(code: u16) -> Arc<dyn Admission> {
    Arc::new(Judge::new(move |_: &Candidate| Err(Refused::new(code, "refused by the test"))))
}

/// A policy that admits into `group` and keeps every `on` it is given, so the test can speak through it.
struct Speaking {
    /// The group it admits into.
    group: u8,
    /// The verdict callbacks it was given.
    heard: Mutex<Vec<OnVerdict>>,
}

impl Admission for Speaking {
    /// Admits, keeping `on`.
    fn admit(&self, _candidate: &Candidate, on: OnVerdict) -> Result<(GroupName, Hold), Refused> {
        self.heard.lock().unwrap().push(on);
        Ok((GroupName(self.group), Hold::none()))
    }
}

impl Speaking {
    /// Sends `verdict` through the last callback it was given.
    fn say(&self, verdict: Verdict) {
        (self.heard.lock().unwrap().last().expect("admitted once"))(verdict);
    }
}

/// What a hold keeps, telling the test when it goes.
struct Dropped(Arc<AtomicBool>);

impl Drop for Dropped {
    /// Marks the hold gone.
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// A policy that admits into group 0 and holds a `Dropped` on `flag`.
struct Holding(Arc<AtomicBool>);

impl Admission for Holding {
    /// Admits, holding the flag.
    fn admit(&self, _candidate: &Candidate, _on: OnVerdict) -> Result<(GroupName, Hold), Refused> {
        Ok((GroupName(0), Hold::new(Dropped(Arc::clone(&self.0)))))
    }
}

/// FR-029: a stack admits only when every layer does, into the first layer's group; the first refusal
/// ends it with that layer's code; an empty stack admits no one.
#[test]
fn a_stack_admits_only_when_every_layer_does() {
    let peer = candidate("node-a", Purpose::Application { version: 1 });
    let ignore: fn() -> OnVerdict = || Box::new(|_| {});
    let both = Stack::new(vec![admits(1), admits(2)]);
    assert_eq!(both.admit(&peer, ignore()).map(|(group, _)| group), Ok(GroupName(1)));
    let second_refuses = Stack::new(vec![admits(1), refuses(9), refuses(8)]);
    assert_eq!(second_refuses.admit(&peer, ignore()).map(|(group, _)| group).unwrap_err().code(), 9);
    let empty = Stack::new(Vec::new());
    assert_eq!(empty.admit(&peer, ignore()).map(|(group, _)| group).unwrap_err().code(), NO_POLICY);
}

/// FR-029: what a layer held is let go when a later layer refuses.
#[test]
fn a_refusal_lets_go_of_what_was_held() {
    let peer = candidate("node-a", Purpose::Application { version: 2 });
    let flag = Arc::new(AtomicBool::new(false));
    let stack = Stack::new(vec![Arc::new(Holding(Arc::clone(&flag))), refuses(3)]);
    assert!(stack.admit(&peer, Box::new(|_| {})).is_err());
    assert!(flag.load(Ordering::SeqCst));
    let kept = Stack::new(vec![Arc::new(Holding(Arc::clone(&flag)))]);
    flag.store(false, Ordering::SeqCst);
    let (_, hold) = kept.admit(&peer, Box::new(|_| {})).unwrap();
    assert!(!flag.load(Ordering::SeqCst));
    drop(hold);
    assert!(flag.load(Ordering::SeqCst));
}

/// FR-028, FR-029: any layer's revocation reaches the connection; only the first layer's regrouping does.
#[test]
fn only_the_first_layer_regroups() {
    let peer = candidate("node-a", Purpose::Application { version: 1 });
    let first = Arc::new(Speaking { group: 4, heard: Mutex::new(Vec::new()) });
    let second = Arc::new(Speaking { group: 5, heard: Mutex::new(Vec::new()) });
    let stack = Stack::new(vec![first.clone() as Arc<dyn Admission>, second.clone() as Arc<dyn Admission>]);
    let heard = Arc::new(Mutex::new(Vec::new()));
    let into = Arc::clone(&heard);
    let (group, _hold) = stack.admit(&peer, Box::new(move |verdict| into.lock().unwrap().push(verdict))).unwrap();
    assert_eq!(group, GroupName(4));
    second.say(Verdict::Regrouped(GroupName(6)));
    second.say(Verdict::Revoked(Refused::new(7, "second")));
    first.say(Verdict::Regrouped(GroupName(8)));
    assert_eq!(*heard.lock().unwrap(), vec![Verdict::Revoked(Refused::new(7, "second")), Verdict::Regrouped(GroupName(8))]);
}

/// FR-030: a policy of a function sees the candidate — its key, chain and purpose — and judges it once.
#[test]
fn a_function_judges_the_candidate() {
    let only_new = Judge::new(|candidate: &Candidate| match candidate.purpose() {
        Purpose::Application { version: 3.. } if candidate.chain().leaf() == Some(candidate.key()) => Ok(GroupName(2)),
        _ => Err(Refused::new(11, "too old a version")),
    });
    let new = candidate("node-b", Purpose::Application { version: 3 });
    assert_eq!(only_new.admit(&new, Box::new(|_| {})).map(|(group, _)| group), Ok(GroupName(2)));
    let old = candidate("node-b", Purpose::Application { version: 1 });
    let refused = only_new.admit(&old, Box::new(|_| {})).map(|(group, _)| group).unwrap_err();
    assert_eq!((refused.code(), refused.reason()), (11, "too old a version"));
    assert_eq!(refused.to_string(), "too old a version (code 11)");
}
