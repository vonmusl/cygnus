//! Tests of the relays' URLs, declarations and what a node knows of them (spec 013, FR-001, FR-002,
//! FR-011, FR-012, FR-014, FR-017 to FR-019).

use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;

use super::known::{Known, Pinned};
use super::registry::Registration;
use super::*;

/// The key of the 32 bytes `byte`.
fn key(byte: u8) -> PublicKey {
    PublicKey::from_bytes([byte; 32])
}

/// The URL of `text`, which must read.
fn url(text: &str) -> RelayUrl {
    RelayUrl::parse(text).unwrap_or_else(|error| panic!("{text}: {error}"))
}

/// A relay at `text` checked by `check`.
fn relay(text: &str, check: Check) -> Relay {
    Relay { url: url(text), check }
}

/// FR-001, FR-014: a relay's URL is read strictly, its canonical form compared; anything else is
/// refused, saying why.
#[test]
fn a_url_is_read_strictly() {
    for (text, canonical) in [
        ("https://relay.example.net", "https://relay.example.net"),
        ("HTTPS://Relay.Example.NET./", "https://relay.example.net"),
        ("https://relay.example.net:443", "https://relay.example.net"),
        ("https://relay.example.net:8443/", "https://relay.example.net:8443"),
        ("https://192.0.2.7:3340", "https://192.0.2.7:3340"),
        ("https://[2001:db8::7]", "https://[2001:db8::7]"),
        ("https://[2001:db8::7]:3340/", "https://[2001:db8::7]:3340"),
        ("https://localhost:1", "https://localhost:1"),
    ] {
        assert_eq!(url(text).to_string(), canonical, "{text}");
    }
    assert_eq!(url("https://relay.example.net./"), url("https://RELAY.example.net:443"));
    assert_eq!(url("https://192.0.2.7").host(), &Host::Ip("192.0.2.7".parse().unwrap()));
    assert_eq!(url("https://a.example").port(), 443);
    let long = alloc::format!("https://{}.example", "a".repeat(MAX_URL));
    for (text, why) in [
        ("http://relay.example.net", "it is not an https URL"),
        ("relay.example.net", "it is not an https URL"),
        ("https://", "it names no host"),
        ("https://user@relay.example.net", "it holds a user"),
        ("https://relay.example.net/relay", "it holds a path, a query or a fragment"),
        ("https://relay.example.net?a=1", "it holds a path, a query or a fragment"),
        ("https://relay.example.net#a", "it holds a path, a query or a fragment"),
        ("https://relay.example.net:0", "its port is not between 1 and 65535"),
        ("https://relay.example.net:65536", "its port is not between 1 and 65535"),
        ("https://relay.example.net:", "its port is not a number"),
        ("https://relay.example.net:+1", "its port is not a number"),
        ("https://relay..example", "a label of its host is empty or longer than 63 bytes"),
        ("https://-relay.example", "its host is not a DNS name"),
        ("https://relay_1.example", "its host is not a DNS name"),
        ("https://[2001:db8::7", "its IPv6 address has no closing bracket"),
        ("https://[2001:db8::g]", "its IPv6 address cannot be read"),
        ("https://[2001:db8::7]3340", "its port is not after a colon"),
        ("https://relay example", "it holds a character a URL does not"),
        ("https://rélay.example", "it holds a character a URL does not"),
        (long.as_str(), "it is longer than 256 bytes"),
    ] {
        match RelayUrl::parse(text) {
            Err(Error::Url { url, why: said }) => {
                assert_eq!(said, why, "{text}");
                assert!(url.len() <= MAX_URL && text.starts_with(url.as_str()));
            }
            other => panic!("{text}: {other:?}"),
        }
    }
}

/// FR-002, FR-014: the declared lists are bounded, hold a URL once, and never declare one URL with two
/// checks; the refusal names the list and the relay. Dial relays default to the home relays.
#[test]
fn declared_relays_are_bounded_and_whole() {
    let five: Vec<Relay> = (1..=5).map(|n| relay(&alloc::format!("https://r{n}.example"), Check::WebPki)).collect();
    let refused = |relays: Relays| relays.validate().expect_err("refused");
    let home = |relays: &[Relay]| Relays { home: relays.to_vec(), dial: None, measure: false };
    assert!(home(&five[..4]).validate().is_ok());
    assert_eq!(home(&five).dial().len(), 5);
    assert!(matches!(refused(home(&five)), Error::Declare { list: "relays.home", url, .. } if url == "https://r5.example"));
    let seventeen: Vec<Relay> = (1..=17).map(|n| relay(&alloc::format!("https://d{n}.example"), Check::WebPki)).collect();
    assert!(matches!(refused(Relays { home: Vec::new(), dial: Some(seventeen), measure: false }), Error::Declare { list: "relays.dial", .. }));
    let twice = vec![five[0].clone(), relay("https://R1.example./", Check::WebPki)];
    assert!(matches!(refused(home(&twice)), Error::Declare { list: "relays.home", why: "it is in the list twice", .. }));
    let two_checks = Relays { home: vec![five[0].clone()], dial: Some(vec![relay("https://r1.example", Check::Key(key(1)))]), measure: false };
    assert!(matches!(refused(two_checks), Error::Declare { list: "relays", why: "it is declared with two checks", .. }));
    let both = Relays { home: vec![five[0].clone()], dial: Some(vec![five[0].clone(), five[1].clone()]), measure: false };
    assert!(both.validate().is_ok());
    assert_eq!(both.dial().len(), 2);
    assert!(Relays::default().validate().is_ok() && Relays::default().dial().is_empty());
}

/// FR-001, FR-002, FR-011: home candidates are the declared ones, then the announced by key, at most
/// four; dial relays take the announced too; a host passes the keys known there and the Web PKI only
/// where it is declared; a record names a relay by its key, or its URL under the Web PKI; only an
/// announced relay is shown applying the rules; a withdrawn relay is forgotten.
#[test]
fn a_node_knows_its_relays() {
    let declared = Relays {
        home: vec![relay("https://home.example", Check::Key(key(9))), relay("https://stock.example", Check::WebPki)],
        dial: Some(vec![relay("https://dial.example:8443", Check::Key(key(8)))]),
        measure: false,
    };
    let mut known = Known::new(declared);
    assert_eq!(known.home(), [url("https://home.example"), url("https://stock.example")]);
    assert_eq!(known.dial(), [url("https://dial.example:8443")]);
    assert!(known.announce(key(3), url("https://c.example")));
    assert!(!known.announce(key(3), url("https://c.example")), "the same relay again changes nothing");
    assert!(known.announce(key(1), url("https://a.example")));
    assert!(known.announce(key(2), url("https://b.example")));
    assert_eq!(known.home(), [url("https://home.example"), url("https://stock.example"), url("https://a.example"), url("https://b.example")]);
    assert_eq!(known.dial(), [url("https://dial.example:8443"), url("https://a.example"), url("https://b.example"), url("https://c.example")]);
    assert_eq!(known.all().len(), 6);
    assert_eq!(known.pinned(&Host::Name("home.example".to_string())), Pinned { keys: vec![key(9)], web_pki: false });
    assert_eq!(known.pinned(&Host::Name("stock.example".to_string())), Pinned { keys: Vec::new(), web_pki: true });
    assert_eq!(known.pinned(&Host::Name("c.example".to_string())), Pinned { keys: vec![key(3)], web_pki: false });
    assert_eq!(known.pinned(&Host::Name("elsewhere.example".to_string())), Pinned::default());
    assert_eq!(known.reference(&url("https://home.example")), Some(RelayRef::Key(key(9))));
    assert_eq!(known.reference(&url("https://stock.example")), Some(RelayRef::Url(url("https://stock.example"))));
    assert_eq!(known.reference(&url("https://a.example")), Some(RelayRef::Key(key(1))));
    assert_eq!(known.reference(&url("https://elsewhere.example")), None);
    let named = [RelayRef::Key(key(9)), RelayRef::Key(key(2)), RelayRef::Url(url("https://stock.example")), RelayRef::Key(key(7))];
    assert_eq!(known.dial_for(&named), [url("https://b.example")], "only the record's relays that are dial relays");
    assert_eq!(known.info(&url("https://a.example")), RelayInfo { url: url("https://a.example"), key: Some(key(1)), rules: true });
    assert_eq!(known.info(&url("https://home.example")), RelayInfo { url: url("https://home.example"), key: Some(key(9)), rules: false });
    assert_eq!(known.info(&url("https://stock.example")), RelayInfo { url: url("https://stock.example"), key: None, rules: false });
    assert_eq!(known.withdraw(&key(1)), Some(url("https://a.example")));
    assert_eq!(known.withdraw(&key(1)), None);
    assert_eq!(known.home(), [url("https://home.example"), url("https://stock.example"), url("https://b.example"), url("https://c.example")]);
    assert_eq!(known.pinned(&Host::Name("a.example".to_string())), Pinned::default());
}

/// FR-012: two endpoints of one key never hold one relay; an endpoint of another key may; a relay is
/// given back when it is released, and every one when the registration is dropped.
#[test]
fn one_key_holds_a_relay_once() {
    let (a, b) = (url("https://registry-a.example"), url("https://registry-b.example"));
    let mut first = Registration::new(key(40), core::slice::from_ref(&a)).expect("free");
    assert!(matches!(Registration::new(key(40), &[b.clone(), a.clone()]), Err(Error::Shared { url, key: k }) if url == a && k == key(40)));
    let other = Registration::new(key(41), core::slice::from_ref(&a)).expect("another key may");
    let second = Registration::new(key(40), core::slice::from_ref(&b)).expect("b was given back when the refused one dropped");
    first.hold(&a).expect("its own relay again");
    first.release(&a);
    let third = Registration::new(key(40), core::slice::from_ref(&a)).expect("released");
    drop((third, second, other, first));
    assert!(Registration::new(key(40), &[a, b]).is_ok());
}

/// FR-014: a relay error says the operation, the relay and the cause.
#[test]
fn relay_errors_say_what_failed() {
    let unreachable = Error::Unreachable { key: key(5), peer: Listed(vec![RelayRef::Key(key(6))]), dial: Listed(Vec::new()) }.to_string();
    assert!(unreachable.starts_with("choosing a relay to reach node 0505") && unreachable.contains("the relay of node 0606") && unreachable.contains("(none)") && unreachable.ends_with("no locator of it answered"), "{unreachable}");
    let shared = Error::Shared { url: url("https://r.example"), key: key(5) }.to_string();
    assert!(shared.starts_with("registering node 0505") && shared.contains("https://r.example"), "{shared}");
}

/// FR-017, FR-019: relays declared anew replace the declared ones — home and dial together — and keep
/// the announced; whether the node only measures comes with them.
#[test]
fn relays_declared_anew_keep_the_announced() {
    let declared = Relays { home: vec![relay("https://a.example", Check::Key(key(1)))], dial: None, measure: false };
    let mut known = Known::new(declared);
    assert!(known.announce(key(3), url("https://member.example")));
    assert!(!known.measuring());
    let anew = Relays { home: vec![relay("https://b.example", Check::Key(key(2)))], dial: Some(vec![relay("https://dial.example", Check::WebPki)]), measure: true };
    let known = known.redeclared(anew);
    assert_eq!(known.home(), [url("https://b.example"), url("https://member.example")]);
    assert_eq!(known.dial(), [url("https://dial.example"), url("https://member.example")]);
    assert_eq!(known.reference(&url("https://a.example")), None, "a relay no longer declared is not known");
    assert_eq!(known.pinned(&Host::Name("a.example".to_string())), Pinned::default(), "nor checked");
    assert!(known.measuring());
}

/// FR-022: while the node is at the relay of its introductions, that relay is its one home candidate,
/// checked as its list says and named in its record by that check; it stays known through relays
/// declared anew; once it leaves, it is known no more.
#[test]
fn the_relay_of_the_introductions_is_the_only_home() {
    let mut known = Known::new(Relays::default());
    assert!(known.announce(key(3), url("https://member.example")));
    assert_eq!(known.home(), [url("https://member.example")]);
    let at = relay("https://meet.example", Check::Key(key(7)));
    assert_eq!(known.introduce(Some(at.clone())), None);
    assert_eq!(known.home(), [url("https://meet.example")], "the relay of the introductions alone");
    assert!(known.all().contains(&url("https://meet.example")));
    assert_eq!(known.pinned(&Host::Name("meet.example".to_string())), Pinned { keys: vec![key(7)], web_pki: false });
    assert_eq!(known.reference(&url("https://meet.example")), Some(RelayRef::Key(key(7))));
    let mut known = known.redeclared(Relays { home: Vec::new(), dial: Some(vec![relay("https://dial.example", Check::WebPki)]), measure: false });
    assert_eq!(known.home(), [url("https://meet.example")], "kept through relays declared anew");
    assert_eq!(known.introduce(None), Some(at));
    assert_eq!(known.home(), [url("https://member.example")]);
    assert_eq!(known.reference(&url("https://meet.example")), None, "left, it is known no more");
    assert_eq!(known.pinned(&Host::Name("meet.example".to_string())), Pinned::default());
}

/// FR-018: a candidate is reached when any probe got an answer, over UDP when one of the two families
/// did, and its latency is the least of its round trips; a report lists the reached among its candidates.
#[test]
fn a_report_says_how_each_relay_was_reached() {
    let info = |text: &str| RelayInfo { url: url(text), key: None, rules: false };
    let ms = core::time::Duration::from_millis;
    let both = Reached { relay: info("https://a.example"), ipv4: Some(ms(9)), ipv6: Some(ms(4)), https: Some(ms(12)) };
    let https = Reached { relay: info("https://b.example"), ipv4: None, ipv6: None, https: Some(ms(30)) };
    let none = Reached { relay: info("https://c.example"), ipv4: None, ipv6: None, https: None };
    assert_eq!((both.reached(), both.udp(), both.latency()), (true, true, Some(ms(4))));
    assert_eq!((https.reached(), https.udp(), https.latency()), (true, false, Some(ms(30))), "reached over HTTPS alone");
    assert_eq!((none.reached(), none.udp(), none.latency()), (false, false, None), "unreached");
    let report = Report { relays: vec![both.clone(), none, https.clone()] };
    assert_eq!(report.reached().cloned().collect::<Vec<_>>(), [both, https]);
}
