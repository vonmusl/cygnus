//! Tests of a member's record (spec 007, FR-011, FR-012, the table *The record*).

use core::net::SocketAddr;

use super::*;
use crate::chain::tests::{chain, key, text};

/// The identity key of the node `name` of the throwaway set.
pub(crate) fn identity(name: &str) -> IdentityKey {
    IdentityKey::from_pkcs8_pem(&text(&format!("{name}.key.pem"))).unwrap_or_else(|error| panic!("{name}.key.pem: {error}"))
}

/// `text` as a locator.
fn at(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

/// The fields of `name`'s record in the network of `root`, at `order`, reached at `locators`.
pub(crate) fn fields(name: &str, root: &str, order: Order, locators: &[&str]) -> Fields {
    let chain = if name == root { Chain::empty() } else { chain(name) };
    Fields { network: key(root), order, locators: locators.iter().map(|text| at(text)).collect(), chain }
}

/// The record `name` signs of `fields`.
pub(crate) fn signed(name: &str, fields: &Fields) -> Vec<u8> {
    Record::sign(fields, &identity(name))
}

/// Why the record of `claims`, signed by `signer`, is refused as it is read.
fn refused(signer: &str, claims: Vec<(Vec<u8>, Vec<u8>)>) -> Malformed {
    Unverified::read(&cose::sign(&TYPE, claims, &identity(signer))).err().expect("refused")
}

/// The claims of node-a's record in root's network, with `change` applied.
fn claims(change: impl FnOnce(&mut Vec<(Vec<u8>, Vec<u8>)>)) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut claims = alloc::vec![
        (cbor::text(NETWORK), cbor::bytes(&key("root").to_bytes())),
        (cbor::text(KEY), cbor::bytes(&key("node-a").to_bytes())),
        (cbor::text(ORDER), cbor::array(&[cbor::unsigned(1), cbor::unsigned(2)])),
        (cbor::text(LOCATORS), cbor::array(&[cbor::bytes(&[192, 0, 2, 7, 0x1d, 0x63])])),
        (cbor::text(CHAIN), cbor::bytes(&chain("node-a").to_bytes())),
    ];
    change(&mut claims);
    claims
}

/// `claims` with the claim `name` taken out.
fn without(claims: &mut Vec<(Vec<u8>, Vec<u8>)>, name: &str) {
    claims.retain(|(claim, _)| *claim != cbor::text(name));
}

/// `claims` with the claim `name` set to `value`.
fn with(claims: &mut Vec<(Vec<u8>, Vec<u8>)>, name: &str, value: Vec<u8>) {
    without(claims, name);
    claims.push((cbor::text(name), value));
}

/// FR-011: every claim is written and read back; the locators in their one form — plain, reachable,
/// sorted, each once —, so the same addresses in any order make the same record; the signature
/// verifies under the member's key.
#[test]
fn a_record_is_written_and_read_back() {
    let locators = ["[2001:db8::7]:7523", "192.0.2.7:7523", "[::ffff:198.51.100.9]:7523", "192.0.2.7:7523", "0.0.0.0:7523", "192.0.2.8:0", "[ff02::1]:7523"];
    let fields = fields("node-a", "root", Order::new(3, 7), &locators);
    let bytes = signed("node-a", &fields);
    let record = Unverified::read(&bytes).unwrap().verified().expect("its signature verifies");
    assert_eq!((record.network(), record.key(), record.order()), (key("root"), key("node-a"), Order::new(3, 7)));
    assert_eq!(record.locators(), [at("192.0.2.7:7523"), at("198.51.100.9:7523"), at("[2001:db8::7]:7523")]);
    assert_eq!(record.chain(), &chain("node-a"));
    assert_eq!(record.to_bytes(), bytes);
    let mut shuffled = fields.clone();
    shuffled.locators.reverse();
    assert_eq!(signed("node-a", &shuffled), bytes, "the same addresses make the same record");
}

/// The root itself holds no link; a member with no locator leaves the claim out; 17 locators are
/// written as the first 16.
#[test]
fn the_edges_of_a_record() {
    let root = Unverified::read(&signed("root", &fields("root", "root", Order::new(0, 1), &[]))).unwrap().verified().unwrap();
    assert!(root.chain().links().is_empty() && root.locators().is_empty());
    let many: Vec<String> = (1..=17).map(|host| format!("192.0.2.{host}:7523")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    let record = Unverified::read(&signed("node-a", &fields("node-a", "root", Order::new(0, 1), &many))).unwrap();
    assert_eq!(record.record().locators().len(), MAX_LOCATORS);
}

/// FR-012: a record is refused, saying why, for every form out of the table, before any signature is
/// checked; one signed by another key reads, and fails its signature.
#[test]
fn a_record_out_of_its_form_is_refused() {
    let large = alloc::vec![0; MAX_RECORD + 1];
    assert_eq!(Unverified::read(&large).err(), Some(Malformed::TooLarge { size: MAX_RECORD + 1, limit: MAX_RECORD }));
    assert!(matches!(Unverified::read(b"not cbor"), Err(Malformed::Encoding { .. })));
    let link = crate::identity::hex_bytes(text("node-a.link").trim()).unwrap();
    assert_eq!(Unverified::read(&link).err(), Some(Malformed::Header { reason: TYPE.wrong }));
    let claim = |claim: &str, why: Malformed| match why {
        Malformed::Claim { claim: named, .. } => assert_eq!(named, claim),
        other => panic!("{claim}: {other:?}"),
    };
    claim("cy-relays", refused("node-a", claims(|claims| claims.push((cbor::text("cy-relays"), cbor::array(&[]))))));
    for missing in [NETWORK, KEY, ORDER, CHAIN] {
        claim(missing, refused("node-a", claims(|claims| without(claims, missing))));
    }
    let locators = |items: &[&[u8]]| cbor::array(&items.iter().map(|bytes| cbor::bytes(bytes)).collect::<Vec<_>>());
    for (value, why) in [
        (cbor::array(&[]), "it is empty, and no locator is left out"),
        (locators(&[&[192, 0, 2, 7, 0x1d]]), "a locator is neither 6 bytes nor 18"),
        (locators(&[&[192, 0, 2, 7, 0, 0]]), "a locator's port is 0"),
        (locators(&[&[192, 0, 2, 7, 0x1d, 0x63], &[192, 0, 2, 7, 0x1d, 0x63]]), "a locator is there twice"),
        (locators(&[&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 7, 0x1d, 0x63]]), "a locator's IPv4 address is mapped into IPv6, and is written as IPv4"),
        (locators(&[&[224, 0, 0, 1, 0x1d, 0x63]]), "a locator's address is unspecified, multicast or broadcast"),
        (cbor::array(&(0..17u8).map(|host| cbor::bytes(&[192, 0, 2, host + 1, 0x1d, 0x63])).collect::<Vec<_>>()), "it holds more than 16 locators"),
    ] {
        assert_eq!(refused("node-a", claims(|claims| with(claims, LOCATORS, value))), Malformed::Claim { claim: LOCATORS.to_string(), reason: why });
    }
    assert_eq!(refused("node-a", claims(|claims| with(claims, ORDER, cbor::array(&[cbor::unsigned(1)])))), Malformed::Claim { claim: ORDER.to_string(), reason: "it is not two unsigned integers" });
    assert_eq!(
        refused("node-a", claims(|claims| with(claims, CHAIN, cbor::bytes(&chain("node-b").to_bytes())))),
        Malformed::Claim { claim: CHAIN.to_string(), reason: "its leaf is not the member's key" }
    );
    assert_eq!(
        refused("node-a", claims(|claims| with(claims, CHAIN, cbor::bytes(&Chain::empty().to_bytes())))),
        Malformed::Claim { claim: CHAIN.to_string(), reason: "it holds no link, and only the root itself has none" }
    );
    assert!(matches!(refused("node-a", claims(|claims| with(claims, CHAIN, cbor::bytes(&[0x81, 0x00])))), Malformed::Chain { .. }));
    let forged = cose::sign(&TYPE, claims(|_| {}), &identity("node-b"));
    assert!(Unverified::read(&forged).unwrap().verified().is_none(), "signed by another key");
}
