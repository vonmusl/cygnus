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
    Fields { network: key(root), order, locators: locators.iter().map(|text| at(text)).collect(), relays: Vec::new(), serves: None, chain }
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
    claim("cy-distances", refused("node-a", claims(|claims| claims.push((cbor::text("cy-distances"), cbor::array(&[]))))));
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

/// A relay URL that must read.
fn relay_url(text: &str) -> RelayUrl {
    RelayUrl::parse(text).expect("a relay URL")
}

/// FR-011, spec 013 FR-001, FR-002: the home relays — by key, or by URL under the Web PKI — and the
/// relay server a member runs are written and read back, each URL in its canonical form; a record with
/// neither leaves both claims out.
#[test]
fn a_record_names_its_relays() {
    let mut with_relays = fields("node-a", "root", Order::new(1, 1), &["192.0.2.7:7523"]);
    with_relays.relays = alloc::vec![RelayRef::Key(key("node-b")), RelayRef::Url(relay_url("https://Relay.Example.:443/"))];
    with_relays.serves = Some(relay_url("https://serve.example:3340"));
    let record = Unverified::read(&signed("node-a", &with_relays)).unwrap().verified().expect("verifies");
    assert_eq!(record.relays(), [RelayRef::Key(key("node-b")), RelayRef::Url(relay_url("https://relay.example"))]);
    assert_eq!(record.serves(), Some(&relay_url("https://serve.example:3340")));
    assert_eq!(Record::signed(&with_relays, &identity("node-a")), record);
    let bare = Unverified::read(&signed("node-a", &fields("node-a", "root", Order::new(1, 1), &[]))).unwrap();
    assert!(bare.record().relays().is_empty() && bare.record().serves().is_none());
}

/// FR-012: the relays' claims out of their form are refused, saying why: empty, more than four, a key
/// not 32 bytes or refused, a URL not canonical or unreadable, one relay twice, another type.
#[test]
fn relays_out_of_their_form_are_refused() {
    let five: Vec<Vec<u8>> = (1..=5).map(|n| cbor::text(&format!("https://r{n}.example"))).collect();
    let zero = cbor::bytes(&[0; 32]);
    for (value, why) in [
        (cbor::array(&[]), "it is empty, and no relay is left out"),
        (cbor::array(&five), "it names more than 4 relays"),
        (cbor::array(&[cbor::bytes(&[1; 31])]), "a relay's key is not 32 bytes"),
        (cbor::array(&[cbor::text("https://Relay.example")]), "a relay's URL is not written in its canonical form"),
        (cbor::array(&[cbor::text("http://relay.example")]), "a relay's URL cannot be read"),
        (cbor::array(&[cbor::text("https://a.example"), cbor::text("https://a.example")]), "a relay is there twice"),
        (cbor::array(&[cbor::unsigned(1)]), "a relay's URL is not a text"),
        (cbor::text("https://a.example"), "it is not an array"),
    ] {
        assert_eq!(refused("node-a", claims(|claims| with(claims, RELAYS, value))), Malformed::Claim { claim: RELAYS.to_string(), reason: why });
    }
    assert!(matches!(refused("node-a", claims(|claims| with(claims, RELAYS, cbor::array(&[zero])))), Malformed::Claim { claim, .. } if claim == RELAYS));
    for (value, why) in [
        (cbor::text("https://serve.example:443"), "a relay's URL is not written in its canonical form"),
        (cbor::text("https://serve.example/path"), "a relay's URL cannot be read"),
        (cbor::bytes(b"https://serve.example"), "a relay's URL is not a text"),
    ] {
        assert_eq!(refused("node-a", claims(|claims| with(claims, SERVES, value))), Malformed::Claim { claim: SERVES.to_string(), reason: why });
    }
}

/// Spec 007 FR-023, SC-006: the stable profile's record read as it was published — the member's, for
/// the network of the root, of order (1, 1), its locators, its home relay named by its key, the relay
/// server it runs, its chain —, judged as one its network takes, its bytes given back unchanged; and
/// the member, signing the same record, writes the same bytes.
#[test]
fn the_stable_profile_record_reads_and_signs_as_published() {
    use alloc::sync::Arc;
    use crate::access::{Access, Direction, Rule};
    use crate::lists::Blacklist;
    use crate::members::{MemoryStore, Members};
    use crate::order::Timeless;
    use crate::relay::RelayRef;
    use crate::tls::Credentials;
    use crate::vectors::{file, hex, identity as seeded, key, vector};
    let chain = |name: &str| Chain::from_bytes(&vector(&format!("chain-{name}"))).unwrap_or_else(|error| panic!("the chain of {name}: {error}"));
    let fields = Fields {
        network: key("root"),
        order: Order::new(1, 1),
        locators: [at("192.0.2.1:7523"), at("[2001:db8::1]:7523")].to_vec(),
        relays: [RelayRef::Key(key("relay"))].to_vec(),
        serves: Some(relay_url("https://relay.example.org/")),
        chain: chain("member"),
    };
    let signed = Record::sign(&fields, &seeded("member"));
    let vectors = file("records");
    assert!(vectors.iter().any(|(name, bytes)| name == "record" && *bytes == signed), "signed otherwise than published:\n= record\n{}", hex(&signed));
    let rule = Rule::new(Direction::Control, [format!("root:{}", key("root")).parse().expect("a selector")].to_vec(), None, Vec::new()).expect("a rule");
    let policy = Arc::new(Access::new(key("root"), Vec::new(), [rule].to_vec(), Blacklist::default()));
    let credentials = Credentials::new(chain("issuer"), seeded("issuer")).expect("the issuer's credentials");
    let members = Members::new(key("root"), credentials, policy, Box::new(Timeless::new(0)), MemoryStore::new());
    for (name, bytes) in vectors {
        assert_eq!(name, "record", "a vector of records.hex no test knows: {name}");
        let record = Record::from_stored(&bytes).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(record.to_bytes(), bytes.as_slice(), "{name} given back");
        assert_eq!((record.network(), record.key(), record.order(), record.locators(), record.relays(), record.serves()), (key("root"), key("member"), fields.order, &fields.locators[..], &fields.relays[..], fields.serves.as_ref()), "{name}: what it says");
        assert_eq!(record.chain().to_bytes(), vector("chain-member"), "{name}: its chain");
        members.judge(&bytes).unwrap_or_else(|error| panic!("{name} judged: {error}"));
    }
}
