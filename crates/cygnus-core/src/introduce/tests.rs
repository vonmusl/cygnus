//! The introduction protocol's messages: written as the table says, read back, and every other byte
//! string refused, saying why (spec 013, FR-020, FR-025).

use alloc::vec;
use alloc::vec::Vec;

use super::{Message, Unreadable, Why, ALPN, MAX_KEYS, MAX_MESSAGE, VERSION};
use crate::identity::PublicKey;
use crate::relay::RelayUrl;
use crate::vectors::{file, key};

/// The relay of the profile's vectors.
fn relay() -> RelayUrl {
    RelayUrl::parse("https://relay.example.net").expect("a relay's URL")
}

/// Spec 013 FR-025, SC-013: every vector of `introduce.hex` is what the protocol writes, and reads back
/// as what it says; a vector no test knows fails.
#[test]
fn the_stable_profile_bytes_of_the_introduction_protocol_are_as_published() {
    for (name, bytes) in file("introduce") {
        let message = match name.as_str() {
            "alpn-introduce-1" => {
                let mut alpn = ALPN.to_vec();
                alpn.extend_from_slice(alloc::format!("/{VERSION}").as_bytes());
                assert_eq!(alpn, bytes, "{name}");
                continue;
            }
            // Checked with the transport's codes: an_uninvited_key_is_closed_with_its_own_code.
            "close-not-introduced" => continue,
            "ask-members" => Message::AskMembers,
            "members" => Message::Members(vec![key("member"), key("lists")]),
            "members-none" => Message::Members(Vec::new()),
            "introduce" => Message::Introduce { member: key("member"), relay: relay() },
            "introduced" => Message::Introduced { network: key("root") },
            "expect" => Message::Expect { asker: key("issuer"), relay: relay() },
            "there" => Message::There,
            refused => {
                let byte = refused.strip_prefix("refused-").and_then(|byte| byte.parse::<u8>().ok());
                let why = byte.and_then(Why::of_byte).unwrap_or_else(|| panic!("a vector of introduce.hex no test knows: {name}"));
                Message::Refused(why)
            }
        };
        assert_eq!(message.to_bytes(), bytes, "{name}");
        let read = Message::from_bytes(&bytes).unwrap_or_else(|why| panic!("{name} read back: {why}"));
        let expected = match message {
            Message::Members(mut keys) => {
                keys.sort_by_key(PublicKey::to_bytes);
                Message::Members(keys)
            }
            other => other,
        };
        assert_eq!(read, expected, "{name} read back");
    }
}

/// Every reason's byte names it, and no other byte names one.
#[test]
fn every_reason_has_its_byte() {
    for byte in 0..=u8::MAX {
        match Why::of_byte(byte) {
            Some(why) => assert_eq!(why.byte(), byte),
            None => assert!(byte == 0 || byte > 9, "the byte {byte} names no reason"),
        }
    }
}

/// A list is written in ascending order, each key once, and is never more than the bound.
#[test]
fn a_list_is_written_in_order_and_bounded() {
    let (member, lists) = (key("member"), key("lists"));
    let written = Message::Members(vec![member, lists, member]).to_bytes();
    let mut ascending = vec![member, lists];
    ascending.sort_by_key(PublicKey::to_bytes);
    assert_eq!(Message::from_bytes(&written), Ok(Message::Members(ascending)));
    let many: Vec<PublicKey> = (0..=MAX_KEYS as u32).map(|n| crate::identity::IdentityKey::from_seed(seed(n)).public_key()).collect();
    let written = Message::Members(many).to_bytes();
    assert_eq!(written.len(), MAX_MESSAGE, "at most 4 096 keys");
    assert!(matches!(Message::from_bytes(&written), Ok(Message::Members(keys)) if keys.len() == MAX_KEYS));
}

/// A seed of its own for each `n`.
fn seed(n: u32) -> [u8; 32] {
    let mut seed = [7u8; 32];
    seed[..4].copy_from_slice(&n.to_be_bytes());
    seed
}

/// Bytes that are not one whole message are refused, each saying why.
#[test]
fn garbled_messages_are_refused() {
    let (member, lists) = (key("member"), key("lists"));
    let (low, high) = if member.to_bytes() < lists.to_bytes() { (member, lists) } else { (lists, member) };
    let list = |keys: &[PublicKey], count: u16| {
        let mut bytes = vec![0x02];
        bytes.extend_from_slice(&count.to_be_bytes());
        keys.iter().for_each(|key| bytes.extend_from_slice(&key.to_bytes()));
        bytes
    };
    let introduce = |url: &[u8], length: u16| {
        let mut bytes = vec![0x03];
        bytes.extend_from_slice(&member.to_bytes());
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(url);
        bytes
    };
    let url = b"https://relay.example.net";
    let cases: Vec<(Vec<u8>, Unreadable)> = vec![
        (Vec::new(), Unreadable::Empty),
        (vec![0x00], Unreadable::Kind { byte: 0 }),
        (vec![0x08], Unreadable::Kind { byte: 8 }),
        (vec![0x01, 0x00], Unreadable::Cut),
        (vec![0x06, 0x00], Unreadable::Cut),
        (vec![0x07], Unreadable::Cut),
        (vec![0x07, 0x01, 0x01], Unreadable::Cut),
        (vec![0x07, 0x00], Unreadable::Why { byte: 0 }),
        (vec![0x07, 0x0a], Unreadable::Why { byte: 10 }),
        (vec![0x02, 0x00], Unreadable::Cut),
        (list(&[low], 2), Unreadable::Cut),
        (list(&[low, high], 1), Unreadable::Cut),
        (list(&[high, low], 2), Unreadable::Unordered),
        (list(&[low, low], 2), Unreadable::Unordered),
        (list(&[], 4097), Unreadable::TooMany { count: 4097 }),
        (list(&[PublicKey::from_bytes([0; 32])], 1), Unreadable::Key { reason: PublicKey::from_bytes([0; 32]).refusal().expect("refused") }),
        (vec![0x04, 0x01], Unreadable::Cut),
        (introduce(url, 24), Unreadable::Cut),
        (introduce(url, 26), Unreadable::Cut),
        (introduce(b"https://RELAY.example.net", 25), Unreadable::Url { why: "it is not in its canonical form" }),
        (introduce(b"https://relay.example.net:443", 29), Unreadable::Url { why: "it is not in its canonical form" }),
        (introduce(b"http://relay.example.net", 24), Unreadable::Url { why: "it is not a relay's URL" }),
        (introduce(&[0xff; 4], 4), Unreadable::Url { why: "it is not UTF-8" }),
        (introduce(&[b'a'; 257], 257), Unreadable::Url { why: "it is longer than 256 bytes" }),
    ];
    for (bytes, why) in cases {
        assert_eq!(Message::from_bytes(&bytes), Err(why), "{bytes:02x?}");
    }
}
