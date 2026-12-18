//! Tests of the IPv6 names of a key (spec 014, FR-028 to FR-034; SC-008, SC-009, SC-010).

use alloc::vec;

use super::*;

/// Yggdrasil's own test key (yggdrasil-go, `src/address/address_test.go`, commit `2c7f050`).
const YGGDRASIL_KEY: [u8; 32] = [
    189, 186, 207, 216, 34, 64, 222, 61, 205, 18, 57, 36, 203, 181, 82, 86, 251, 141, 171, 8, 170, 152, 227, 5, 82, 138, 184, 79,
    65, 158, 110, 251,
];

/// The address Yggdrasil gives that key.
const YGGDRASIL_ADDRESS: [u8; 16] = [2, 0, 132, 138, 96, 79, 187, 126, 67, 132, 101, 219, 141, 182, 104, 149];

/// The subnet Yggdrasil gives that key.
const YGGDRASIL_SUBNET: [u8; 8] = [3, 0, 132, 138, 96, 79, 187, 126];

/// The partial key Yggdrasil's `GetKey` gives back from that address, its unknown bits ones.
const YGGDRASIL_ADDRESS_KEY: [u8; 32] = [
    189, 186, 207, 216, 34, 64, 222, 61, 205, 18, 57, 36, 203, 181, 127, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255,
];

/// The partial key Yggdrasil's `GetKey` gives back from that subnet, its unknown bits ones.
const YGGDRASIL_SUBNET_KEY: [u8; 32] = [
    189, 186, 207, 216, 34, 64, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255,
];

/// The bit at `place` of `bytes`, counted from the first byte's most significant bit.
fn bit(bytes: &[u8], place: usize) -> u8 {
    (bytes[place / 8] >> (7 - place % 8)) & 1
}

/// A deterministic stream of 64-bit numbers (SplitMix64), so that every run tests the same keys.
fn stream(seed: u64) -> impl FnMut() -> u64 {
    let mut state = seed;
    move || {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

/// 32 bytes of the stream.
fn bytes(next: &mut impl FnMut() -> u64) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    for chunk in bytes.chunks_mut(8) {
        chunk.copy_from_slice(&next().to_be_bytes());
    }
    bytes
}

/// A key of the stream with exactly `count` leading zero bits, `count` at most 255.
fn key_with(count: usize, next: &mut impl FnMut() -> u64) -> PublicKey {
    let mut key = bytes(next);
    for place in 0..count {
        key[place / 8] &= !(0x80 >> (place % 8));
    }
    key[count / 8] |= 0x80 >> (count % 8);
    PublicKey::from_bytes(key)
}

/// The identifier as FR-028 words it, read bit by bit: a zero bit; the count of the key's leading zero
/// bits, at most 127, in seven bits; then the 112 bits after the bit that ends the count, inverted.
fn worded(key: &[u8; 32]) -> [u8; 15] {
    let count = (0..256).take_while(|place| bit(key, *place) == 0).count().min(127);
    let mut bits = vec![0u8];
    bits.extend((0..7).rev().map(|shift| ((count >> shift) & 1) as u8));
    bits.extend((count + 1..count + 113).map(|place| 1 - bit(key, place)));
    let mut id = [0u8; 15];
    for (place, value) in bits.iter().enumerate() {
        id[place / 8] |= value << (7 - place % 8);
    }
    id
}

/// The key with the bit at `place` flipped.
fn flipped(key: &PublicKey, place: usize) -> PublicKey {
    let mut bytes = key.to_bytes();
    bytes[place / 8] ^= 0x80 >> (place % 8);
    PublicKey::from_bytes(bytes)
}

/// SC-009, FR-028, FR-029, FR-032, FR-033: Yggdrasil's test key gives Yggdrasil's address and subnet
/// under the octet mapping, and Yggdrasil's partial keys agree with cygnus's in every bit cygnus knows.
#[test]
fn yggdrasil_s_vectors_hold() {
    let id = NodeId::of(&PublicKey::from_bytes(YGGDRASIL_KEY));
    let mut address = YGGDRASIL_ADDRESS;
    address[0] = 0xfd;
    assert_eq!(id.address(Prefix::DEFAULT).octets(), address);
    assert_eq!(id.address(Prefix::DEFAULT).to_string(), "fd00:848a:604f:bb7e:4384:65db:8db6:6895");
    assert_eq!(id.address(Prefix::new(0x02).unwrap()).octets(), YGGDRASIL_ADDRESS);
    let subnet = id.subnet();
    let mut network = [0u8; 16];
    network[..8].copy_from_slice(&YGGDRASIL_SUBNET);
    network[0] = 0xfd;
    network[1] |= 0x80;
    assert_eq!(subnet.network(Prefix::DEFAULT).octets(), network);
    assert_eq!(subnet.text(Prefix::DEFAULT), "fd80:848a:604f:bb7e::/64");
    assert_eq!((id.partial_key().known(), subnet.partial_key().known()), (113, 49));
    for (partial, yggdrasil) in [(id.partial_key(), YGGDRASIL_ADDRESS_KEY), (subnet.partial_key(), YGGDRASIL_SUBNET_KEY)] {
        for place in 0..256 {
            if place < usize::from(partial.known()) {
                assert_eq!(bit(&partial.bits(), place), bit(&yggdrasil, place), "bit {place}");
            } else {
                assert_eq!((bit(&partial.bits(), place), bit(&yggdrasil, place)), (0, 1), "bit {place}");
            }
        }
    }
}

/// FR-028: the derivation gives, for many keys and every count, what the requirement's words give.
#[test]
fn the_derivation_is_the_worded_rule() {
    let mut next = stream(5);
    for _ in 0..10_000 {
        let key = PublicKey::from_bytes(bytes(&mut next));
        assert_eq!(NodeId::of(&key).to_bytes(), worded(key.as_bytes()), "{key:?}");
    }
    for count in 0..256 {
        let key = key_with(count, &mut next);
        assert_eq!(NodeId::of(&key).to_bytes(), worded(key.as_bytes()), "{key:?}");
    }
    assert_eq!(NodeId::of(&PublicKey::from_bytes([0u8; 32])).to_bytes(), worded(&[0u8; 32]));
}

/// SC-010, FR-028, FR-033: for every count from 0 to 127, the identifier holds it, and the partial keys
/// of the identifier and the subnet match the key, knowing the count and 113 or 49 bits more.
#[test]
fn every_count_is_carried() {
    let mut next = stream(7);
    for count in 0..=127 {
        let key = key_with(count, &mut next);
        let id = NodeId::of(&key);
        assert_eq!(usize::from(id.to_bytes()[0]), count);
        assert!(id.partial_key().matches(&key));
        assert!(id.subnet().partial_key().matches(&key));
        assert_eq!(usize::from(id.partial_key().known()), count + 113);
        assert_eq!(usize::from(id.subnet().partial_key().known()), count + 49);
    }
}

/// Edge case, FR-028: a key with 128 leading zero bits or more is named with the count 127 and the bits
/// after its 128th, and its partial key never matches it.
#[test]
fn a_key_that_names_no_node_is_still_named() {
    let mut next = stream(9);
    for count in [128, 129, 200, 255] {
        let key = key_with(count, &mut next);
        let id = NodeId::of(&key);
        assert_eq!(id.to_bytes()[0], 127);
        assert_eq!(id.to_bytes(), worded(key.as_bytes()));
        assert!(!id.partial_key().matches(&key));
        assert!(!id.subnet().partial_key().matches(&key));
    }
}

/// FR-033: a key matches its partial key, still matches with a bit after the known ones flipped, and
/// stops matching with any known bit flipped.
#[test]
fn a_partial_key_tells_keys_apart_by_their_known_bits() {
    let mut next = stream(11);
    for _ in 0..200 {
        let key = PublicKey::from_bytes(bytes(&mut next));
        for partial in [NodeId::of(&key).partial_key(), NodeId::of(&key).subnet().partial_key()] {
            let known = usize::from(partial.known());
            assert!(partial.matches(&key));
            for place in [0, known / 2, known - 1] {
                assert!(!partial.matches(&flipped(&key, place)), "bit {place} of {known}");
            }
            for place in [known, (known + 255) / 2, 255] {
                assert!(partial.matches(&flipped(&key, place)), "bit {place} of {known}");
            }
        }
    }
}

/// SC-008, FR-029 to FR-033: for a hundred thousand keys, under the default octet and under `02`, the
/// identifier comes back from its address, its UUID and their texts; the subnet from its first address
/// and its text; and both partial keys match the key.
#[test]
fn every_form_converts_back_without_loss() {
    let yggdrasil = Prefix::new(0x02).unwrap();
    let mut next = stream(13);
    for _ in 0..100_000 {
        let key = PublicKey::from_bytes(bytes(&mut next));
        let id = NodeId::of(&key);
        let subnet = id.subnet();
        for prefix in [Prefix::DEFAULT, yggdrasil] {
            assert_eq!(NodeId::from_address(id.address(prefix), prefix).unwrap(), id);
            assert_eq!(Subnet::from_address(subnet.network(prefix), prefix).unwrap(), subnet);
        }
        assert_eq!(Subnet::from_text(&subnet.text(Prefix::DEFAULT), Prefix::DEFAULT).unwrap(), subnet);
        assert_eq!(NodeId::from_uuid(id.uuid()).unwrap(), id);
        assert_eq!(NodeId::from_uuid_text(&id.uuid_text()).unwrap(), id);
        assert_eq!(NodeId::from_uuid_text(&id.urn()).unwrap(), id);
        assert_eq!(id.to_string().parse::<NodeId>().unwrap(), id);
        assert_eq!(NodeId::from_bytes(id.to_bytes()).unwrap(), id);
        assert!(id.partial_key().matches(&key));
        assert!(subnet.partial_key().matches(&key));
    }
}

/// FR-034, FR-035: the default is `fd`; an octet whose range has a meaning is refused, naming the range; the
/// others are taken.
#[test]
fn the_prefix_refuses_ranges_with_a_meaning() {
    assert_eq!(Prefix::default().octet(), 0xfd);
    assert_eq!(Prefix::DEFAULT.to_string(), "fd");
    for octet in [0x00, 0x01, 0x20, 0x2a, 0x3f, 0xfe, 0xff] {
        assert!(matches!(Prefix::new(octet), Err(Error::Prefix { octet: refused, .. }) if refused == octet), "{octet:#04x}");
    }
    for octet in [0x02, 0x1f, 0x40, 0xfc, 0xfd] {
        assert_eq!(Prefix::new(octet).unwrap().octet(), octet);
    }
    let message = Prefix::new(0xff).unwrap_err().to_string();
    assert!(message.contains("0xff") && message.contains("multicast"), "{message}");
}

/// FR-029, FR-032, FR-035: an address under another octet names no node and lies in no subnet; one in the
/// subnets' half names no node; one in the nodes' half lies in no subnet.
#[test]
fn addresses_outside_their_half_are_refused() {
    let node = |text: &str| NodeId::from_address(text.parse().unwrap(), Prefix::DEFAULT);
    let subnet = |text: &str| Subnet::from_address(text.parse().unwrap(), Prefix::DEFAULT);
    assert!(matches!(node("fc00::1"), Err(Error::NotCygnusAddress { reason: "it is not under the prefix", .. })));
    assert!(matches!(node("fd80::1"), Err(Error::NotCygnusAddress { .. })));
    assert!(node("fd7f::1").is_ok());
    assert!(matches!(subnet("fc80::1"), Err(Error::NotCygnusAddress { reason: "it is not under the prefix", .. })));
    assert!(matches!(subnet("fd00::1"), Err(Error::NotCygnusAddress { .. })));
    assert!(subnet("fd80::1").is_ok());
}

/// FR-030, FR-031: bits whose first is set are a subnet's, and are refused as an identifier's bytes,
/// text and UUID.
#[test]
fn a_node_name_with_its_first_bit_set_is_refused() {
    assert!(matches!(NodeId::from_bytes([0x80; 15]), Err(Error::NotNodeId { .. })));
    assert!(matches!(format!("8{}", "0".repeat(29)).parse::<NodeId>(), Err(Error::Text { .. })));
    let mut uuid = NodeId::of(&PublicKey::from_bytes(YGGDRASIL_KEY)).uuid();
    uuid[0] |= 0x80;
    assert!(matches!(NodeId::from_uuid(uuid), Err(Error::NotCygnusUuid { reason: SUBNET_BITS })));
}

/// FR-031: a subnet's text is its first address and `/64`, nothing else.
#[test]
fn a_subnet_s_text_is_its_first_address_and_64() {
    for text in ["fd80::", "fd80::/48", "fd80::1/64", "fd80::/sixty-four", "not an address/64", "fd00::/64"] {
        assert!(Subnet::from_text(text, Prefix::DEFAULT).is_err(), "{text}");
    }
    assert!(Subnet::from_text("fd80:848a:604f:bb7e::/64", Prefix::DEFAULT).is_ok());
}

/// FR-030: the UUID is version 8, RFC 9562 variant, with the two spare bits at zero.
#[test]
fn the_uuid_has_the_fixed_bits() {
    let mut next = stream(17);
    for _ in 0..1000 {
        let uuid = NodeId::of(&PublicKey::from_bytes(bytes(&mut next))).uuid();
        assert_eq!(uuid[6] >> 4, 0x8);
        assert_eq!(uuid[8] >> 6, 0b10);
        assert_eq!(uuid[15] & 0b11, 0);
    }
}

/// FR-030, FR-035: a UUID of another version, variant, or with spare bits set, is refused.
#[test]
fn foreign_uuids_are_refused() {
    let good = NodeId::of(&PublicKey::from_bytes(YGGDRASIL_KEY)).uuid();
    let mut v4 = good;
    v4[6] = (v4[6] & 0x0f) | 0x40;
    assert!(matches!(NodeId::from_uuid(v4), Err(Error::NotCygnusUuid { .. })));
    let mut variant = good;
    variant[8] &= 0x3f;
    assert!(matches!(NodeId::from_uuid(variant), Err(Error::NotCygnusUuid { .. })));
    let mut spare = good;
    spare[15] |= 0b01;
    assert!(matches!(NodeId::from_uuid(spare), Err(Error::NotCygnusUuid { .. })));
}

/// FR-031: the text forms are 30 hex digits, and the hyphenated UUID.
#[test]
fn the_text_forms() {
    let id = NodeId::of(&PublicKey::from_bytes(YGGDRASIL_KEY));
    assert_eq!(id.to_string(), "00848a604fbb7e438465db8db66895");
    let text = id.uuid_text();
    assert_eq!(text.len(), 36);
    assert_eq!(&text[14..15], "8");
    assert!(id.urn().starts_with("urn:uuid:"));
    assert!("xyz".parse::<NodeId>().is_err());
    assert!(NodeId::from_uuid_text("not-a-uuid").is_err());
}
