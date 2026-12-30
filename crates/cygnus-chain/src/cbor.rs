//! CBOR as the formats are written, and COSE_Sign1 around a payload.
//!
//! Only what links and revocation lists hold: unsigned and negative integers, byte and text strings,
//! arrays, maps and the tag of COSE_Sign1 — every head in its shortest form, every length definite, and
//! a map's entries in the order of their keys' encoded bytes (RFC 8949 §4.2.1). `cygnus-core`'s reader
//! refuses any other form, so each link and list has one encoding. This writer shares no code with that
//! reader (constitution, Principle V).

use alloc::vec;
use alloc::vec::Vec;

use crate::key::KeyPair;

/// The major type of an unsigned integer.
const UNSIGNED: u8 = 0;
/// The major type of a negative integer.
const NEGATIVE: u8 = 1;
/// The major type of a byte string.
const BYTES: u8 = 2;
/// The major type of a text string.
const TEXT: u8 = 3;
/// The major type of an array.
const ARRAY: u8 = 4;
/// The major type of a map.
const MAP: u8 = 5;
/// The major type of a tag.
const TAG: u8 = 6;

/// COSE_Sign1's tag (RFC 9052 §4.2).
const SIGN1: u64 = 18;
/// The COSE label of the algorithm.
const ALGORITHM: u64 = 1;
/// The COSE label of the type (RFC 9596).
const TYPE: u64 = 16;
/// EdDSA, as COSE numbers it: -8, written as the negative integer of 7.
const EDDSA: u64 = 7;
/// The context of COSE_Sign1's signature structure.
const SIGNATURE1: &str = "Signature1";
/// The length of an Ed25519 signature.
pub(crate) const SIGNATURE: usize = 64;

/// The head of an item of `major` type and `value`, in its shortest form.
fn head(out: &mut Vec<u8>, major: u8, value: u64) {
    let major = major << 5;
    match value {
        0..=23 => out.push(major | value as u8),
        24..=0xff => out.extend_from_slice(&[major | 24, value as u8]),
        0x100..=0xffff => {
            out.push(major | 25);
            out.extend_from_slice(&(value as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(major | 26);
            out.extend_from_slice(&(value as u32).to_be_bytes());
        }
        _ => {
            out.push(major | 27);
            out.extend_from_slice(&value.to_be_bytes());
        }
    }
}

/// How many bytes the head of `value` takes.
fn head_len(value: u64) -> usize {
    match value {
        0..=23 => 1,
        24..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

/// The encoding `write` makes.
pub(crate) fn encoded(write: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut out = Vec::new();
    write(&mut out);
    out
}

/// The unsigned integer `value`.
pub(crate) fn unsigned(out: &mut Vec<u8>, value: u64) {
    head(out, UNSIGNED, value);
}

/// The negative integer -1 - `value`.
pub(crate) fn negative(out: &mut Vec<u8>, value: u64) {
    head(out, NEGATIVE, value);
}

/// The byte string `bytes`.
pub(crate) fn bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    head(out, BYTES, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

/// The text string `text`.
pub(crate) fn text(out: &mut Vec<u8>, text: &str) {
    head(out, TEXT, text.len() as u64);
    out.extend_from_slice(text.as_bytes());
}

/// The head of an array of `len` items, which follow.
pub(crate) fn array(out: &mut Vec<u8>, len: usize) {
    head(out, ARRAY, len as u64);
}

/// The array of the texts `items`, in their order.
pub(crate) fn texts<'a>(out: &mut Vec<u8>, items: impl ExactSizeIterator<Item = &'a str>) {
    array(out, items.len());
    for item in items {
        text(out, item);
    }
}

/// The map of `entries`, each an encoded key and its encoded value, written in the order of the keys'
/// bytes; no two keys are the same.
pub(crate) fn map(out: &mut Vec<u8>, mut entries: Vec<(Vec<u8>, Vec<u8>)>) {
    entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    debug_assert!(entries.windows(2).all(|pair| pair[0].0 != pair[1].0), "a key twice in a map");
    head(out, MAP, entries.len() as u64);
    for (key, value) in entries {
        out.extend_from_slice(&key);
        out.extend_from_slice(&value);
    }
}

/// The protected header of a message of the type `kind`: EdDSA, and the type.
fn protected(kind: &str) -> Vec<u8> {
    encoded(|out| {
        map(
            out,
            vec![
                (encoded(|key| unsigned(key, ALGORITHM)), encoded(|value| negative(value, EDDSA))),
                (encoded(|key| unsigned(key, TYPE)), encoded(|value| text(value, kind))),
            ],
        );
    })
}

/// How many bytes the COSE_Sign1 message of the type `kind` around `payload` takes, signature included:
/// known before anything is signed, an Ed25519 signature being 64 bytes whatever it signs.
pub(crate) fn sign1_len(kind: &str, payload: &[u8]) -> usize {
    let string = |len: usize| head_len(len as u64) + len;
    head_len(SIGN1) + head_len(4) + string(protected(kind).len()) + head_len(0) + string(payload.len()) + string(SIGNATURE)
}

/// The COSE_Sign1 message of the type `kind` around `payload`, signed by `key` over its signature
/// structure (RFC 9052 §4.2, §4.4): the tag, then the protected header, an empty unprotected header,
/// the payload and the signature.
pub(crate) fn sign1(key: &KeyPair, kind: &str, payload: &[u8]) -> Vec<u8> {
    let protected = protected(kind);
    let structure = encoded(|out| {
        array(out, 4);
        text(out, SIGNATURE1);
        bytes(out, &protected);
        bytes(out, &[]);
        bytes(out, payload);
    });
    let signature = key.sign(&structure);
    encoded(|out| {
        head(out, TAG, SIGN1);
        array(out, 4);
        bytes(out, &protected);
        map(out, Vec::new());
        bytes(out, payload);
        bytes(out, &signature);
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 8949 Appendix A: every head in its shortest form, at each boundary.
    #[test]
    fn heads_are_shortest() {
        let cases: [(u64, &[u8]); 10] = [
            (0, &[0x00]),
            (23, &[0x17]),
            (24, &[0x18, 0x18]),
            (255, &[0x18, 0xff]),
            (256, &[0x19, 0x01, 0x00]),
            (65535, &[0x19, 0xff, 0xff]),
            (65536, &[0x1a, 0x00, 0x01, 0x00, 0x00]),
            (4_294_967_295, &[0x1a, 0xff, 0xff, 0xff, 0xff]),
            (4_294_967_296, &[0x1b, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]),
            (u64::MAX, &[0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
        ];
        for (value, expected) in cases {
            assert_eq!(encoded(|out| unsigned(out, value)), expected, "{value}");
            assert_eq!(head_len(value), expected.len(), "{value}");
        }
        assert_eq!(encoded(|out| negative(out, 7)), [0x27]);
        assert_eq!(encoded(|out| text(out, "a")), [0x61, b'a']);
        assert_eq!(encoded(|out| bytes(out, &[1, 2])), [0x42, 1, 2]);
    }

    /// RFC 8949 §4.2.1: a map's keys in the order of their encoded bytes — a shorter text before a longer
    /// one, integers before texts.
    #[test]
    fn map_keys_go_in_the_order_of_their_bytes() {
        let key = |name: &str| encoded(|out| text(out, name));
        let made = encoded(|out| {
            map(
                out,
                vec![
                    (key("cy-issuer"), vec![0x01]),
                    (key("cy-roles"), vec![0x02]),
                    (encoded(|out| unsigned(out, 8)), vec![0x03]),
                    (key("cy-depth"), vec![0x04]),
                    (encoded(|out| unsigned(out, 7)), vec![0x05]),
                ],
            );
        });
        let order: Vec<u8> = made.iter().copied().filter(|byte| (1..=5).contains(byte)).collect();
        assert_eq!(order, [0x05, 0x03, 0x04, 0x02, 0x01]);
        assert_eq!(made[0], 0xa5);
    }

    /// The protected header of a link, as spec 002's table gives it.
    #[test]
    fn a_links_protected_header() {
        let mut expected = vec![0xa2, 0x01, 0x27, 0x10, 0x6e];
        expected.extend_from_slice(b"cygnus-link-v2");
        assert_eq!(protected("cygnus-link-v2"), expected);
    }

    /// The length known before signing is the length of the message signed.
    #[test]
    fn a_messages_length_is_known_before_it_is_signed() {
        let key = KeyPair::from_seed(&[3; 32]).expect("a key");
        for len in [0, 23, 24, 255, 256, 1000, 70_000] {
            let payload = vec![0x40; len];
            assert_eq!(sign1(&key, "cygnus-link-v2", &payload).len(), sign1_len("cygnus-link-v2", &payload), "{len}");
        }
    }
}
