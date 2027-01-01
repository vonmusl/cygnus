//! # The stable profile's vectors, read for the tests (spec 004, FR-050, SC-013).
//!
//! The bytes of the stable profile `cygnus-stable-v1` — the ALPN's form, the admission message and its
//! verdict, the close codes, a stream's framing, links and chains, a revocation list, a member's record,
//! the introduction protocol's messages — are published in `vectors/stable-v1/`, shipped in the crate's
//! package, and `docs/wire.md` describes each. A line `= name` opens a vector; the lines after it are its bytes in hexadecimal, white space
//! ignored; a line opened by `#` is a comment (research R2 of feature 041). Every vector is checked by
//! a test of the module whose bytes it holds, which goes over every vector of its file and refuses one
//! it does not know; no vector is ever edited to make a test pass.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::identity::hex_bytes;

/// The profile's files, by name, as the package ships them.
pub(crate) const FILES: [(&str, &str); 6] = [
    ("keys", include_str!("../vectors/stable-v1/keys.hex")),
    ("links", include_str!("../vectors/stable-v1/links.hex")),
    ("revocations", include_str!("../vectors/stable-v1/revocations.hex")),
    ("records", include_str!("../vectors/stable-v1/records.hex")),
    ("transport", include_str!("../vectors/stable-v1/transport.hex")),
    ("introduce", include_str!("../vectors/stable-v1/introduce.hex")),
];

/// The vectors of the profile's file `text`, in their order, each with its name; a name twice, bytes
/// before any name, or bytes that are not hexadecimal fail the test.
fn read(text: &str) -> Vec<(String, Vec<u8>)> {
    let mut vectors: Vec<(String, Vec<u8>)> = Vec::new();
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty() && !line.starts_with('#')) {
        match line.strip_prefix('=') {
            Some(name) => {
                let name = name.trim().to_string();
                assert!(vectors.iter().all(|(held, _)| *held != name), "the vector {name} twice");
                vectors.push((name, Vec::new()));
            }
            None => {
                let (name, bytes) = vectors.last_mut().expect("bytes after a vector's name");
                let hex: String = line.split_whitespace().collect();
                bytes.extend(hex_bytes(&hex).unwrap_or_else(|| panic!("the vector {name}: {line} is not hexadecimal")));
            }
        }
    }
    vectors
}

/// The vectors of the profile's file `file`, in their order, each with its name.
pub(crate) fn file(file: &str) -> Vec<(String, Vec<u8>)> {
    let (_, text) = FILES.iter().find(|(name, _)| *name == file).unwrap_or_else(|| panic!("no file {file} in the profile"));
    read(text)
}

/// The vector `name`, from whichever of the profile's files holds it.
pub(crate) fn vector(name: &str) -> Vec<u8> {
    let every: BTreeMap<String, Vec<u8>> = FILES.iter().flat_map(|(_, text)| read(text)).collect();
    every.get(name).cloned().unwrap_or_else(|| panic!("no vector {name} in the profile"))
}

/// The public key of the profile's key `name`, as `keys.hex` publishes it.
pub(crate) fn key(name: &str) -> crate::identity::PublicKey {
    crate::identity::PublicKey::from_bytes(vector(name).try_into().unwrap_or_else(|_| panic!("the key {name} is 32 bytes")))
}

/// The identity key of the profile's key `name`, made from the seed `keys.hex` publishes.
pub(crate) fn identity(name: &str) -> crate::identity::IdentityKey {
    crate::identity::IdentityKey::from_seed(vector(&alloc::format!("{name}-seed")).try_into().unwrap_or_else(|_| panic!("the seed of {name} is 32 bytes")))
}

/// `bytes` in hexadecimal, 32 bytes to a line, as the profile's files write them: what a failing check
/// prints of the bytes it made.
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.chunks(32).map(|line| line.iter().map(|byte| alloc::format!("{byte:02x}")).collect::<String>()).collect::<Vec<_>>().join("\n")
}

/// SC-013: the profile's files read, each vector's name once across them all, none empty.
#[test]
fn every_file_reads_and_every_name_is_once() {
    let mut names = BTreeMap::new();
    for (file, text) in FILES {
        let vectors = read(text);
        assert!(!vectors.is_empty(), "the file {file} holds no vector");
        for (name, bytes) in vectors {
            assert!(!bytes.is_empty(), "the vector {name} holds no byte");
            assert!(names.insert(name.clone(), file).is_none(), "the vector {name} in two files");
        }
    }
}

/// Spec 004 FR-050, SC-013: every key of `keys.hex` is its seed's — each seed 32 times one byte, and
/// the public key `cygnus-core` makes of it.
#[test]
fn the_keys_are_their_seeds() {
    let vectors = file("keys");
    for (name, bytes) in &vectors {
        match name.strip_suffix("-seed") {
            Some(key) => {
                assert!(bytes.len() == 32 && bytes.iter().all(|byte| *byte == bytes[0]), "the seed of {key}: 32 times one byte");
                assert_eq!(identity(key).public_key(), self::key(key), "the key {key} is its seed's");
            }
            None => assert!(vectors.iter().any(|(seed, _)| *seed == alloc::format!("{name}-seed")), "the key {name} has its seed"),
        }
    }
}
