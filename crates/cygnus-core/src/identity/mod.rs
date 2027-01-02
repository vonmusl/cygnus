//! # The key of a node (spec 001, FR-003, FR-004, FR-014).
//!
//! To `cygnus-core` a node is its Ed25519 public key — 32 bytes — and nothing else: every peer, member,
//! event and error names a node by its key, held and compared as those bytes, and written as text — 64
//! lowercase hexadecimal digits — only where a person reads or writes one. `cygnus-core` derives no other
//! name from a key and maps no key to an address: an application above it, such as `cygnus-vpn`, names
//! its nodes its own way (constitution, Principle VII).

mod key;

pub use key::{IdentityKey, PublicKey};

#[cfg(test)]
pub(crate) use key::tests::zero_half;

/// What went wrong reading a key (FR-009).
///
/// A later release may add a kind.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The key is not an Ed25519 PKCS #8 key.
    #[error("reading the identity key failed: it is not an Ed25519 key in PKCS #8")]
    KeyAlgorithm,
    /// The key has the length of no Ed25519 PKCS #8 key.
    #[error("reading the identity key failed: {found} bytes where an Ed25519 PKCS #8 key has {expected}")]
    KeyLength {
        /// The key's length.
        found: usize,
        /// The length its version has.
        expected: usize,
    },
    /// The key's structure is inconsistent.
    #[error("reading the identity key failed: {reason}")]
    KeyMalformed {
        /// What is inconsistent.
        reason: &'static str,
    },
    /// The key's PEM text could not be read.
    #[error("reading the identity key's PEM failed: {reason}")]
    KeyPem {
        /// Why.
        reason: String,
    },
    /// A public key's text could not be read.
    #[error("reading the {form} {text:?} failed: {reason}")]
    Text {
        /// Which form: a public key.
        form: &'static str,
        /// The text given.
        text: String,
        /// Why it was refused.
        reason: &'static str,
    },
}

/// One hexadecimal digit's value, or `None`.
fn hex_digit(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}

/// The bytes of a text of hexadecimal digits, two per byte, or `None`.
pub(crate) fn hex_bytes(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    text.as_bytes().chunks(2).map(|pair| Some((hex_digit(pair[0])? << 4) | hex_digit(pair[1])?)).collect()
}
