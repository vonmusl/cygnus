//! Ed25519 key pairs, and their files (spec 002, FR-014).
//!
//! A key pair is made from 32 bytes — drawn from the application's backend, or given — as RFC 8032
//! §5.1.5 makes one, and kept as PKCS #8 in PEM exactly as openssl writes it: the 48 bytes of a
//! OneAsymmetricKey of version 0 holding Ed25519's identifier and the 32-byte private key, no attribute
//! and no public key (RFC 5958 §2, RFC 8410 §7), in base64 between the lines of RFC 7468 §10. That is
//! the file `scripts/chain.sh` keeps and `cygnus-core` reads. The reader takes that form alone, so the
//! same text reads and writes back.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use cygnus_core::identity::PublicKey;
use cygnus_core::random::Random;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use crate::cbor::SIGNATURE;
use crate::Error;

/// The length of a seed, and of a public key.
pub const SEED: usize = 32;

/// The DER every Ed25519 private key openssl writes begins with: a OneAsymmetricKey of version 0, the
/// identifier 1.3.101.112, then the private key, an OCTET STRING of 32 bytes inside an OCTET STRING.
const PKCS8: [u8; 16] = [0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];

/// The line a private key's text begins with.
const BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
/// The line a private key's text ends with.
const END: &str = "-----END PRIVATE KEY-----";

/// The base64 alphabet (RFC 4648 §4).
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// An Ed25519 key pair: the private half a signer keeps, wiped from memory when dropped, and its public
/// key. Debug formatting shows the public key alone.
pub struct KeyPair {
    signing: SigningKey,
    public: PublicKey,
}

impl KeyPair {
    /// A new key pair, from 32 bytes `random` draws — the application's backend.
    pub fn generate<R: Random + ?Sized>(random: &R) -> Result<KeyPair, Error> {
        let mut seed = Zeroizing::new([0u8; SEED]);
        random.fill(seed.as_mut_slice()).map_err(Error::Random)?;
        KeyPair::from_seed(&seed)
    }

    /// The key pair of the 32-byte `seed`, refused when `cygnus-core` would refuse its public key.
    pub fn from_seed(seed: &[u8; SEED]) -> Result<KeyPair, Error> {
        let signing = SigningKey::from_bytes(seed);
        let public = checked(signing.verifying_key().to_bytes())?;
        Ok(KeyPair { signing, public })
    }

    /// The key pair's 32-byte seed, wiped when dropped.
    pub fn seed(&self) -> Zeroizing<[u8; SEED]> {
        Zeroizing::new(self.signing.to_bytes())
    }

    /// The public key.
    pub fn public_key(&self) -> PublicKey {
        self.public
    }

    /// The key pair as PKCS #8 in PEM, as openssl writes it, wiped when dropped.
    pub fn to_pkcs8_pem(&self) -> Zeroizing<String> {
        let mut der = Zeroizing::new([0u8; PKCS8.len() + SEED]);
        der[..PKCS8.len()].copy_from_slice(&PKCS8);
        der[PKCS8.len()..].copy_from_slice(&self.signing.to_bytes());
        let body = Zeroizing::new(base64(der.as_slice()));
        let mut text = Zeroizing::new(String::with_capacity(BEGIN.len() + END.len() + body.len() + 3));
        text.push_str(BEGIN);
        text.push('\n');
        text.push_str(&body);
        text.push('\n');
        text.push_str(END);
        text.push('\n');
        text
    }

    /// The key pair of `text`, PKCS #8 in PEM in the form openssl writes — the final line break may be
    /// left out —; any other form refused, saying why.
    pub fn from_pkcs8_pem(text: &str) -> Result<KeyPair, Error> {
        let refused = |reason| Error::Pem { reason };
        let text = text.strip_suffix('\n').unwrap_or(text);
        let mut lines = text.split('\n');
        if lines.next() != Some(BEGIN) {
            return Err(refused("it does not begin with the line -----BEGIN PRIVATE KEY-----"));
        }
        let body = lines.next().ok_or(refused("it holds no key"))?;
        if lines.next() != Some(END) || lines.next().is_some() {
            return Err(refused("it is not one line of base64 between the lines BEGIN and END PRIVATE KEY"));
        }
        let der = Zeroizing::new(unbase64(body).ok_or(refused("its line is not base64 of 48 bytes, padded"))?);
        let Some(seed) = der.strip_prefix(PKCS8.as_slice()).and_then(|seed| <&[u8; SEED]>::try_from(seed).ok()) else {
            return Err(refused("it is not an Ed25519 private key in PKCS #8 as openssl writes it"));
        };
        KeyPair::from_seed(seed)
    }

    /// The Ed25519 signature of `message` (RFC 8032 §5.1.6).
    pub(crate) fn sign(&self, message: &[u8]) -> [u8; SIGNATURE] {
        self.signing.sign(message).to_bytes()
    }
}

impl fmt::Debug for KeyPair {
    /// The public key alone: the private half is never shown.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyPair").field("public", &self.public).finish_non_exhaustive()
    }
}

/// The key of `bytes`, refused as `cygnus-core` refuses a key (spec 002, FR-001): one that is not a
/// point Ed25519 accepts, or is of small order.
pub(crate) fn checked(bytes: [u8; SEED]) -> Result<PublicKey, Error> {
    let key = PublicKey::from_bytes(bytes);
    match VerifyingKey::from_bytes(&bytes) {
        Err(_) => Err(Error::Key { key, reason: "it is not a point Ed25519 accepts" }),
        Ok(point) if point.is_weak() => Err(Error::Key { key, reason: "it is a point of small order" }),
        Ok(_) => Ok(key),
    }
}

/// `bytes` in base64, padded (RFC 4648 §4).
fn base64(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for group in bytes.chunks(3) {
        let word = group.iter().enumerate().fold(0u32, |word, (at, byte)| word | u32::from(*byte) << (16 - 8 * at));
        for at in 0..4 {
            if at <= group.len() {
                text.push(char::from(ALPHABET[(word >> (18 - 6 * at)) as usize & 0x3f]));
            } else {
                text.push('=');
            }
        }
    }
    text
}

/// The bytes of the padded base64 `text`, strictly: every group whole, padding only at its end, and no
/// bit set that the padding drops; `None` otherwise.
fn unbase64(text: &str) -> Option<Vec<u8>> {
    let text = text.as_bytes();
    if text.is_empty() || !text.len().is_multiple_of(4) {
        return None;
    }
    let value = |byte: u8| ALPHABET.iter().position(|letter| *letter == byte).map(|at| at as u32);
    let mut bytes = Vec::with_capacity(text.len() / 4 * 3);
    let groups = text.len() / 4;
    for (place, group) in text.chunks(4).enumerate() {
        let padding = group.iter().rev().take_while(|byte| **byte == b'=').count();
        if padding > 2 || (padding > 0 && place + 1 != groups) {
            return None;
        }
        let mut word = 0u32;
        for byte in &group[..4 - padding] {
            word = word << 6 | value(*byte)?;
        }
        word <<= 6 * padding as u32;
        let kept = 3 - padding;
        if word & ((1 << (8 * padding)) - 1) != 0 {
            return None;
        }
        bytes.extend_from_slice(&word.to_be_bytes()[1..=kept]);
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::vec::Vec;

    use super::*;

    /// RFC 4648 §10's vectors, both ways; padding refused where it does not belong.
    #[test]
    fn base64_as_rfc_4648_gives_it() {
        for (bytes, text) in [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foob", "Zm9vYg=="), ("fooba", "Zm9vYmE="), ("foobar", "Zm9vYmFy")] {
            assert_eq!(base64(bytes.as_bytes()), text);
            if !text.is_empty() {
                assert_eq!(unbase64(text).as_deref(), Some(bytes.as_bytes()), "{text}");
            }
        }
        for wrong in ["Zg=", "Zg==Zm9v", "Z===", "Zh==", "Zm9", "Zm9v\n", "Zm-v"] {
            assert_eq!(unbase64(wrong), None, "{wrong}");
        }
    }

    /// RFC 8032 §7.1, test 1: the key of its seed, and its signature of the empty message.
    #[test]
    fn rfc_8032_test_1() {
        let hex = |text: &str| (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap()).collect::<Vec<u8>>();
        let seed: [u8; SEED] = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60").try_into().unwrap();
        let pair = KeyPair::from_seed(&seed).unwrap();
        assert_eq!(pair.public_key().to_bytes().to_vec(), hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"));
        assert_eq!(pair.sign(b"").to_vec(), hex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"));
        assert_eq!(*pair.seed(), seed);
    }

    /// A key pair's text reads back to the same key, and writes back the same text; debug formatting
    /// shows no secret.
    #[test]
    fn a_key_reads_back_from_its_text() {
        let pair = KeyPair::from_seed(&[7; SEED]).unwrap();
        let text = pair.to_pkcs8_pem();
        assert!(text.starts_with("-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEI"), "{}", text.as_str());
        let read = KeyPair::from_pkcs8_pem(&text).unwrap();
        assert_eq!((read.public_key(), read.to_pkcs8_pem()), (pair.public_key(), text.clone()));
        assert_eq!(KeyPair::from_pkcs8_pem(text.trim_end()).unwrap().public_key(), pair.public_key());
        let shown = format!("{pair:?}");
        assert!(!shown.contains(&base64(&[7; SEED])) && !shown.contains("0707070707"), "{shown}");
        for wrong in ["", "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n", &text.replace("PRIVATE KEY", "PUBLIC KEY"), &text.replace("MC4C", "MC4D"), &text.replace('\n', "\r\n")] {
            assert!(matches!(KeyPair::from_pkcs8_pem(wrong), Err(Error::Pem { .. })), "{wrong:?}");
        }
    }
}
