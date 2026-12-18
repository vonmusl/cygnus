//! # The key of an identity (spec 001, FR-003, FR-004).
//!
//! cygnus makes no key pair: the application gives it the private key of its node, made externally —
//! as a PKCS #8 Ed25519 key, in DER or in PEM (what `openssl genpkey -algorithm ed25519` writes), or
//! as the bare 32-byte seed. The key is checked, held as a signer — it signs the node's own record and
//! nothing else —, and wiped from memory when it goes; neither display nor debug formatting ever writes
//! a byte of it.

use std::fmt;

use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use super::{hex_bytes, Error};
use crate::tls::pem;

/// The DER prefix of a PKCS #8 version 1 Ed25519 private key (RFC 8410 §7): the 32-byte seed follows.
const PKCS8_V1: [u8; 16] = [0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];

/// The DER prefix of a PKCS #8 version 2 Ed25519 private key (RFC 5958 §2), which also carries the
/// public key: the 32-byte seed follows, then `PKCS8_V2_PUBLIC` and the 32-byte public key.
const PKCS8_V2: [u8; 16] = [0x30, 0x51, 0x02, 0x01, 0x01, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];

/// What comes between the seed and the public key in a version 2 key: `[1] BIT STRING` of 33 bytes.
const PKCS8_V2_PUBLIC: [u8; 3] = [0x81, 0x21, 0x00];

/// The length of an Ed25519 seed, and of a public key.
const KEY: usize = 32;

/// An Ed25519 public key: the 32 bytes a node is named by, and its one name (RFC 8032 §5.1.5; spec 001,
/// FR-014). It is those bytes in memory, ordered and hashed by them.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct PublicKey(pub(crate) [u8; KEY]);

impl PublicKey {
    /// The key from its 32 bytes, as a link or a blacklist carries it.
    pub fn from_bytes(bytes: [u8; KEY]) -> PublicKey {
        PublicKey(bytes)
    }

    /// Why cygnus refuses the key, when it does (spec 002, FR-001): one that is not a point Ed25519
    /// accepts, or is of small order, can carry no signature of worth. No key is refused for what an
    /// application might derive from it.
    pub(crate) fn refusal(&self) -> Option<&'static str> {
        match VerifyingKey::from_bytes(&self.0) {
            Err(_) => Some("it is not a point Ed25519 accepts"),
            Ok(key) if key.is_weak() => Some("it is a point of small order"),
            Ok(_) => None,
        }
    }

    /// The key from its text of 64 hexadecimal digits, upper or lower case, refusing a key cygnus refuses
    /// ([`PublicKey::refusal`]).
    pub fn from_text(text: &str) -> Result<PublicKey, Error> {
        let refused = |reason| Error::Text { form: "public key", text: text.to_string(), reason };
        if text.len() != 2 * KEY {
            return Err(refused("it is not 64 hexadecimal digits"));
        }
        let bytes = hex_bytes(text).ok_or_else(|| refused("it holds a character that is not a hexadecimal digit"))?;
        let mut key = [0u8; KEY];
        key.copy_from_slice(&bytes);
        let key = PublicKey(key);
        match key.refusal() {
            Some(reason) => Err(refused(reason)),
            None => Ok(key),
        }
    }

    /// The key's 32 bytes.
    pub fn to_bytes(&self) -> [u8; KEY] {
        self.0
    }

    /// The key's 32 bytes, lent.
    pub fn as_bytes(&self) -> &[u8; KEY] {
        &self.0
    }

    /// Whether `signature` is this key's Ed25519 signature of `message`, checked strictly (RFC 8032
    /// §5.1.7): a key of small order or a signature that is not canonical never verifies.
    pub(crate) fn verifies(&self, message: &[u8], signature: &[u8; 64]) -> bool {
        VerifyingKey::from_bytes(&self.0).is_ok_and(|key| key.verify_strict(message, &Signature::from_bytes(signature)).is_ok())
    }
}

impl From<[u8; KEY]> for PublicKey {
    /// The key of its 32 bytes, as [`PublicKey::from_bytes`].
    fn from(bytes: [u8; KEY]) -> PublicKey {
        PublicKey(bytes)
    }
}

impl From<PublicKey> for [u8; KEY] {
    /// The key's 32 bytes.
    fn from(key: PublicKey) -> [u8; KEY] {
        key.0
    }
}

impl fmt::Display for PublicKey {
    /// The key as 64 lowercase hexadecimal digits.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for PublicKey {
    /// The key in hexadecimal: a public key is no secret.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey(")?;
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        write!(f, ")")
    }
}

/// The private key of an identity, held as a signer and wiped when dropped.
pub struct IdentityKey {
    /// The signing key; `ed25519-dalek` zeroizes it on drop.
    signing: SigningKey,
}

/// The seed of a PKCS #8 Ed25519 key in DER, refusing any other structure; for a version 2 key, also
/// checks that the public key it carries is the seed's.
fn seed_of(der: &[u8]) -> Result<Zeroizing<[u8; KEY]>, Error> {
    let prefix_len = PKCS8_V1.len();
    let (version, expected) = match der.first().zip(der.get(1)) {
        Some((0x30, 0x2e)) => (&PKCS8_V1, prefix_len + KEY),
        Some((0x30, 0x51)) => (&PKCS8_V2, prefix_len + KEY + PKCS8_V2_PUBLIC.len() + KEY),
        _ => return Err(Error::KeyAlgorithm),
    };
    if der.len() != expected {
        return Err(Error::KeyLength { found: der.len(), expected });
    }
    if der[..prefix_len] != version[..] {
        return Err(Error::KeyAlgorithm);
    }
    let mut seed = Zeroizing::new([0u8; KEY]);
    seed.copy_from_slice(&der[prefix_len..prefix_len + KEY]);
    if version == &PKCS8_V2 {
        let rest = &der[prefix_len + KEY..];
        if rest[..PKCS8_V2_PUBLIC.len()] != PKCS8_V2_PUBLIC {
            return Err(Error::KeyMalformed { reason: "the public key of a version 2 key is not where it belongs" });
        }
        let public = &rest[PKCS8_V2_PUBLIC.len()..];
        if SigningKey::from_bytes(&seed).verifying_key().as_bytes() != public {
            return Err(Error::KeyMalformed { reason: "the public key a version 2 key carries is not its seed's" });
        }
    }
    Ok(seed)
}

impl IdentityKey {
    /// The key from its 32-byte seed.
    pub fn from_seed(seed: [u8; KEY]) -> IdentityKey {
        let seed = Zeroizing::new(seed);
        IdentityKey { signing: SigningKey::from_bytes(&seed) }
    }

    /// The key from PKCS #8 DER, version 1 or 2, refusing a key of any other algorithm or shape.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<IdentityKey, Error> {
        let seed = seed_of(der)?;
        Ok(IdentityKey { signing: SigningKey::from_bytes(&seed) })
    }

    /// The key from the PEM text of a PKCS #8 key (`-----BEGIN PRIVATE KEY-----`); the text must hold
    /// exactly one.
    pub fn from_pkcs8_pem(text: &str) -> Result<IdentityKey, Error> {
        let der = pem::private_key(text).map_err(|error| Error::KeyPem { reason: error })?;
        IdentityKey::from_pkcs8_der(&der)
    }

    /// The key's public half.
    pub fn public_key(&self) -> PublicKey {
        PublicKey(self.signing.verifying_key().to_bytes())
    }

    /// The key's 32-byte seed, for the transport's own key, which takes the same identity; wiped when
    /// dropped.
    pub(crate) fn seed(&self) -> Zeroizing<[u8; KEY]> {
        Zeroizing::new(self.signing.to_bytes())
    }

    /// The key's Ed25519 signature over `message` (RFC 8032 §5.1.6, deterministic): how a node signs
    /// its own record (spec 007, FR-011). cygnus signs no link and no revocation list; the tests sign
    /// them with it too, to show that another implementation writes exactly what openssl does.
    pub(crate) fn sign(&self, message: &[u8]) -> [u8; 64] {
        use ed25519_dalek::Signer;
        self.signing.sign(message).to_bytes()
    }
}

impl fmt::Debug for IdentityKey {
    /// Only the public half: the private key is never written.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityKey").field("public", &self.public_key()).finish_non_exhaustive()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The seed of RFC 8032 §7.1, test 1, and its public key.
    const SEED: [u8; 32] = [
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69,
        0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
    ];
    const PUBLIC: [u8; 32] = [
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3,
        0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
    ];

    /// A point Ed25519 accepts, not of small order, whose first 128 bits are zero.
    pub(crate) fn zero_half() -> [u8; 32] {
        (1u8..=255)
            .map(|byte| {
                let mut key = [0u8; 32];
                key[16..].fill(byte);
                key[31] &= 0x7f;
                key
            })
            .find(|key| VerifyingKey::from_bytes(key).is_ok_and(|point| !point.is_weak()))
            .unwrap()
    }

    /// The PKCS #8 version 1 DER of `SEED`.
    fn v1() -> Vec<u8> {
        [&PKCS8_V1[..], &SEED[..]].concat()
    }

    /// FR-003: a seed gives the RFC 8032 public key.
    #[test]
    fn a_seed_gives_its_public_key() {
        assert_eq!(IdentityKey::from_seed(SEED).public_key().to_bytes(), PUBLIC);
    }

    /// FR-003: PKCS #8 version 1 and version 2 DER both read, to the same key.
    #[test]
    fn pkcs8_versions_one_and_two_read() {
        let v2 = [&PKCS8_V2[..], &SEED[..], &PKCS8_V2_PUBLIC[..], &PUBLIC[..]].concat();
        assert_eq!(IdentityKey::from_pkcs8_der(&v1()).unwrap().public_key().to_bytes(), PUBLIC);
        assert_eq!(IdentityKey::from_pkcs8_der(&v2).unwrap().public_key().to_bytes(), PUBLIC);
    }

    /// FR-003: a version 2 key whose public key is not its seed's is refused.
    #[test]
    fn a_version_two_key_with_a_foreign_public_key_is_refused() {
        let v2 = [&PKCS8_V2[..], &SEED[..], &PKCS8_V2_PUBLIC[..], &[7u8; 32][..]].concat();
        assert!(matches!(IdentityKey::from_pkcs8_der(&v2), Err(Error::KeyMalformed { .. })));
    }

    /// FR-003: a key of another algorithm, or of another length, is refused with the reason.
    #[test]
    fn other_algorithms_and_lengths_are_refused() {
        let mut x25519 = v1();
        x25519[11] = 0x6e; // the OID of X25519 instead of Ed25519
        assert!(matches!(IdentityKey::from_pkcs8_der(&x25519), Err(Error::KeyAlgorithm)));
        assert!(matches!(IdentityKey::from_pkcs8_der(&v1()[..40]), Err(Error::KeyLength { found: 40, expected: 48 })));
        assert!(matches!(IdentityKey::from_pkcs8_der(b"not a key"), Err(Error::KeyAlgorithm)));
    }

    /// FR-003: the PEM form of a key reads to the same key.
    #[test]
    fn the_pem_form_reads() {
        let pem = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIJ1hsZ3v/VpguoRK9JLsLMREScVpezJpGXA7rAMcrn9g\n-----END PRIVATE KEY-----\n";
        assert_eq!(IdentityKey::from_pkcs8_pem(pem).unwrap().public_key().to_bytes(), PUBLIC);
    }

    /// Spec 002 FR-001: as text, a key of small order and one that is no point are refused, each with
    /// its reason; the RFC 8032 key reads, and so does a key whose first 128 bits are zero, which
    /// `cygnus-core` takes like any other (spec 001, FR-014).
    #[test]
    fn public_keys_cygnus_refuses_are_refused_as_text() {
        let reason = |text: &str| match PublicKey::from_text(text) {
            Err(Error::Text { reason, .. }) => reason,
            other => panic!("{other:?}"),
        };
        let zeros = zero_half();
        let text: String = zeros.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(PublicKey::from_text(&text).unwrap().as_bytes(), &zeros);
        assert_eq!(reason(&format!("01{}", "00".repeat(31))), "it is a point of small order");
        let no_point = (2u8..=255).find(|y| VerifyingKey::from_bytes(&[[*y].as_slice(), &[0u8; 31]].concat().try_into().unwrap()).is_err()).unwrap();
        assert_eq!(reason(&format!("{no_point:02x}{}", "00".repeat(31))), "it is not a point Ed25519 accepts");
        let text: String = PUBLIC.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(PublicKey::from_text(&text).unwrap().to_bytes(), PUBLIC);
    }

    /// FR-004: the signing key an identity holds wipes itself when dropped — a property of its type,
    /// checked at compile time, since reading freed memory is not something a test can do soundly.
    #[test]
    fn the_signing_key_is_wiped_on_drop() {
        fn wiped_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        wiped_on_drop::<SigningKey>();
    }

    /// FR-014: a public key is its 32 bytes in memory, and converts to and from them.
    #[test]
    fn a_public_key_is_its_bytes() {
        assert_eq!(core::mem::size_of::<PublicKey>(), 32);
        assert_eq!(core::mem::align_of::<PublicKey>(), 1);
        let key = PublicKey::from(PUBLIC);
        assert_eq!(key.as_bytes(), &PUBLIC);
        assert_eq!(<[u8; 32]>::from(key), PUBLIC);
        assert_eq!(key.to_string(), PUBLIC.iter().map(|byte| format!("{byte:02x}")).collect::<String>());
    }

    /// FR-004: debug formatting shows the public half and no byte of the seed.
    #[test]
    fn debug_never_writes_the_private_key() {
        let text = format!("{:?}", IdentityKey::from_seed(SEED));
        let seed_hex: String = SEED.iter().map(|byte| format!("{byte:02x}")).collect();
        assert!(!text.contains(&seed_hex[..16]));
        assert!(text.contains("d75a9801"));
    }
}
