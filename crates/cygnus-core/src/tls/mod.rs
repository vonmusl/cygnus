//! # The TLS profiles — what every connection speaks (spec 004, FR-002, FR-003, FR-018, FR-031 to
//! FR-034).
//!
//! Every TLS cygnus speaks runs on AWS-LC, through aws-lc-rs. Between peers, a [`Profile`] names the key
//! exchanges and the cipher suites an endpoint offers, each in its order of preference — by default
//! X25519MLKEM768 then X25519, ChaCha20-Poly1305 then AES-256-GCM ([`Profile::peers`]) —; TLS agrees
//! the first both ends support, in the accepting end's order. Any TLS 1.3 group or suite the backend
//! implements can be chosen, cygnus's own sntrup761 + X25519 hybrid ([`kx`]) too, and an application
//! can plug in its own ([`custom`]). What is never chosen: Ed25519 alone checks a peer's signature,
//! and the application's generator gives the handshake's random values. The transport's handshake
//! proves each end's Ed25519 key as a raw public key; who a proven key is, and whether it is admitted,
//! is decided right after it, from the chain each end presents (`crate::transport`).
//!
//! Toward the transport's servers — relays, their address discovery, DNS over HTTPS — another profile
//! applies ([`Profile::servers`]), with the Web PKI's signatures, so that stock servers work (FR-034).
//!
//! An end's [`Credentials`] are its identity key and its chain. TLS takes the provider's random source,
//! its groups and its suites as `'static`; those that depend on the instance — its generator, its
//! group number, the application's own — are made once each and kept for the life of the process.

pub mod custom;
pub(crate) mod kx;

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use rustls::crypto::{CryptoProvider, GetRandomFailed, SecureRandom, SupportedKxGroup, WebPkiSupportedAlgorithms};
use rustls::pki_types::{alg_id, AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm};
use rustls::{SignatureScheme, SupportedCipherSuite};
use zeroize::Zeroizing;

use crate::chain::Chain;
use crate::identity::{IdentityKey, NodeId, PublicKey};
use crate::random::SharedRandom;

pub use custom::{CryptoError, CustomCipherSuite, CustomKeyExchange, Hash, PendingExchange};
pub use kx::DEFAULT_GROUP;

/// Which end of a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    /// The end that dialed.
    Dialing,
    /// The end that accepted.
    Accepting,
}

impl fmt::Display for Side {
    /// The side in words.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Side::Dialing => "the dialing end",
            Side::Accepting => "the accepting end",
        })
    }
}

/// What went wrong setting up TLS.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The credentials do not hold together.
    #[error("making the credentials failed: {reason}")]
    Credentials {
        /// Why.
        reason: String,
    },
}

/// Ed25519, checked strictly by cygnus's own key (RFC 8032 §5.1.7), as the provider's one algorithm.
#[derive(Debug)]
struct Ed25519;

impl SignatureVerificationAlgorithm for Ed25519 {
    /// Whether `signature` is `public_key`'s Ed25519 signature of `message`.
    fn verify_signature(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), InvalidSignature> {
        let key: [u8; 32] = public_key.try_into().map_err(|_| InvalidSignature)?;
        let signature: [u8; 64] = signature.try_into().map_err(|_| InvalidSignature)?;
        if PublicKey::from_bytes(key).verifies(message, &signature) { Ok(()) } else { Err(InvalidSignature) }
    }

    /// Ed25519's identifier, for the key.
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED25519
    }

    /// Ed25519's identifier, for the signature.
    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED25519
    }
}

/// The one algorithm, as TLS names it.
static ED25519: Ed25519 = Ed25519;

/// The signatures the provider checks: Ed25519 alone.
static ED25519_ONLY: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms { all: &[&ED25519], mapping: &[(SignatureScheme::ED25519, &[&ED25519])] };

/// What TLS draws — the randoms of every handshake, and anything else it asks for — taken from the
/// application's generator.
struct Source(SharedRandom);

impl fmt::Debug for Source {
    /// A fixed text: a generator's state is never shown.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the application's generator")
    }
}

impl SecureRandom for Source {
    /// `buf` filled by the generator; a draw that fails fails the handshake.
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        self.0.fill(buf).map_err(|_| GetRandomFailed)
    }
}

/// A key exchange TLS may agree: the backend's, cygnus's own, or the application's (FR-002, FR-031,
/// FR-032).
#[derive(Clone, Debug)]
pub enum KeyExchange {
    /// ML-KEM-768 and X25519 together, the session secret depending on both (0x11EC); the default,
    /// ranked first.
    X25519MlKem768,
    /// ML-KEM-768 and secp256r1 together (0x11EB).
    Secp256r1MlKem768,
    /// ML-KEM-768 alone (0x0201).
    MlKem768,
    /// ML-KEM-1024 alone (0x0202).
    MlKem1024,
    /// X25519 alone (0x001D); in the default after the hybrid, for a peer that has no post-quantum
    /// group.
    X25519,
    /// secp256r1 alone (0x0017).
    Secp256r1,
    /// secp384r1 alone (0x0018).
    Secp384r1,
    /// cygnus's own sntrup761 + X25519 hybrid, under the options' group number (0xFE31 by default).
    Sntrup761X25519,
    /// The application's own.
    Custom(Arc<dyn CustomKeyExchange>),
}

/// The built-in key exchanges, each with the word a TOML configuration names it by.
const KEY_EXCHANGES: [(&str, KeyExchange); 8] = [
    ("x25519-mlkem768", KeyExchange::X25519MlKem768),
    ("secp256r1-mlkem768", KeyExchange::Secp256r1MlKem768),
    ("mlkem768", KeyExchange::MlKem768),
    ("mlkem1024", KeyExchange::MlKem1024),
    ("x25519", KeyExchange::X25519),
    ("secp256r1", KeyExchange::Secp256r1),
    ("secp384r1", KeyExchange::Secp384r1),
    ("sntrup761-x25519", KeyExchange::Sntrup761X25519),
];

impl KeyExchange {
    /// The built-in key exchange a TOML configuration names `word`.
    pub fn from_word(word: &str) -> Option<KeyExchange> {
        KEY_EXCHANGES.iter().find(|(name, _)| *name == word).map(|(_, kx)| kx.clone())
    }

    /// The word a TOML configuration names it by; none for the application's own.
    pub fn word(&self) -> Option<&'static str> {
        KEY_EXCHANGES.iter().find(|(_, kx)| kx == self).map(|(name, _)| *name)
    }

    /// The TLS group number it goes by on the wire, cygnus's hybrid under `hybrid`.
    pub fn number(&self, hybrid: u16) -> u16 {
        match self {
            KeyExchange::Sntrup761X25519 => hybrid,
            KeyExchange::Custom(own) => own.group(),
            backend => u16::from(backend.backend().map_or(rustls::NamedGroup::from(0), |group| group.name())),
        }
    }

    /// The backend's group, for the backend's key exchanges.
    fn backend(&self) -> Option<&'static dyn SupportedKxGroup> {
        use rustls::crypto::aws_lc_rs::kx_group;
        Some(match self {
            KeyExchange::X25519MlKem768 => kx_group::X25519MLKEM768,
            KeyExchange::Secp256r1MlKem768 => kx_group::SECP256R1MLKEM768,
            KeyExchange::MlKem768 => kx_group::MLKEM768,
            KeyExchange::MlKem1024 => kx_group::MLKEM1024,
            KeyExchange::X25519 => kx_group::X25519,
            KeyExchange::Secp256r1 => kx_group::SECP256R1,
            KeyExchange::Secp384r1 => kx_group::SECP384R1,
            KeyExchange::Sntrup761X25519 | KeyExchange::Custom(_) => return None,
        })
    }
}

impl PartialEq for KeyExchange {
    /// The same built-in, or the very same application's own.
    fn eq(&self, other: &KeyExchange) -> bool {
        match (self, other) {
            (KeyExchange::Custom(mine), KeyExchange::Custom(theirs)) => Arc::ptr_eq(mine, theirs),
            (mine, theirs) => std::mem::discriminant(mine) == std::mem::discriminant(theirs),
        }
    }
}

impl Eq for KeyExchange {}

/// A TLS 1.3 cipher suite TLS may agree: the backend's or the application's (FR-002, FR-031, FR-033).
#[derive(Clone, Debug)]
pub enum CipherSuite {
    /// ChaCha20-Poly1305 with SHA-256 (0x1303); the default, ranked first.
    ChaCha20Poly1305,
    /// AES-256-GCM with SHA-384 (0x1302); in the default after ChaCha20-Poly1305.
    Aes256Gcm,
    /// AES-128-GCM with SHA-256 (0x1301); in no default, an explicit choice only.
    Aes128Gcm,
    /// The application's own.
    Custom(Arc<dyn CustomCipherSuite>),
}

/// The built-in suites, each with the word a TOML configuration names it by.
const CIPHER_SUITES: [(&str, CipherSuite); 3] =
    [("chacha20-poly1305", CipherSuite::ChaCha20Poly1305), ("aes-256-gcm", CipherSuite::Aes256Gcm), ("aes-128-gcm", CipherSuite::Aes128Gcm)];

impl CipherSuite {
    /// The built-in suite a TOML configuration names `word`.
    pub fn from_word(word: &str) -> Option<CipherSuite> {
        CIPHER_SUITES.iter().find(|(name, _)| *name == word).map(|(_, suite)| suite.clone())
    }

    /// The word a TOML configuration names it by; none for the application's own.
    pub fn word(&self) -> Option<&'static str> {
        CIPHER_SUITES.iter().find(|(_, suite)| suite == self).map(|(name, _)| *name)
    }

    /// The TLS suite number it goes by on the wire.
    pub fn number(&self) -> u16 {
        match self {
            CipherSuite::Custom(own) => own.suite(),
            backend => u16::from(backend.backend().suite()),
        }
    }

    /// The backend's suite; for the application's own, the backend's suite of the same hash, whose
    /// hash and key schedule it takes.
    fn backend(&self) -> SupportedCipherSuite {
        use rustls::crypto::aws_lc_rs::cipher_suite;
        match self {
            CipherSuite::ChaCha20Poly1305 => cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
            CipherSuite::Aes256Gcm => cipher_suite::TLS13_AES_256_GCM_SHA384,
            CipherSuite::Aes128Gcm => cipher_suite::TLS13_AES_128_GCM_SHA256,
            CipherSuite::Custom(own) => match own.hash() {
                Hash::Sha256 => cipher_suite::TLS13_AES_128_GCM_SHA256,
                Hash::Sha384 => cipher_suite::TLS13_AES_256_GCM_SHA384,
            },
        }
    }
}

impl PartialEq for CipherSuite {
    /// The same built-in, or the very same application's own.
    fn eq(&self, other: &CipherSuite) -> bool {
        match (self, other) {
            (CipherSuite::Custom(mine), CipherSuite::Custom(theirs)) => Arc::ptr_eq(mine, theirs),
            (mine, theirs) => std::mem::discriminant(mine) == std::mem::discriminant(theirs),
        }
    }
}

impl Eq for CipherSuite {}

/// What an endpoint offers, each list in its order of preference: TLS agrees the first both ends
/// support, in the accepting end's order (FR-002, FR-034).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Profile {
    /// The key exchanges, the preferred first.
    pub key_exchanges: Vec<KeyExchange>,
    /// The cipher suites, the preferred first.
    pub cipher_suites: Vec<CipherSuite>,
}

impl Profile {
    /// Between peers (constitution, Principle III): X25519MLKEM768, then X25519; ChaCha20-Poly1305,
    /// then AES-256-GCM. Between cygnus nodes, always the first of each.
    pub fn peers() -> Profile {
        Profile { key_exchanges: vec![KeyExchange::X25519MlKem768, KeyExchange::X25519], cipher_suites: vec![CipherSuite::ChaCha20Poly1305, CipherSuite::Aes256Gcm] }
    }

    /// Toward the transport's servers — relays, their address discovery, DNS over HTTPS (FR-034):
    /// the backend's standard lists less AES-128-GCM, post-quantum first — X25519MLKEM768, X25519,
    /// secp256r1, secp384r1; ChaCha20-Poly1305, AES-256-GCM —, so that the transport's stock servers
    /// work.
    pub fn servers() -> Profile {
        Profile {
            key_exchanges: vec![KeyExchange::X25519MlKem768, KeyExchange::X25519, KeyExchange::Secp256r1, KeyExchange::Secp384r1],
            cipher_suites: vec![CipherSuite::ChaCha20Poly1305, CipherSuite::Aes256Gcm],
        }
    }
}

/// Everything made `'static` for TLS so far, each kept for the life of the process: TLS holds what a
/// provider names for as long as any configuration made from it lives, which the process cannot tell.
/// One entry per distinct generator, group number or application's own — not per connection. Each
/// entry holds its `Arc`, so the address it is recognized by is never reused.
#[derive(Default)]
struct Kept {
    /// The random sources, by the generator's address.
    sources: Vec<(usize, &'static Source)>,
    /// cygnus's hybrid groups, by the generator's address and the group number.
    hybrids: Vec<(usize, u16, &'static kx::Hybrid)>,
    /// The application's key exchanges, by their address.
    groups: Vec<(usize, &'static custom::Group)>,
    /// The application's suites, by their address.
    suites: Vec<(usize, SupportedCipherSuite)>,
}

/// The one store of what was made `'static`.
static KEPT: Mutex<Kept> = Mutex::new(Kept { sources: Vec::new(), hybrids: Vec::new(), groups: Vec::new(), suites: Vec::new() });

/// The address of an `Arc`'s data, to recognize it; only compared, never followed.
fn address<T: ?Sized>(arc: &Arc<T>) -> usize {
    Arc::as_ptr(arc) as *const () as usize
}

/// The `'static` random source over `random`, made on first use and kept.
fn source(kept: &mut Kept, random: &SharedRandom) -> &'static Source {
    let at = address(random);
    if let Some((_, found)) = kept.sources.iter().find(|(entry, _)| *entry == at) {
        return found;
    }
    let made: &'static Source = Box::leak(Box::new(Source(Arc::clone(random))));
    kept.sources.push((at, made));
    made
}

/// The key exchange groups of `profile`, in its order: the backend's, cygnus's hybrid under `group`
/// drawing from `random`, the application's own — each made `'static` on first use and kept.
fn groups(kept: &mut Kept, random: &SharedRandom, group: u16, profile: &Profile) -> Vec<&'static dyn SupportedKxGroup> {
    profile
        .key_exchanges
        .iter()
        .map(|kx| -> &'static dyn SupportedKxGroup {
            match kx {
                KeyExchange::Sntrup761X25519 => {
                    let at = address(random);
                    if let Some((_, _, found)) = kept.hybrids.iter().find(|(entry, number, _)| *entry == at && *number == group) {
                        return *found;
                    }
                    let made: &'static kx::Hybrid = Box::leak(Box::new(kx::Hybrid::new(group, Arc::clone(random))));
                    kept.hybrids.push((at, group, made));
                    made
                }
                KeyExchange::Custom(own) => {
                    let at = address(own);
                    if let Some((_, found)) = kept.groups.iter().find(|(entry, _)| *entry == at) {
                        return *found;
                    }
                    let made: &'static custom::Group = Box::leak(Box::new(custom::Group(Arc::clone(own))));
                    kept.groups.push((at, made));
                    made
                }
                backend => backend.backend().unwrap_or(rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768),
            }
        })
        .collect()
}

/// The cipher suites of `profile`, in its order: the backend's, and the application's own, made
/// `'static` on first use and kept.
fn suites(kept: &mut Kept, profile: &Profile) -> Vec<SupportedCipherSuite> {
    profile
        .cipher_suites
        .iter()
        .map(|suite| match suite {
            CipherSuite::Custom(own) => {
                let at = address(own);
                if let Some((_, found)) = kept.suites.iter().find(|(entry, _)| *entry == at) {
                    return *found;
                }
                let same_hash = match suite.backend() {
                    SupportedCipherSuite::Tls13(backend) => backend,
                    SupportedCipherSuite::Tls12(_) => unreachable!("the backend's suites of each hash are TLS 1.3 ones"),
                };
                let made = custom::suite(Arc::clone(own), same_hash);
                kept.suites.push((at, made));
                made
            }
            backend => backend.backend(),
        })
        .collect()
}

/// The provider between peers (FR-002, FR-018, FR-031 to FR-033): `profile`'s key exchanges and
/// suites in its order, cygnus's hybrid under `group`, Ed25519 alone to check a signature, and `random`
/// for the handshake's random values. The transport takes the Initial packets' AES-128-GCM apart from
/// it (cygnus's patch, 004 AD-05).
pub(crate) fn provider(random: &SharedRandom, group: u16, profile: &Profile) -> Arc<CryptoProvider> {
    let mut kept = KEPT.lock().unwrap_or_else(PoisonError::into_inner);
    Arc::new(CryptoProvider {
        cipher_suites: suites(&mut kept, profile),
        kx_groups: groups(&mut kept, random, group, profile),
        signature_verification_algorithms: ED25519_ONLY,
        secure_random: source(&mut kept, random),
        ..rustls::crypto::aws_lc_rs::default_provider()
    })
}

/// The provider toward the transport's servers (FR-034): `profile`'s key exchanges and suites in its
/// order, every signature scheme the backend checks for the Web PKI, and `random` for the handshake's
/// random values.
pub(crate) fn servers_provider(random: &SharedRandom, group: u16, profile: &Profile) -> Arc<CryptoProvider> {
    let mut kept = KEPT.lock().unwrap_or_else(PoisonError::into_inner);
    Arc::new(CryptoProvider {
        cipher_suites: suites(&mut kept, profile),
        kx_groups: groups(&mut kept, random, group, profile),
        secure_random: source(&mut kept, random),
        ..rustls::crypto::aws_lc_rs::default_provider()
    })
}

/// An end's credentials: its identity key, and the chain it presents (FR-003). Clones share the one
/// key, which wipes itself when the last of them goes.
#[derive(Clone)]
pub struct Credentials {
    /// The chain, the end's own link first; empty when its key is an authority.
    chain: Chain,
    /// The identity key.
    key: Arc<IdentityKey>,
}

impl Credentials {
    /// The credentials of `chain` and `key`, refusing a chain whose leaf is not `key`'s public half.
    pub fn new(chain: Chain, key: IdentityKey) -> Result<Credentials, Error> {
        if let Some(leaf) = chain.leaf()
            && leaf != key.public_key()
        {
            return Err(Error::Credentials { reason: format!("the chain's leaf is node {}, and the key is node {}", leaf.id(), key.public_key().id()) });
        }
        Ok(Credentials { chain, key: Arc::new(key) })
    }

    /// Credentials whose chain is not their key's — for the tests alone, which show such a peer refused.
    #[cfg(test)]
    pub(crate) fn forged(chain: Chain, key: IdentityKey) -> Credentials {
        Credentials { chain, key: Arc::new(key) }
    }

    /// The chain presented.
    pub fn chain(&self) -> &Chain {
        &self.chain
    }

    /// The public key these credentials prove.
    pub fn public_key(&self) -> PublicKey {
        self.key.public_key()
    }

    /// The identifier these credentials prove.
    pub fn id(&self) -> NodeId {
        self.public_key().id()
    }

    /// The identity key's seed, for the transport's own key; wiped when dropped.
    pub(crate) fn seed(&self) -> Zeroizing<[u8; 32]> {
        self.key.seed()
    }

    /// The identity key's signature of `message`, a statement the node makes about itself
    /// ([`IdentityKey::sign`]).
    #[cfg(feature = "lookup")]
    pub(crate) fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.key.sign(message)
    }
}

impl fmt::Debug for Credentials {
    /// The identifier and the chain's length; never the key.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials").field("id", &self.id()).field("chain", &self.chain.links().len()).finish()
    }
}

/// PEM text, read (RFC 7468): the identity key reaches cygnus as text more often than as DER — what
/// openssl writes, what a TOML configuration holds —, read here through the TLS library's own reader,
/// so that no other module names it.
pub(crate) mod pem {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::PrivatePkcs8KeyDer;

    /// The DER of the one PKCS #8 private key in `text`, held so that it is wiped when dropped.
    pub(crate) fn private_key(text: &str) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
        let key = PrivatePkcs8KeyDer::from_pem_slice(text.as_bytes()).map_err(|error| format!("the text holds no PRIVATE KEY block: {error}"))?;
        Ok(zeroize::Zeroizing::new(key.secret_pkcs8_der().to_vec()))
    }
}

#[cfg(test)]
pub(crate) mod tests;
