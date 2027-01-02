//! # TLS — what every connection speaks (spec 004, FR-002, FR-003, FR-018, FR-032 to FR-034, FR-037,
//! FR-040, FR-041).
//!
//! Every TLS cygnus speaks runs on the application's cryptographic backend (`crate::backend`), made
//! the TLS library's by [`adapt`]: an endpoint offers the backend's key exchanges and cipher suites,
//! each in the backend's order, and TLS agrees the first both ends support, in the dialing end's order
//! (spec 004, AD-05); QUIC's Initial packets take the backend's `TLS_AES_128_GCM_SHA256`. What is never
//! the backend's: Ed25519 alone checks a peer's signature, the identity's own (spec 001, FR-015). The
//! transport's handshake proves each end's Ed25519 key as a raw public key; who a proven key is, and
//! whether it is admitted, is decided right after it, from the chain each end presents
//! (`crate::transport`).
//!
//! The transport's servers — relays and their address discovery — are offered the same lists, the
//! transport taking one provider for both. A relay's certificate is checked by its key, with the
//! identity's Ed25519, or under the Web PKI with the backend's signature checks ([`web_pki`]), and
//! never with a check of cygnus's choosing (FR-034, FR-040).
//!
//! An end's [`Credentials`] are its identity key and its chain. TLS takes the provider's generator,
//! groups, suites and signature algorithms as `'static`: each object of a backend is made the TLS
//! library's once, kept for the life of the process and recognized by its own pointer — never one per
//! endpoint or connection —, so that every endpoint runs on its own backend's objects alone, and two
//! endpoints of one process on two backends side by side (FR-041).

pub(crate) mod adapt;
pub(crate) mod relay;

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use rustls::crypto::{CryptoProvider, SupportedKxGroup, WebPkiSupportedAlgorithms};
use rustls::pki_types::{alg_id, AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm};
use rustls::{SignatureScheme, SupportedCipherSuite};
use zeroize::Zeroizing;

use crate::backend::{Backend, CipherSuite, KeyExchange, WebPki};
use crate::chain::Chain;
use crate::identity::{IdentityKey, PublicKey};
use crate::random::Random;

/// Which end of a connection: the admission's, re-exported where the handshake's errors name it.
pub use crate::admission::Side;

/// What went wrong setting up TLS.
///
/// A later release may add a kind.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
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

/// How the transport's servers' signatures are checked, from what a backend gives (FR-034, FR-040).
#[derive(Clone, Copy)]
pub(crate) struct Checks {
    /// The backend's own algorithms, which a certificate's path under the Web PKI is checked with; none
    /// when the backend gives none, and then no server is checked under the Web PKI.
    pub(crate) web_pki: Option<WebPkiSupportedAlgorithms>,
    /// What a server's handshake signature is checked with: Ed25519 — the identity's — for a relay
    /// checked by its key, and the backend's algorithms for every other scheme.
    pub(crate) handshakes: WebPkiSupportedAlgorithms,
}

/// Everything made `'static` for TLS so far, each kept for the life of the process: TLS holds what a
/// provider names for as long as any configuration made from it lives, which the process cannot tell.
/// One entry per object of a backend — the very object, recognized by its pointer —, never one per
/// endpoint or connection; a backend lives for the program, so no pointer is ever reused.
struct Kept {
    /// The generators, as TLS's random sources.
    sources: Vec<(&'static dyn Random, &'static adapt::Source)>,
    /// The key exchanges with the generator handed to them, as TLS's groups: one per pair, so that two
    /// backends sharing an exchange each hand it their own generator.
    groups: Vec<&'static adapt::Group>,
    /// The cipher suites, as TLS's.
    suites: Vec<(&'static dyn CipherSuite, SupportedCipherSuite)>,
    /// The lists of Web PKI checks, as TLS's signature algorithms.
    checks: Vec<(Vec<&'static dyn WebPki>, Checks)>,
}

/// The one store of what was made `'static`.
static KEPT: Mutex<Kept> = Mutex::new(Kept { sources: Vec::new(), groups: Vec::new(), suites: Vec::new(), checks: Vec::new() });

/// What `entries` holds for `key` — the very object, by its pointer —, made by `make` on first use and
/// kept.
fn entry<K: ?Sized, V: Copy>(entries: &mut Vec<(&'static K, V)>, key: &'static K, make: impl FnOnce() -> V) -> V {
    if let Some((_, found)) = entries.iter().find(|(kept, _)| std::ptr::eq(*kept, key)) {
        return *found;
    }
    let made = make();
    entries.push((key, made));
    made
}

/// The backend's generator, as TLS's random source.
fn source(kept: &mut Kept, random: &'static dyn Random) -> &'static adapt::Source {
    entry(&mut kept.sources, random, || &*Box::leak(Box::new(adapt::Source(random))))
}

/// The backend's key exchanges, in its order, as TLS's groups, each handed the backend's generator
/// `random` (FR-032).
fn groups(kept: &mut Kept, own: &[&'static dyn KeyExchange], random: &'static dyn Random) -> Vec<&'static dyn SupportedKxGroup> {
    own.iter()
        .map(|exchange| {
            let found = kept.groups.iter().find(|group| std::ptr::eq(group.exchange, *exchange) && std::ptr::eq(group.random, random));
            let group: &'static adapt::Group = match found {
                Some(group) => group,
                None => {
                    let made: &'static adapt::Group = Box::leak(Box::new(adapt::Group { exchange: *exchange, random }));
                    kept.groups.push(made);
                    made
                }
            };
            group as &'static dyn SupportedKxGroup
        })
        .collect()
}

/// The backend's cipher suites, in its order, as TLS's.
fn suites(kept: &mut Kept, own: &[&'static dyn CipherSuite]) -> Vec<SupportedCipherSuite> {
    own.iter().map(|suite| entry(&mut kept.suites, *suite, || adapt::suite(*suite))).collect()
}

/// `items`, kept for the life of the process.
fn forever<T>(items: Vec<T>) -> &'static [T] {
    Box::leak(items.into_boxed_slice())
}

/// The algorithms of `signatures` for each TLS scheme they check, in the order the schemes first appear.
fn by_scheme(signatures: &'static [adapt::Signature]) -> Vec<(SignatureScheme, &'static [&'static dyn SignatureVerificationAlgorithm])> {
    let mut schemes: Vec<u16> = Vec::new();
    for scheme in signatures.iter().filter_map(|signature| signature.0.scheme()) {
        if !schemes.contains(&scheme) {
            schemes.push(scheme);
        }
    }
    schemes
        .into_iter()
        .map(|scheme| {
            let algorithms = signatures.iter().filter(|signature| signature.0.scheme() == Some(scheme)).map(|signature| signature as &'static dyn SignatureVerificationAlgorithm).collect();
            (SignatureScheme::from(scheme), forever(algorithms))
        })
        .collect()
}

/// The checks of `own`, a backend's Web PKI: its algorithms, and the handshakes' — Ed25519, the
/// identity's, first and alone for its scheme, then the backend's for every other.
fn checks_of(own: &[&'static dyn WebPki]) -> Checks {
    if own.is_empty() {
        return Checks { web_pki: None, handshakes: ED25519_ONLY };
    }
    let signatures = forever(own.iter().map(|check| adapt::Signature(*check)).collect());
    let all = forever(signatures.iter().map(|signature| signature as &'static dyn SignatureVerificationAlgorithm).collect());
    let mapping = by_scheme(signatures);
    let web_pki = WebPkiSupportedAlgorithms { all, mapping: forever(mapping.clone()) };
    let mut handshakes = vec![(SignatureScheme::ED25519, ED25519_ONLY.all)];
    handshakes.extend(mapping.into_iter().filter(|(scheme, _)| *scheme != SignatureScheme::ED25519));
    let handshakes_all = forever([ED25519_ONLY.all, all].concat());
    Checks { web_pki: Some(web_pki), handshakes: WebPkiSupportedAlgorithms { all: handshakes_all, mapping: forever(handshakes) } }
}

/// The provider of an endpoint on `backend` (FR-002, FR-018, FR-032, FR-033, FR-041): the backend's
/// key exchanges, each handed the backend's generator, and suites in its order, Ed25519 alone to check
/// a peer's signature, the backend's generator for the handshake's random values, and a key provider
/// that loads no key. The transport
/// takes the Initial packets' AES-128-GCM from its suites, and offers the transport's servers the same
/// lists (004 AD-05, FR-034).
pub(crate) fn provider<B: Backend>(backend: &'static B) -> Arc<CryptoProvider> {
    let mut kept = KEPT.lock().unwrap_or_else(PoisonError::into_inner);
    Arc::new(CryptoProvider {
        cipher_suites: suites(&mut kept, backend.cipher_suites()),
        kx_groups: groups(&mut kept, backend.key_exchanges(), backend),
        signature_verification_algorithms: ED25519_ONLY,
        secure_random: source(&mut kept, backend),
        key_provider: &adapt::NO_KEYS,
    })
}

/// How the transport's servers' signatures are checked on `backend`: by its Web PKI checks, made
/// `'static` once per list (FR-034, FR-040).
pub(crate) fn web_pki<B: Backend>(backend: &'static B) -> Checks {
    let own = backend.web_pki();
    let mut kept = KEPT.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((_, found)) = kept.checks.iter().find(|(list, _)| list.len() == own.len() && list.iter().zip(own).all(|(kept, given)| std::ptr::eq(*kept, *given))) {
        return *found;
    }
    let made = checks_of(own);
    kept.checks.push((own.to_vec(), made));
    made
}

/// `provider` with the signature algorithms `algorithms` — the provider a Web PKI verifier is built
/// with, the transport handing in its own.
pub(crate) fn checking(provider: &CryptoProvider, algorithms: WebPkiSupportedAlgorithms) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider { signature_verification_algorithms: algorithms, ..provider.clone() })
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
            return Err(Error::Credentials { reason: format!("the chain's leaf is node {}, and the key is node {}", leaf, key.public_key()) });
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

    /// The identity key, which signs the node's own record (spec 007, FR-011).
    pub(crate) fn key(&self) -> &IdentityKey {
        &self.key
    }

    /// The public key these credentials prove.
    pub fn public_key(&self) -> PublicKey {
        self.key.public_key()
    }

    /// The identity key's seed, for the transport's own key; wiped when dropped.
    pub(crate) fn seed(&self) -> Zeroizing<[u8; 32]> {
        self.key.seed()
    }
}

impl fmt::Debug for Credentials {
    /// The identifier and the chain's length; never the key.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials").field("key", &self.public_key()).field("chain", &self.chain.links().len()).finish()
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
