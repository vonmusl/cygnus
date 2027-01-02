//! A cryptographic backend for cygnus on AWS-LC (spec 004, FR-043): what cygnus's constitution
//! recommends, and nothing else, behind `cygnus-core`'s backend interfaces.
//!
//! | What | Offered |
//! |---|---|
//! | Key exchanges | X25519MLKEM768 (`0x11ec`), X25519 (`0x001d`) |
//! | Cipher suites | ChaCha20-Poly1305 (`0x1303`), AES-256-GCM (`0x1302`), AES-128-GCM (`0x1301`), the last the one QUIC protects its Initial packets with |
//! | The Web PKI | every signature check of AWS-LC's that rustls's Web PKI table holds |
//! | Random bytes | AWS-LC's generator, as [`Generator`] and as the backend's own |
//!
//! An application takes the one profile by its name, [`AwsLc::recommended`] — the key exchanges and
//! the suites in the order above —, or lists its own from those with [`AwsLc::new`], in its order; or
//! it builds a backend of its own type from the pieces ([`Exchange::get`], [`Suite::get`],
//! [`web_pki`], [`Generator`]), beside key exchanges and suites of its own. Nothing is chosen unless
//! it names it: `cygnus-core` has no default backend, and this crate is not one.
//!
//! ```
//! use cygnus_aws_lc::{AwsLc, Exchange, Suite};
//!
//! // The profile, one for the process: what `Endpoint::bind` takes.
//! let recommended: &'static AwsLc = AwsLc::recommended();
//!
//! // Lists of the application's own, kept for the process, as `bind` asks.
//! let own = AwsLc::new(&[Exchange::X25519], &[Suite::Aes256Gcm, Suite::Aes128Gcm]).expect("a backend cygnus-core takes");
//! let own: &'static AwsLc = Box::leak(Box::new(own));
//! # let _ = (recommended, own);
//! ```
//!
//! It writes no primitive and no construction of its own: X25519MLKEM768 is rustls's over AWS-LC — its
//! combination of its two halves among it —, and everything else is AWS-LC's, called through aws-lc-rs.
//! Every object is made once and lives for the process, as the interfaces ask.
//!
//! **Where the key exchanges' secrets come from.** X25519's private key is drawn from the generator the
//! endpoint hands the exchange — the backend's —, so a backend of the application's own type with a
//! generator of its own (with [`Exchange::get`]) has X25519 draw from that generator. X25519MLKEM768's
//! secrets come from AWS-LC's own generator whatever the endpoint hands it: aws-lc-rs builds ML-KEM keys
//! and encapsulations from no other (spec 004, AD-12). An application that must draw every secret from
//! a generator of its own lists X25519 alone here, or takes `cygnus-rustcrypto`.

#![warn(clippy::exhaustive_enums)]

use std::fmt;
use std::sync::LazyLock;

use aws_lc_rs::aead::{self, quic, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::{agreement, digest, hkdf, hmac};
use cygnus_core::backend::{check, Aead, Backend, CipherSuite, CryptoError, Hash, HashState, HeaderProtection, KeyExchange, KeySchedule, PendingExchange, Refused, WebPki, NONCE_LEN, SAMPLE_LEN, TAG_LEN};
use cygnus_core::random::{Random, RandomError};
use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::crypto::{ActiveKeyExchange, SupportedKxGroup};
use rustls::pki_types::SignatureVerificationAlgorithm;
use zeroize::Zeroizing;

#[cfg(test)]
mod tests;

/// The error of an AWS-LC call that failed, `what` saying which.
fn failed(what: &str) -> CryptoError {
    CryptoError::new(format!("AWS-LC refused {what}"))
}

/// One of rustls's key exchanges over AWS-LC, as `cygnus-core`'s interface asks it.
struct Group(&'static dyn SupportedKxGroup);

impl fmt::Debug for Group {
    /// Its TLS group.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AWS-LC {:?}", self.0.name())
    }
}

/// An exchange of rustls's started.
struct Started(Box<dyn ActiveKeyExchange>);

impl PendingExchange for Started {
    /// Its share.
    fn share(&self) -> &[u8] {
        self.0.pub_key()
    }

    /// The secret, from the peer's share.
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let secret = self.0.complete(peer).map_err(|error| CryptoError::new(error.to_string()))?;
        Ok(Zeroizing::new(secret.secret_bytes().to_vec()))
    }
}

impl KeyExchange for Group {
    /// Its TLS group number.
    fn group(&self) -> u16 {
        u16::from(self.0.name())
    }

    /// The dialing end's half, both halves' secrets drawn from AWS-LC's generator (004 AD-12).
    fn start(&self, _: &dyn Random) -> Result<Box<dyn PendingExchange>, CryptoError> {
        let active = self.0.start().map_err(|error| CryptoError::new(error.to_string()))?;
        Ok(Box::new(Started(active)))
    }

    /// The accepting end's part at once: ML-KEM answers with its ciphertext; the secrets AWS-LC's
    /// generator's (004 AD-12).
    fn respond(&self, peer: &[u8], _: &dyn Random) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
        let done = self.0.start_and_complete(peer).map_err(|error| CryptoError::new(error.to_string()))?;
        Ok((done.pub_key, Zeroizing::new(done.secret.secret_bytes().to_vec())))
    }
}

/// X25519MLKEM768: rustls's combination of X25519 and ML-KEM-768 over AWS-LC, whose secrets AWS-LC
/// draws from its own generator — aws-lc-rs builds ML-KEM keys from no other (004 AD-12).
static X25519MLKEM768: Group = Group(kx_group::X25519MLKEM768);

/// X25519 over AWS-LC, its private key drawn from the generator the endpoint hands it (FR-043).
#[derive(Debug)]
struct X25519Exchange;

/// The one X25519 exchange.
static X25519: X25519Exchange = X25519Exchange;

/// An X25519 exchange started: the private key, kept until the peer's share arrives — AWS-LC wipes it
/// when it is freed —, and this end's share.
struct X25519Started {
    /// The private key.
    private: agreement::PrivateKey,
    /// This end's public key.
    share: [u8; 32],
}

/// The refusal of a peer's X25519 share: not 32 bytes, or a key of small order, whose secret is all
/// zeros and which AWS-LC refuses (RFC 7748 §6.1, RFC 8446 §7.4.2).
fn invalid_x25519_share() -> CryptoError {
    CryptoError::new("the peer's key share is not an X25519 public key")
}

impl PendingExchange for X25519Started {
    /// This end's public key.
    fn share(&self) -> &[u8] {
        &self.share
    }

    /// The secret of the private key and the peer's public key.
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        agreement::agree(&self.private, agreement::UnparsedPublicKey::new(&agreement::X25519, peer), invalid_x25519_share(), |secret| Ok(Zeroizing::new(secret.to_vec())))
    }
}

impl KeyExchange for X25519Exchange {
    /// X25519's number.
    fn group(&self) -> u16 {
        0x001D
    }

    /// A fresh key pair: the private key 32 bytes drawn from `random`, wiped here once AWS-LC holds them.
    fn start(&self, random: &dyn Random) -> Result<Box<dyn PendingExchange>, CryptoError> {
        let mut drawn = Zeroizing::new([0u8; 32]);
        random.fill(&mut drawn[..]).map_err(|error| CryptoError::new(format!("the generator failed: {error}")))?;
        let private = agreement::PrivateKey::from_private_key(&agreement::X25519, &drawn[..]).map_err(|_| failed("the X25519 key"))?;
        let public = private.compute_public_key().map_err(|_| failed("the X25519 public key"))?;
        let share: [u8; 32] = public.as_ref().try_into().map_err(|_| failed("the X25519 public key"))?;
        Ok(Box::new(X25519Started { private, share }))
    }
}

/// A suite's key schedule on AWS-LC: its digest, HMAC and HKDF.
struct Schedule {
    /// The hash, as `cygnus-core` names it.
    hash: Hash,
    /// The digest.
    digest: &'static digest::Algorithm,
    /// The HMAC.
    hmac: hmac::Algorithm,
    /// The HKDF.
    hkdf: hkdf::Algorithm,
}

impl fmt::Debug for Schedule {
    /// Its hash.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AWS-LC {:?}", self.hash)
    }
}

/// A digest running.
struct Hashing(digest::Context);

impl HashState for Hashing {
    /// Feeds `data`.
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    /// A copy running on apart.
    fn fork(&self) -> Box<dyn HashState> {
        Box::new(Hashing(self.0.clone()))
    }

    /// The digest.
    fn finish(self: Box<Self>, out: &mut [u8]) {
        out.copy_from_slice(self.0.finish().as_ref());
    }
}

/// An output length, as AWS-LC's HKDF takes it.
struct Length(usize);

impl hkdf::KeyType for Length {
    /// It.
    fn len(&self) -> usize {
        self.0
    }
}

impl KeySchedule for Schedule {
    /// Its hash.
    fn hash(&self) -> Hash {
        self.hash
    }

    /// An empty digest.
    fn start(&self) -> Box<dyn HashState> {
        Box::new(Hashing(digest::Context::new(self.digest)))
    }

    /// HMAC over the parts.
    fn hmac(&self, key: &[u8], parts: &[&[u8]], tag: &mut [u8]) {
        let key = hmac::Key::new(self.hmac, key);
        let mut context = hmac::Context::with_key(&key);
        for part in parts {
            context.update(part);
        }
        tag.copy_from_slice(context.sign().as_ref());
    }

    /// HKDF-Extract: the HMAC of `ikm` under `salt`, an empty salt the hash's length of zeros (RFC 5869
    /// §2.2).
    fn extract(&self, salt: &[u8], ikm: &[u8], prk: &mut [u8]) {
        let zeros = [0u8; 48];
        let salt = if salt.is_empty() { &zeros[..self.hash.output_len()] } else { salt };
        self.hmac(salt, &[ikm], prk);
    }

    /// HKDF-Expand, AWS-LC's.
    fn expand(&self, prk: &[u8], info: &[&[u8]], okm: &mut [u8]) {
        let prk = hkdf::Prk::new_less_safe(self.hkdf, prk);
        prk.expand(info, Length(okm.len())).and_then(|expanded| expanded.fill(okm)).expect("cygnus asks no HKDF output longer than 255 hashes");
    }
}

/// SHA-256's key schedule.
static SHA256: Schedule = Schedule { hash: Hash::Sha256, digest: &digest::SHA256, hmac: hmac::HMAC_SHA256, hkdf: hkdf::HKDF_SHA256 };

/// SHA-384's key schedule.
static SHA384: Schedule = Schedule { hash: Hash::Sha384, digest: &digest::SHA384, hmac: hmac::HMAC_SHA384, hkdf: hkdf::HKDF_SHA384 };

/// A TLS 1.3 suite on AWS-LC.
struct Sealer {
    /// Its TLS number.
    number: u16,
    /// Its name.
    name: &'static str,
    /// The AEAD.
    aead: &'static aead::Algorithm,
    /// The header protection.
    hp: &'static quic::Algorithm,
    /// The key schedule.
    schedule: &'static Schedule,
    /// RFC 9001 §6.6's limits: the packets one key may seal, and those it may fail to open.
    limits: (u64, u64),
}

impl fmt::Debug for Sealer {
    /// Its name.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AWS-LC {}", self.name)
    }
}

/// An AEAD keyed.
struct Sealing(LessSafeKey);

impl Aead for Sealing {
    /// Sealed in place, the tag apart.
    fn seal(&self, nonce: &[u8; NONCE_LEN], aad: &[u8], in_out: &mut [u8]) -> Result<[u8; TAG_LEN], CryptoError> {
        let tag = self.0.seal_in_place_separate_tag(Nonce::assume_unique_for_key(*nonce), Aad::from(aad), in_out).map_err(|_| failed("a seal"))?;
        tag.as_ref().try_into().map_err(|_| failed("a tag of 16 bytes"))
    }

    /// Opened in place, the tag apart.
    fn open(&self, nonce: &[u8; NONCE_LEN], aad: &[u8], in_out: &mut [u8], tag: &[u8; TAG_LEN]) -> Result<(), CryptoError> {
        self.0.open_in_place_separate_tag(Nonce::assume_unique_for_key(*nonce), Aad::from(aad), tag, in_out).map(|_| ()).map_err(|_| failed("to open it"))
    }
}

/// A header protection keyed.
struct Masking(quic::HeaderProtectionKey);

impl HeaderProtection for Masking {
    /// The mask.
    fn mask(&self, sample: &[u8; SAMPLE_LEN]) -> Result<[u8; 5], CryptoError> {
        self.0.new_mask(sample).map_err(|_| failed("a header mask"))
    }
}

impl CipherSuite for Sealer {
    /// Its number.
    fn suite(&self) -> u16 {
        self.number
    }

    /// Its AEAD's key length.
    fn key_len(&self) -> usize {
        self.aead.key_len()
    }

    /// Its schedule.
    fn key_schedule(&self) -> &'static dyn KeySchedule {
        self.schedule
    }

    /// Its AEAD under `key`.
    fn aead(&self, key: &[u8]) -> Result<Box<dyn Aead>, CryptoError> {
        let key = UnboundKey::new(self.aead, key).map_err(|_| failed("the key"))?;
        Ok(Box::new(Sealing(LessSafeKey::new(key))))
    }

    /// Its header protection under `key`.
    fn header_protection(&self, key: &[u8]) -> Result<Box<dyn HeaderProtection>, CryptoError> {
        Ok(Box::new(Masking(quic::HeaderProtectionKey::new(self.hp, key).map_err(|_| failed("the header key"))?)))
    }

    /// RFC 9001 §6.6's.
    fn confidentiality_limit(&self) -> u64 {
        self.limits.0
    }

    /// RFC 9001 §6.6's.
    fn integrity_limit(&self) -> u64 {
        self.limits.1
    }
}

/// `TLS_CHACHA20_POLY1305_SHA256`: no key seals the 2^62 packets QUIC can number, so its only limit is
/// the 2^36 packets that may fail to open (RFC 9001 §6.6).
static CHACHA20_POLY1305: Sealer = Sealer { number: 0x1303, name: "TLS_CHACHA20_POLY1305_SHA256", aead: &aead::CHACHA20_POLY1305, hp: &quic::CHACHA20, schedule: &SHA256, limits: (u64::MAX, 1 << 36) };

/// `TLS_AES_256_GCM_SHA384`: 2^23 packets sealed, 2^52 failed to open (RFC 9001 §6.6).
static AES_256_GCM: Sealer = Sealer { number: 0x1302, name: "TLS_AES_256_GCM_SHA384", aead: &aead::AES_256_GCM, hp: &quic::AES_256, schedule: &SHA384, limits: (1 << 23, 1 << 52) };

/// `TLS_AES_128_GCM_SHA256`: QUIC's Initial packets', and the same limits as AES-256-GCM's.
static AES_128_GCM: Sealer = Sealer { number: 0x1301, name: "TLS_AES_128_GCM_SHA256", aead: &aead::AES_128_GCM, hp: &quic::AES_128, schedule: &SHA256, limits: (1 << 23, 1 << 52) };

/// One of AWS-LC's signature checks of the Web PKI, from rustls's table.
struct Check {
    /// The TLS scheme it checks, when a handshake may use it.
    scheme: Option<u16>,
    /// The check.
    algorithm: &'static dyn SignatureVerificationAlgorithm,
    /// Its key's algorithm identifier.
    public_key: Vec<u8>,
    /// Its signature's algorithm identifier.
    signature: Vec<u8>,
}

impl fmt::Debug for Check {
    /// Its scheme.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AWS-LC's check of {:?}", self.scheme)
    }
}

impl WebPki for Check {
    /// Its scheme.
    fn scheme(&self) -> Option<u16> {
        self.scheme
    }

    /// Its key's identifier.
    fn public_key_algorithm(&self) -> &[u8] {
        &self.public_key
    }

    /// Its signature's identifier.
    fn signature_algorithm(&self) -> &[u8] {
        &self.signature
    }

    /// AWS-LC's verdict.
    fn verify(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        self.algorithm.verify_signature(public_key, message, signature).map_err(|_| CryptoError::new("the signature does not verify"))
    }
}

/// AWS-LC's signature checks of the Web PKI, each with the TLS scheme it checks, if any; made once.
static CHECKS: LazyLock<Vec<Check>> = LazyLock::new(|| {
    let algorithms = default_provider().signature_verification_algorithms;
    algorithms
        .all
        .iter()
        .map(|algorithm| {
            let scheme = algorithms.mapping.iter().find(|(_, used)| used.iter().any(|one| std::ptr::eq(*one, *algorithm))).map(|(scheme, _)| u16::from(*scheme));
            Check { scheme, algorithm: *algorithm, public_key: algorithm.public_key_alg_id().as_ref().to_vec(), signature: algorithm.signature_alg_id().as_ref().to_vec() }
        })
        .collect()
});

/// The checks of [`CHECKS`], as `cygnus-core`'s interface takes them.
static WEB_PKI: LazyLock<Vec<&'static dyn WebPki>> = LazyLock::new(|| CHECKS.iter().map(|check| check as &'static dyn WebPki).collect());

/// AWS-LC's signature checks of the Web PKI, the table rustls keeps over AWS-LC; made once.
fn checks() -> &'static [&'static dyn WebPki] {
    &WEB_PKI
}

/// AWS-LC's generator, its failure told as `cygnus-core` asks.
fn draw(dest: &mut [u8]) -> Result<(), RandomError> {
    aws_lc_rs::rand::fill(dest).map_err(|_| RandomError::Failed { length: dest.len(), reason: "AWS-LC's generator failed".into() })
}

/// A key exchange the crate offers.
///
/// A later release may add a kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Exchange {
    /// X25519MLKEM768 (`0x11ec`): X25519 and ML-KEM-768 at once — post-quantum, beside a classical
    /// half.
    X25519MlKem768,
    /// X25519 (`0x001d`).
    X25519,
}

/// The one object of `exchange`, for the process.
fn exchange(exchange: Exchange) -> &'static dyn KeyExchange {
    match exchange {
        Exchange::X25519MlKem768 => &X25519MLKEM768,
        Exchange::X25519 => &X25519,
    }
}

impl Exchange {
    /// The key exchange, as `cygnus-core`'s interface takes it: one object for the process.
    pub fn get(self) -> &'static dyn KeyExchange {
        exchange(self)
    }
}

/// A cipher suite the crate offers.
///
/// A later release may add a kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Suite {
    /// `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`).
    ChaCha20Poly1305,
    /// `TLS_AES_256_GCM_SHA384` (`0x1302`).
    Aes256Gcm,
    /// `TLS_AES_128_GCM_SHA256` (`0x1301`): the one QUIC protects its Initial packets with, which
    /// every backend gives.
    Aes128Gcm,
}

/// The one object of `suite`, for the process.
fn suite(suite: Suite) -> &'static dyn CipherSuite {
    match suite {
        Suite::ChaCha20Poly1305 => &CHACHA20_POLY1305,
        Suite::Aes256Gcm => &AES_256_GCM,
        Suite::Aes128Gcm => &AES_128_GCM,
    }
}

impl Suite {
    /// The suite, as `cygnus-core`'s interface takes it: one object for the process.
    pub fn get(self) -> &'static dyn CipherSuite {
        suite(self)
    }
}

/// AWS-LC's signature checks of the Web PKI — every one rustls's Web PKI table holds over AWS-LC —,
/// as `cygnus-core`'s interface takes them: one table for the process.
pub fn web_pki() -> &'static [&'static dyn WebPki] {
    checks()
}

/// AWS-LC's generator, for a backend of the application's own type.
#[derive(Clone, Copy, Debug, Default)]
pub struct Generator;

impl Random for Generator {
    /// AWS-LC's random bytes.
    fn fill(&self, dest: &mut [u8]) -> Result<(), RandomError> {
        draw(dest)
    }
}

/// A backend on AWS-LC: key exchanges and cipher suites in the application's order, every Web PKI
/// check of [`web_pki`], AWS-LC's generator. `Endpoint::bind` takes it for the process.
#[derive(Debug)]
pub struct AwsLc {
    /// Its key exchanges, in order.
    exchanges: Vec<&'static dyn KeyExchange>,
    /// Its suites, in order.
    suites: Vec<&'static dyn CipherSuite>,
}

/// The key exchanges of the profile: the post-quantum one first.
const PROFILE_EXCHANGES: [Exchange; 2] = [Exchange::X25519MlKem768, Exchange::X25519];

/// The suites of the profile: Bernstein's cipher first, then the 256-bit key, then QUIC's Initial one.
const PROFILE_SUITES: [Suite; 3] = [Suite::ChaCha20Poly1305, Suite::Aes256Gcm, Suite::Aes128Gcm];

/// A backend of `exchanges` and `suites`, in that order, judged as an endpoint would judge it.
fn chosen(exchanges: &[Exchange], suites: &[Suite]) -> Result<AwsLc, Refused> {
    let backend = AwsLc { exchanges: exchanges.iter().map(|one| exchange(*one)).collect(), suites: suites.iter().map(|one| suite(*one)).collect() };
    check(&backend)?;
    Ok(backend)
}

/// The profile, made once.
static PROFILE: LazyLock<AwsLc> = LazyLock::new(|| chosen(&PROFILE_EXCHANGES, &PROFILE_SUITES).expect("the profile is a backend cygnus-core takes"));

impl AwsLc {
    /// The profile cygnus's constitution recommends: X25519MLKEM768 then X25519; ChaCha20-Poly1305,
    /// AES-256-GCM, then AES-128-GCM. One for the process.
    pub fn recommended() -> &'static AwsLc {
        &PROFILE
    }

    /// A backend of the application's lists, in its order; refused, naming why, by `cygnus-core`'s own
    /// judgement of a backend — the one every endpoint makes —: a list that is empty, a key exchange or
    /// a suite named twice, or suites without [`Suite::Aes128Gcm`], which QUIC's Initial packets need.
    /// `Endpoint::bind` takes a backend for the process: keep what this gives in a `static`, or leak it
    /// once.
    pub fn new(exchanges: &[Exchange], suites: &[Suite]) -> Result<AwsLc, Refused> {
        chosen(exchanges, suites)
    }
}

impl Random for AwsLc {
    /// AWS-LC's random bytes.
    fn fill(&self, dest: &mut [u8]) -> Result<(), RandomError> {
        draw(dest)
    }
}

impl Backend for AwsLc {
    /// Its key exchanges.
    fn key_exchanges(&self) -> &[&'static dyn KeyExchange] {
        &self.exchanges
    }

    /// Its suites.
    fn cipher_suites(&self) -> &[&'static dyn CipherSuite] {
        &self.suites
    }

    /// AWS-LC's checks.
    fn web_pki(&self) -> &[&'static dyn WebPki] {
        checks()
    }
}
