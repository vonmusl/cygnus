// The tests' cryptographic backend (spec 004, FR-037; research R8): AWS-LC through aws-lc-rs —
// X25519MLKEM768 then X25519, ChaCha20-Poly1305 then AES-256-GCM then AES-128-GCM, the Web PKI's
// signature checks of AWS-LC, and AWS-LC's generator. The tests' alone, on the maintainer's word
// (constitution, Principle III): cygnus ships no backend, and none reaches a crate that depends on it.
//
// One file for every test: the integration tests declare it as a module (`mod backend;`), and the
// unit tests take it whole into `crate::test_backend`, under `use crate as cygnus_core;` — hence
// these plain comments, which an included file must use.
//
// The key exchanges are rustls's own over AWS-LC, given cygnus's interface; the suites, their key
// schedules and the Web PKI's checks are AWS-LC's primitives, called directly. Every object lives for
// the process: a backend is `'static`, as the interface asks.

use std::sync::LazyLock;
use std::sync::atomic::{AtomicUsize, Ordering};

use aws_lc_rs::aead::{self, quic, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::{digest, hkdf, hmac};
use cygnus_core::backend::{Aead, Backend, CipherSuite, CryptoError, Hash, HashState, HeaderProtection, KeyExchange, KeySchedule, PendingExchange, WebPki, NONCE_LEN, SAMPLE_LEN, TAG_LEN};
use cygnus_core::random::{Random, RandomError};
use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::crypto::{ActiveKeyExchange, SupportedKxGroup};
use rustls::pki_types::SignatureVerificationAlgorithm;
use zeroize::Zeroizing;

/// `value`, for the life of the test process.
pub fn kept<T>(value: T) -> &'static T {
    Box::leak(Box::new(value))
}

/// The error of an AWS-LC call that failed, `what` saying which.
fn failed(what: &str) -> CryptoError {
    CryptoError::new(format!("AWS-LC refused {what}"))
}

/// One of rustls's key exchanges over AWS-LC, as cygnus's interface asks it.
pub struct Exchange(&'static dyn SupportedKxGroup);

impl std::fmt::Debug for Exchange {
    /// Its TLS group.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self.0.name())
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

impl KeyExchange for Exchange {
    /// Its TLS group number.
    fn group(&self) -> u16 {
        u16::from(self.0.name())
    }

    /// The dialing end's half, its secrets AWS-LC's own: the tests' exchanges are the TLS library's.
    fn start(&self, _: &dyn Random) -> Result<Box<dyn PendingExchange>, CryptoError> {
        let active = self.0.start().map_err(|error| CryptoError::new(error.to_string()))?;
        Ok(Box::new(Started(active)))
    }

    /// The accepting end's part at once: ML-KEM answers with its ciphertext.
    fn respond(&self, peer: &[u8], _: &dyn Random) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
        let done = self.0.start_and_complete(peer).map_err(|error| CryptoError::new(error.to_string()))?;
        Ok((done.pub_key, Zeroizing::new(done.secret.secret_bytes().to_vec())))
    }
}

/// A suite's key schedule on AWS-LC: its digest, HMAC and HKDF.
pub struct Schedule {
    /// The hash, as cygnus names it.
    hash: Hash,
    /// The digest.
    digest: &'static digest::Algorithm,
    /// The HMAC.
    hmac: hmac::Algorithm,
    /// The HKDF.
    hkdf: hkdf::Algorithm,
}

impl std::fmt::Debug for Schedule {
    /// Its hash.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "AWS-LC {:?}", self.hash)
    }
}

/// SHA-256's.
pub static SHA256: LazyLock<Schedule> = LazyLock::new(|| Schedule { hash: Hash::Sha256, digest: &digest::SHA256, hmac: hmac::HMAC_SHA256, hkdf: hkdf::HKDF_SHA256 });

/// SHA-384's.
pub static SHA384: LazyLock<Schedule> = LazyLock::new(|| Schedule { hash: Hash::Sha384, digest: &digest::SHA384, hmac: hmac::HMAC_SHA384, hkdf: hkdf::HKDF_SHA384 });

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

/// A suite on AWS-LC.
pub struct Suite {
    /// Its TLS number.
    number: u16,
    /// Its name, for the tests' messages.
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

impl std::fmt::Debug for Suite {
    /// Its name.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name)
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

impl CipherSuite for Suite {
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

/// One of AWS-LC's signature checks of the Web PKI, through rustls's own table.
pub struct Check {
    /// The TLS scheme it checks, when a handshake may use it.
    scheme: Option<u16>,
    /// The check.
    algorithm: &'static dyn SignatureVerificationAlgorithm,
    /// Its key's algorithm identifier.
    public_key: Vec<u8>,
    /// Its signature's algorithm identifier.
    signature: Vec<u8>,
}

impl std::fmt::Debug for Check {
    /// Its scheme.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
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

/// Every key exchange the tests' backend can give, by its word.
pub static EXCHANGES: LazyLock<Vec<(&'static str, &'static dyn KeyExchange)>> = LazyLock::new(|| {
    [("x25519mlkem768", kx_group::X25519MLKEM768), ("x25519", kx_group::X25519), ("secp256r1", kx_group::SECP256R1), ("mlkem768", kx_group::MLKEM768)]
        .into_iter()
        .map(|(word, group)| (word, kept(Exchange(group)) as &'static dyn KeyExchange))
        .collect()
});

/// Every suite the tests' backend can give, by its word.
pub static SUITES: LazyLock<Vec<(&'static str, &'static dyn CipherSuite)>> = LazyLock::new(|| {
    [
        ("chacha20-poly1305", 0x1303, &aead::CHACHA20_POLY1305, &quic::CHACHA20, &*SHA256, (u64::MAX, 1 << 36)),
        ("aes-256-gcm", 0x1302, &aead::AES_256_GCM, &quic::AES_256, &*SHA384, (1 << 23, 1 << 52)),
        ("aes-128-gcm", 0x1301, &aead::AES_128_GCM, &quic::AES_128, &*SHA256, (1 << 23, 1 << 52)),
    ]
    .into_iter()
    .map(|(name, number, aead, hp, schedule, limits)| (name, kept(Suite { number, name, aead, hp, schedule, limits }) as &'static dyn CipherSuite))
    .collect()
});

/// AWS-LC's signature checks of the Web PKI, each with the TLS scheme it checks, if any.
pub static CHECKS: LazyLock<Vec<&'static dyn WebPki>> = LazyLock::new(|| {
    let algorithms = default_provider().signature_verification_algorithms;
    algorithms
        .all
        .iter()
        .map(|algorithm| {
            let scheme = algorithms.mapping.iter().find(|(_, used)| used.iter().any(|one| std::ptr::eq(*one, *algorithm))).map(|(scheme, _)| u16::from(*scheme));
            let check = Check { scheme, algorithm: *algorithm, public_key: algorithm.public_key_alg_id().as_ref().to_vec(), signature: algorithm.signature_alg_id().as_ref().to_vec() };
            kept(check) as &'static dyn WebPki
        })
        .collect()
});

/// The key exchange of `word`.
pub fn exchange(word: &str) -> &'static dyn KeyExchange {
    EXCHANGES.iter().find(|(name, _)| *name == word).unwrap_or_else(|| panic!("the tests' backend has no key exchange {word}")).1
}

/// The suite of `word`.
pub fn suite(word: &str) -> &'static dyn CipherSuite {
    SUITES.iter().find(|(name, _)| *name == word).unwrap_or_else(|| panic!("the tests' backend has no suite {word}")).1
}

/// A backend of the tests: lists chosen, AWS-LC's generator, every draw counted.
pub struct Tests {
    /// Its key exchanges.
    pub exchanges: Vec<&'static dyn KeyExchange>,
    /// Its suites.
    pub suites: Vec<&'static dyn CipherSuite>,
    /// Its Web PKI checks.
    pub web_pki: Vec<&'static dyn WebPki>,
    /// The bytes drawn from it.
    drawn: AtomicUsize,
}

impl std::fmt::Debug for Tests {
    /// Its lists.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tests").field("exchanges", &self.exchanges).field("suites", &self.suites).field("web_pki", &self.web_pki.len()).finish()
    }
}

impl Tests {
    /// A backend of `exchanges` and `suites`, by their words, with AWS-LC's Web PKI checks, kept for
    /// the process.
    pub fn chosen(exchanges: &[&str], suites: &[&str]) -> &'static Tests {
        Tests::of(exchanges.iter().map(|word| exchange(word)).collect(), suites.iter().map(|word| suite(word)).collect(), CHECKS.clone())
    }

    /// A backend of the lists given, kept for the process.
    pub fn of(exchanges: Vec<&'static dyn KeyExchange>, suites: Vec<&'static dyn CipherSuite>, web_pki: Vec<&'static dyn WebPki>) -> &'static Tests {
        kept(Tests { exchanges, suites, web_pki, drawn: AtomicUsize::new(0) })
    }

    /// The bytes drawn from it so far.
    pub fn drawn(&self) -> usize {
        self.drawn.load(Ordering::SeqCst)
    }
}

impl Random for Tests {
    /// AWS-LC's generator, counted.
    fn fill(&self, dest: &mut [u8]) -> Result<(), RandomError> {
        self.drawn.fetch_add(dest.len(), Ordering::SeqCst);
        aws_lc_rs::rand::fill(dest).map_err(|_| RandomError::Failed { length: dest.len(), reason: "AWS-LC's generator failed".into() })
    }
}

impl Backend for Tests {
    /// Its key exchanges.
    fn key_exchanges(&self) -> &[&'static dyn KeyExchange] {
        &self.exchanges
    }

    /// Its suites.
    fn cipher_suites(&self) -> &[&'static dyn CipherSuite] {
        &self.suites
    }

    /// Its Web PKI checks.
    fn web_pki(&self) -> &[&'static dyn WebPki] {
        &self.web_pki
    }
}

/// The tests' backend as most tests take it: X25519MLKEM768 then X25519, ChaCha20-Poly1305 then
/// AES-256-GCM then AES-128-GCM, AWS-LC's Web PKI checks — one for the process.
pub fn backend() -> &'static Tests {
    static ONE: LazyLock<&'static Tests> = LazyLock::new(|| Tests::chosen(&["x25519mlkem768", "x25519"], &["chacha20-poly1305", "aes-256-gcm", "aes-128-gcm"]));
    *ONE
}

/// A key exchange of the tests' backend that counts the exchanges it completes, on either end — which
/// one a handshake agreed, told by the very object —, and remembers the generator it was last handed.
pub struct CountedExchange {
    /// The exchange.
    inner: &'static dyn KeyExchange,
    /// The exchanges completed.
    completed: &'static AtomicUsize,
    /// Where the generator it was last handed lives.
    handed: &'static AtomicUsize,
}

/// Where `random` lives, as a number.
fn address(random: &dyn Random) -> usize {
    (random as *const dyn Random).cast::<()>() as usize
}

impl std::fmt::Debug for CountedExchange {
    /// The exchange's.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "counted {:?}", self.inner)
    }
}

impl CountedExchange {
    /// The exchange of `word`, counted, kept for the process.
    pub fn of(word: &str) -> &'static CountedExchange {
        kept(CountedExchange { inner: exchange(word), completed: kept(AtomicUsize::new(0)), handed: kept(AtomicUsize::new(0)) })
    }

    /// The exchanges completed so far.
    pub fn completed(&self) -> usize {
        self.completed.load(Ordering::SeqCst)
    }

    /// Whether the generator it was last handed is `random`, the very object.
    pub fn handed(&self, random: &dyn Random) -> bool {
        self.handed.load(Ordering::SeqCst) == address(random)
    }
}

/// An exchange of a [`CountedExchange`] started.
struct CountedPending {
    /// The exchange started.
    inner: Box<dyn PendingExchange>,
    /// Where its completion is counted.
    completed: &'static AtomicUsize,
}

impl PendingExchange for CountedPending {
    /// Its share.
    fn share(&self) -> &[u8] {
        self.inner.share()
    }

    /// Completed, and counted.
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let secret = self.inner.complete(peer)?;
        self.completed.fetch_add(1, Ordering::SeqCst);
        Ok(secret)
    }
}

impl KeyExchange for CountedExchange {
    /// The exchange's number.
    fn group(&self) -> u16 {
        self.inner.group()
    }

    /// Started; its completion counted, the generator handed remembered.
    fn start(&self, random: &dyn Random) -> Result<Box<dyn PendingExchange>, CryptoError> {
        self.handed.store(address(random), Ordering::SeqCst);
        Ok(Box::new(CountedPending { inner: self.inner.start(random)?, completed: self.completed }))
    }

    /// Answered, and counted, the generator handed remembered.
    fn respond(&self, peer: &[u8], random: &dyn Random) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
        self.handed.store(address(random), Ordering::SeqCst);
        let answer = self.inner.respond(peer, random)?;
        self.completed.fetch_add(1, Ordering::SeqCst);
        Ok(answer)
    }
}

/// A suite of the tests' backend that counts what its keys seal: which one a handshake agreed, told by
/// the very object.
pub struct CountedSuite {
    /// The suite.
    inner: &'static dyn CipherSuite,
    /// The packets and records sealed.
    sealed: &'static AtomicUsize,
}

impl std::fmt::Debug for CountedSuite {
    /// The suite's.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "counted {:?}", self.inner)
    }
}

impl CountedSuite {
    /// The suite of `word`, counted, kept for the process.
    pub fn of(word: &str) -> &'static CountedSuite {
        kept(CountedSuite { inner: suite(word), sealed: kept(AtomicUsize::new(0)) })
    }

    /// The packets and records sealed so far.
    pub fn sealed(&self) -> usize {
        self.sealed.load(Ordering::SeqCst)
    }
}

/// An AEAD of a [`CountedSuite`].
struct CountedAead {
    /// The AEAD.
    inner: Box<dyn Aead>,
    /// Where its seals are counted.
    sealed: &'static AtomicUsize,
}

impl Aead for CountedAead {
    /// Sealed, and counted.
    fn seal(&self, nonce: &[u8; NONCE_LEN], aad: &[u8], in_out: &mut [u8]) -> Result<[u8; TAG_LEN], CryptoError> {
        self.sealed.fetch_add(1, Ordering::SeqCst);
        self.inner.seal(nonce, aad, in_out)
    }

    /// Opened.
    fn open(&self, nonce: &[u8; NONCE_LEN], aad: &[u8], in_out: &mut [u8], tag: &[u8; TAG_LEN]) -> Result<(), CryptoError> {
        self.inner.open(nonce, aad, in_out, tag)
    }
}

impl CipherSuite for CountedSuite {
    /// The suite's number.
    fn suite(&self) -> u16 {
        self.inner.suite()
    }

    /// The suite's.
    fn key_len(&self) -> usize {
        self.inner.key_len()
    }

    /// The suite's.
    fn key_schedule(&self) -> &'static dyn KeySchedule {
        self.inner.key_schedule()
    }

    /// The suite's, its seals counted.
    fn aead(&self, key: &[u8]) -> Result<Box<dyn Aead>, CryptoError> {
        Ok(Box::new(CountedAead { inner: self.inner.aead(key)?, sealed: self.sealed }))
    }

    /// The suite's.
    fn header_protection(&self, key: &[u8]) -> Result<Box<dyn HeaderProtection>, CryptoError> {
        self.inner.header_protection(key)
    }
}
