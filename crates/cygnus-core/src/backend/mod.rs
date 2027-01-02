//! # The application's cryptography (spec 004, FR-032, FR-033, FR-037, FR-040; constitution,
//! Principle III).
//!
//! cygnus implements no cryptography but the identity's Ed25519. Every other primitive an endpoint
//! uses comes from a **backend** the application writes, builds and hands to the endpoint: its key
//! exchanges ([`KeyExchange`]), its cipher suites ([`CipherSuite`]) — each with a keyed AEAD
//! ([`Aead`]), a keyed header protection ([`HeaderProtection`]) and the hash, HMAC and HKDF of its key
//! schedule ([`KeySchedule`]) —, the signature checks of the Web PKI ([`WebPki`]), and its generator
//! ([`Random`]). cygnus ships none and has no default; the application's backend is the one there is.
//!
//! The interfaces speak cygnus's types alone, never the TLS library's, so that what an application
//! writes outlives the transport underneath; `crate::tls` makes them the TLS library's. They hold no
//! lock, file, socket or clock, and run with no standard library (Principle XV).
//!
//! What the protocol fixes, the backend must give: TLS 1.3's `TLS_AES_128_GCM_SHA256`, which protects
//! QUIC's Initial packets (RFC 9001 §5.2) — whether a session may agree it too is the backend's choice
//! (spec 004, AD-05) —, and the hash and key length RFC 8446 §B.4 gives each suite it names. [`check`]
//! refuses, before an endpoint is built, a backend that lacks a piece or names one twice, saying what.

#![warn(clippy::std_instead_of_core, clippy::std_instead_of_alloc)]

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use zeroize::Zeroizing;

use crate::random::Random;

/// The length of an AEAD nonce: TLS 1.3's and QUIC's (RFC 8446 §5.3).
pub const NONCE_LEN: usize = 12;

/// The length of an AEAD tag, which every suite QUIC carries has (RFC 9001 §5.3).
pub const TAG_LEN: usize = 16;

/// The length of the sample header protection takes (RFC 9001 §5.4.2).
pub const SAMPLE_LEN: usize = 16;

/// The suite QUIC's Initial packets are protected with: `TLS_AES_128_GCM_SHA256` (RFC 9001 §5.2).
pub const INITIAL_SUITE: u16 = 0x1301;

/// The most key exchanges a backend may give.
pub const MAX_KEY_EXCHANGES: usize = 16;

/// The most cipher suites a backend may give.
pub const MAX_CIPHER_SUITES: usize = 16;

/// The most Web PKI signature checks a backend may give.
pub const MAX_WEB_PKI: usize = 64;

/// The longest key a suite may take: the TLS library holds no longer one.
pub const MAX_KEY_LEN: usize = 32;

/// What went wrong in the backend's cryptography, in its own words.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{reason}")]
pub struct CryptoError {
    /// Why.
    reason: String,
}

impl CryptoError {
    /// The error of `reason`.
    pub fn new(reason: impl Into<String>) -> CryptoError {
        CryptoError { reason: reason.into() }
    }

    /// Why.
    pub fn reason(&self) -> &str {
        &self.reason
    }
}

/// A key exchange started: this end's public share, kept until the peer's arrives.
pub trait PendingExchange: Send + Sync {
    /// This end's public share, sent to the peer.
    fn share(&self) -> &[u8];

    /// The secret both ends agree, from the peer's share; refused when the share is not one.
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError>;
}

/// A key exchange of the backend: a TLS group (FR-032).
///
/// The endpoint hands it a generator on every call — its backend's, the one the application chose —,
/// and every secret of the exchange is drawn from that generator: an exchange keeps none of its own, so
/// that no random byte of a handshake comes from anywhere the application did not choose. An exchange
/// whose library draws its secrets itself says so in its own documentation.
pub trait KeyExchange: Send + Sync + fmt::Debug {
    /// The TLS group number it goes by on the wire.
    fn group(&self) -> u16;

    /// The dialing end's half: a fresh exchange, its secrets drawn from `random`.
    fn start(&self, random: &dyn Random) -> Result<Box<dyn PendingExchange>, CryptoError>;

    /// The accepting end's whole part, from the dialing end's share: its own share and the secret, its
    /// secrets drawn from `random`. By default it starts an exchange and completes it with the peer's
    /// share; a key encapsulation answers here at once, its share the ciphertext.
    fn respond(&self, peer: &[u8], random: &dyn Random) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
        let pending = self.start(random)?;
        let share = pending.share().to_vec();
        Ok((share, pending.complete(peer)?))
    }
}

/// The hash a cipher suite's key schedule runs on: one of TLS 1.3's two.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "closed by its nature: TLS 1.3's cipher suites use SHA-256 and SHA-384 alone (RFC 8446 §B.4)")]
pub enum Hash {
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
}

impl Hash {
    /// The length of its output, in bytes.
    pub const fn output_len(self) -> usize {
        match self {
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
        }
    }
}

/// A hash running over a transcript.
pub trait HashState: Send + Sync {
    /// Feeds `data`.
    fn update(&mut self, data: &[u8]);

    /// A copy of the hash as it stands, which runs on apart.
    fn fork(&self) -> Box<dyn HashState>;

    /// Ends the hash into `out`, which is the hash's length.
    fn finish(self: Box<Self>, out: &mut [u8]);
}

/// The key schedule of a suite: its hash, and the HMAC and HKDF built on it (RFC 8446 §7.1). None of
/// them fails: every length they take is fixed by the hash, and cygnus asks no HKDF output longer than
/// 255 times the hash's length.
pub trait KeySchedule: Send + Sync + fmt::Debug {
    /// Which hash.
    fn hash(&self) -> Hash;

    /// A running hash, empty.
    fn start(&self) -> Box<dyn HashState>;

    /// The HMAC of `parts`, one after the other, under `key`, into `tag`, which is the hash's length.
    fn hmac(&self, key: &[u8], parts: &[&[u8]], tag: &mut [u8]);

    /// HKDF-Extract of `ikm` under `salt` — an empty salt standing for the hash's length of zeros —
    /// into `prk`, which is the hash's length.
    fn extract(&self, salt: &[u8], ikm: &[u8], prk: &mut [u8]);

    /// HKDF-Expand of `prk` over `info`'s parts, one after the other, into `okm`.
    fn expand(&self, prk: &[u8], info: &[&[u8]], okm: &mut [u8]);
}

/// A suite's AEAD under one key, expanded once.
pub trait Aead: Send + Sync {
    /// Seals `in_out` in place under `nonce`, `aad` authenticated with it, and gives the tag.
    fn seal(&self, nonce: &[u8; NONCE_LEN], aad: &[u8], in_out: &mut [u8]) -> Result<[u8; TAG_LEN], CryptoError>;

    /// Opens `in_out` in place under `nonce`, `aad` and `tag` checked; refused when they do not check.
    fn open(&self, nonce: &[u8; NONCE_LEN], aad: &[u8], in_out: &mut [u8], tag: &[u8; TAG_LEN]) -> Result<(), CryptoError>;
}

/// QUIC's header protection under one key, expanded once.
pub trait HeaderProtection: Send + Sync {
    /// The 5-byte mask of a packet's header, from a `sample` of the packet (RFC 9001 §5.4.1).
    fn mask(&self, sample: &[u8; SAMPLE_LEN]) -> Result<[u8; 5], CryptoError>;
}

/// A cipher suite of the backend: a TLS 1.3 suite, for QUIC's packets and for TLS's records (FR-033).
pub trait CipherSuite: Send + Sync + fmt::Debug {
    /// The TLS suite number it goes by on the wire.
    fn suite(&self) -> u16;

    /// The length of its keys, in bytes — the AEAD's and the header protection's —, at most
    /// [`MAX_KEY_LEN`].
    fn key_len(&self) -> usize;

    /// The hash, HMAC and HKDF of its key schedule.
    fn key_schedule(&self) -> &'static dyn KeySchedule;

    /// Its AEAD under `key`, which is [`key_len`](CipherSuite::key_len) long.
    fn aead(&self, key: &[u8]) -> Result<Box<dyn Aead>, CryptoError>;

    /// QUIC's header protection under `key`, which is [`key_len`](CipherSuite::key_len) long.
    fn header_protection(&self, key: &[u8]) -> Result<Box<dyn HeaderProtection>, CryptoError>;

    /// The packets one key may seal before it must change (RFC 9001 §6.6); 2^23 by default.
    fn confidentiality_limit(&self) -> u64 {
        1 << 23
    }

    /// The packets one key may fail to open before the connection must end; 2^36 by default.
    fn integrity_limit(&self) -> u64 {
        1 << 36
    }
}

/// One signature algorithm the Web PKI's certificates and handshakes may use, checked by the backend
/// (FR-040).
pub trait WebPki: Send + Sync + fmt::Debug {
    /// The TLS signature scheme it checks, when a TLS handshake may use it.
    fn scheme(&self) -> Option<u16>;

    /// Its X.509 identifier of the public key's algorithm, DER, without the outer sequence.
    fn public_key_algorithm(&self) -> &[u8];

    /// Its X.509 identifier of the signature's algorithm, DER, without the outer sequence.
    fn signature_algorithm(&self) -> &[u8];

    /// Whether `signature` is `public_key`'s signature of `message`.
    fn verify(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), CryptoError>;
}

/// The application's cryptographic backend: every primitive an endpoint uses but the identity's
/// Ed25519 (FR-037). It lives for the program — a `static`, or a value the application leaks once —,
/// since the TLS library holds what it gives for as long as any connection lives.
pub trait Backend: Random + Sync + 'static {
    /// Its key exchanges, in its order of preference.
    fn key_exchanges(&self) -> &[&'static dyn KeyExchange];

    /// Its cipher suites, in its order of preference, [`INITIAL_SUITE`] among them.
    fn cipher_suites(&self) -> &[&'static dyn CipherSuite];

    /// Its signature checks for the Web PKI; none by default, and then no relay is checked under it.
    fn web_pki(&self) -> &[&'static dyn WebPki] {
        &[]
    }
}

/// Why a backend was refused: what it lacks, or what it names twice (FR-037).
///
/// A later release may add a kind.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Refused {
    /// It gives no key exchange.
    #[error("it gives no key exchange")]
    NoKeyExchange,
    /// It gives no cipher suite.
    #[error("it gives no cipher suite")]
    NoCipherSuite,
    /// It gives more of `what` than cygnus takes.
    #[error("it gives {count} {what}, and at most {limit} are taken")]
    TooMany {
        /// What.
        what: &'static str,
        /// How many it gives.
        count: usize,
        /// How many are taken.
        limit: usize,
    },
    /// It names `number` twice among its `what`.
    #[error("it names 0x{number:04x} twice among its {what}")]
    Twice {
        /// The list.
        what: &'static str,
        /// The number named twice.
        number: u16,
    },
    /// It gives no `TLS_AES_128_GCM_SHA256`, which QUIC's Initial packets are protected with.
    #[error("it gives no TLS_AES_128_GCM_SHA256 (0x1301), which QUIC's Initial packets are protected with")]
    NoInitial,
    /// Its suite `number` is not what the protocol fixes, for `why`.
    #[error("its cipher suite 0x{number:04x} cannot be used: {why}")]
    Suite {
        /// The suite's number.
        number: u16,
        /// Why.
        why: &'static str,
    },
}

/// The suites RFC 8446 §B.4 names that QUIC may carry, each with its hash and key length — what the
/// TLS library and the transport take them to be.
const STANDARD: [(u16, Hash, usize); 4] = [(0x1301, Hash::Sha256, 16), (0x1302, Hash::Sha384, 32), (0x1303, Hash::Sha256, 32), (0x1304, Hash::Sha256, 16)];

/// `TLS_AES_128_CCM_8_SHA256`, whose 8-byte tag QUIC refuses (RFC 9001 §5.3).
const CCM_8: u16 = 0x1305;

/// `count` of `what` within `limit`; refused otherwise.
fn bounded(what: &'static str, count: usize, limit: usize) -> Result<(), Refused> {
    if count > limit {
        return Err(Refused::TooMany { what, count, limit });
    }
    Ok(())
}

/// `numbers` with none named twice; the first named twice refused.
fn distinct(what: &'static str, numbers: &[u16]) -> Result<(), Refused> {
    for (at, number) in numbers.iter().enumerate() {
        if numbers[..at].contains(number) {
            return Err(Refused::Twice { what, number: *number });
        }
    }
    Ok(())
}

/// Whether `suite` is one QUIC can carry: a key of 1 to [`MAX_KEY_LEN`] bytes, a tag of 16, and the
/// hash and key length RFC 8446 §B.4 gives the suites it names.
fn usable(suite: &dyn CipherSuite) -> Result<(), Refused> {
    let number = suite.suite();
    if number == CCM_8 {
        return Err(Refused::Suite { number, why: "its tag is 8 bytes, and QUIC's packets take 16" });
    }
    let key_len = suite.key_len();
    if key_len == 0 || key_len > MAX_KEY_LEN {
        return Err(Refused::Suite { number, why: "its key is not 1 to 32 bytes long" });
    }
    if let Some((_, hash, length)) = STANDARD.iter().find(|(standard, _, _)| *standard == number)
        && (suite.key_schedule().hash() != *hash || key_len != *length)
    {
        return Err(Refused::Suite { number, why: "its hash or its key length is not the one RFC 8446 gives it" });
    }
    Ok(())
}

/// Whether `backend` gives every piece an endpoint needs — a key exchange, a cipher suite,
/// `TLS_AES_128_GCM_SHA256` among them —, each list within its bound and with no number twice, each
/// suite one QUIC can carry; the first lack refused, naming it (FR-037). The endpoint checks it before
/// anything is built.
pub fn check<B: Backend>(backend: &B) -> Result<(), Refused> {
    let (exchanges, suites) = (backend.key_exchanges(), backend.cipher_suites());
    if exchanges.is_empty() {
        return Err(Refused::NoKeyExchange);
    }
    if suites.is_empty() {
        return Err(Refused::NoCipherSuite);
    }
    bounded("key exchanges", exchanges.len(), MAX_KEY_EXCHANGES)?;
    bounded("cipher suites", suites.len(), MAX_CIPHER_SUITES)?;
    bounded("Web PKI checks", backend.web_pki().len(), MAX_WEB_PKI)?;
    distinct("key exchanges", &exchanges.iter().map(|exchange| exchange.group()).collect::<Vec<u16>>())?;
    let numbers: Vec<u16> = suites.iter().map(|suite| suite.suite()).collect();
    distinct("cipher suites", &numbers)?;
    for suite in suites {
        usable(*suite)?;
    }
    if !numbers.contains(&INITIAL_SUITE) {
        return Err(Refused::NoInitial);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
