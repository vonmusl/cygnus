//! A cryptographic backend for cygnus in Rust alone, on RustCrypto (spec 004, FR-045, FR-046): what
//! cygnus's constitution recommends, and nothing else, behind `cygnus-core`'s backend interfaces, with
//! every secret drawn from the application's own generator.
//!
//! | What | Offered |
//! |---|---|
//! | Key exchanges | X25519MLKEM768 (`0x11ec`), X25519 (`0x001d`) |
//! | Cipher suites | ChaCha20-Poly1305 (`0x1303`), AES-256-GCM (`0x1302`), AES-128-GCM (`0x1301`), the last the one QUIC protects its Initial packets with |
//! | The Web PKI | none: a relay is declared by its key, or the application adds checks of its own |
//! | Random bytes | the application's generator, the one it builds the backend with; none shipped |
//!
//! **Every secret from the application's generator.** The endpoint hands its backend's generator to
//! every key exchange it starts, and the exchanges here draw from it alone: X25519's private key, and
//! ML-KEM-768's key pair and encapsulation from the randomness FIPS 203 takes as input — so the same
//! drawn bytes give the same shares, and a generator that fails fails the handshake. The TLS library
//! draws its randoms from the same generator. What the transport underneath draws on its own goes
//! through the one hook its random-number library offers a program (`getrandom`'s custom backend):
//! this crate's page shows how a program sends those draws to the same generator too.
//!
//! An application takes the one profile by its name, [`RustCrypto::recommended`] — the key exchanges
//! and the suites in the order above —, or lists its own from those with [`RustCrypto::new`], in its
//! order; or it builds a backend of its own type from the pieces ([`Exchange::get`], [`Suite::get`]),
//! beside key exchanges and suites of its own. Nothing is chosen unless it names it: `cygnus-core` has
//! no default backend, and this crate is not one.
//!
//! ```
//! use cygnus_core::random::{Random, RandomError};
//! use cygnus_rustcrypto::{Exchange, RustCrypto, Suite};
//!
//! // The application's generator — here one that refuses, to keep the example short.
//! struct Own;
//! impl Random for Own {
//!     fn fill(&self, dest: &mut [u8]) -> Result<(), RandomError> {
//!         Err(RandomError::Failed { length: dest.len(), reason: "an example".into() })
//!     }
//! }
//!
//! // The profile over it, kept for the process, as `Endpoint::bind` asks.
//! let recommended: &'static RustCrypto<Own> = Box::leak(Box::new(RustCrypto::recommended(Own)));
//!
//! // Lists of the application's own.
//! let own = RustCrypto::new(Own, &[Exchange::X25519], &[Suite::Aes256Gcm, Suite::Aes128Gcm]).expect("a backend cygnus-core takes");
//! # let _ = (recommended, own);
//! ```
//!
//! It writes one construction of its own — X25519MLKEM768's two halves laid side by side, as the
//! draft that defines the group fixes them (AD-11) — and no primitive: every primitive is RustCrypto's.
//! Its AEADs and ciphers carry NCC Group's audit of them; its ML-KEM, SHA-2, HMAC and HKDF state none,
//! and ML-KEM's says it was never independently audited (AD-10). It builds with no standard library.

#![no_std]
#![forbid(unsafe_code)]
#![warn(clippy::exhaustive_enums)]

extern crate alloc;
#[cfg(test)]
extern crate std;

mod exchange;
mod suite;
#[cfg(test)]
mod tests;

use alloc::vec::Vec;
use core::fmt;

use cygnus_core::backend::{check, Backend, CipherSuite, KeyExchange, Refused};
use cygnus_core::random::{Random, RandomError};

pub use exchange::{CLIENT_SHARE, SERVER_SHARE};

/// A key exchange the crate offers.
///
/// A later release may add a kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Exchange {
    /// X25519MLKEM768 (`0x11ec`): ML-KEM-768 and X25519 at once — post-quantum, beside a classical
    /// half.
    X25519MlKem768,
    /// X25519 (`0x001d`).
    X25519,
}

impl Exchange {
    /// The key exchange, as `cygnus-core`'s interface takes it: one object for the process.
    pub fn get(self) -> &'static dyn KeyExchange {
        match self {
            Exchange::X25519MlKem768 => &exchange::HYBRID_EXCHANGE,
            Exchange::X25519 => &exchange::X25519_EXCHANGE,
        }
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

impl Suite {
    /// The suite, as `cygnus-core`'s interface takes it: one object for the process.
    pub fn get(self) -> &'static dyn CipherSuite {
        match self {
            Suite::ChaCha20Poly1305 => &suite::CHACHA20_POLY1305,
            Suite::Aes256Gcm => &suite::AES_256_GCM,
            Suite::Aes128Gcm => &suite::AES_128_GCM,
        }
    }
}

/// The key exchanges of the profile: the post-quantum one first.
const PROFILE_EXCHANGES: [Exchange; 2] = [Exchange::X25519MlKem768, Exchange::X25519];

/// The suites of the profile: Bernstein's cipher first, then the 256-bit key, then QUIC's Initial one.
const PROFILE_SUITES: [Suite; 3] = [Suite::ChaCha20Poly1305, Suite::Aes256Gcm, Suite::Aes128Gcm];

/// A backend on RustCrypto over the application's generator `R`: key exchanges and cipher suites in
/// the application's order, no Web PKI check. Every random byte it gives — the key exchanges' secrets
/// and the TLS library's randoms — comes from `R`. `Endpoint::bind` takes it for the process: keep it
/// in a `static`, or leak it once.
pub struct RustCrypto<R: Random + 'static> {
    /// The application's generator.
    random: R,
    /// Its key exchanges, in order.
    exchanges: Vec<&'static dyn KeyExchange>,
    /// Its suites, in order.
    suites: Vec<&'static dyn CipherSuite>,
}

impl<R: Random + 'static> fmt::Debug for RustCrypto<R> {
    /// Its lists.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RustCrypto").field("exchanges", &self.exchanges).field("suites", &self.suites).finish_non_exhaustive()
    }
}

impl<R: Random + 'static> RustCrypto<R> {
    /// The profile cygnus's constitution recommends, over the application's generator `random`:
    /// X25519MLKEM768 then X25519; ChaCha20-Poly1305, AES-256-GCM, then AES-128-GCM.
    pub fn recommended(random: R) -> RustCrypto<R> {
        RustCrypto { random, exchanges: PROFILE_EXCHANGES.iter().map(|one| one.get()).collect(), suites: PROFILE_SUITES.iter().map(|one| one.get()).collect() }
    }

    /// A backend of the application's lists, in its order, over its generator `random`; refused,
    /// naming why, by `cygnus-core`'s own judgement of a backend — the one every endpoint makes —: a
    /// list that is empty, a key exchange or a suite named twice, or suites without
    /// [`Suite::Aes128Gcm`], which QUIC's Initial packets need.
    pub fn new(random: R, exchanges: &[Exchange], suites: &[Suite]) -> Result<RustCrypto<R>, Refused> {
        let backend = RustCrypto { random, exchanges: exchanges.iter().map(|one| one.get()).collect(), suites: suites.iter().map(|one| one.get()).collect() };
        check(&backend)?;
        Ok(backend)
    }

    /// The application's generator it was built with.
    pub fn random(&self) -> &R {
        &self.random
    }
}

impl<R: Random + 'static> Random for RustCrypto<R> {
    /// The application's generator's bytes.
    fn fill(&self, dest: &mut [u8]) -> Result<(), RandomError> {
        self.random.fill(dest)
    }
}

impl<R: Random + 'static> Backend for RustCrypto<R> {
    /// Its key exchanges.
    fn key_exchanges(&self) -> &[&'static dyn KeyExchange] {
        &self.exchanges
    }

    /// Its suites.
    fn cipher_suites(&self) -> &[&'static dyn CipherSuite] {
        &self.suites
    }
}
