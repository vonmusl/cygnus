//! The key exchanges (spec 004, FR-045; AD-10, AD-11): X25519, and X25519MLKEM768 — ML-KEM-768 and
//! X25519 at once, laid out as TLS-MLKEM fixes it. Every secret is drawn from the generator the
//! endpoint hands the exchange, and from nothing else: X25519's private key is 32 drawn bytes,
//! ML-KEM-768's key pair is FIPS 203's from 64 drawn bytes (d ‖ z), and its encapsulation FIPS 203's
//! from 32 drawn bytes (m). So the same drawn bytes give the same shares, and a generator that fails
//! fails the exchange.
//!
//! - **X25519** (`0x001d`): a share is a 32-byte public key; the secret is X25519 of this end's private
//!   key and the peer's public key, refused when it is all zeros — a peer's key of small order (RFC 7748
//!   §6.1, RFC 8446 §7.4.2).
//! - **X25519MLKEM768** (`0x11ec`): the dialing end's share is an ML-KEM-768 encapsulation key (1 184
//!   bytes) then an X25519 public key (32); the accepting end encapsulates a secret to the first and
//!   answers with the ciphertext (1 088) then its own X25519 public key (32); the secret is ML-KEM's (32)
//!   then X25519's (32). An encapsulation key FIPS 203's check refuses, a share of any other length,
//!   and an all-zero X25519 secret are refused. A damaged ciphertext gives the dialing end another
//!   secret, never an error (FIPS 203's implicit rejection): the handshake then fails when the two ends'
//!   keys disagree.

use alloc::boxed::Box;
use alloc::format;
use alloc::vec::Vec;
use core::fmt;

use curve25519_dalek::montgomery::MontgomeryPoint;
use cygnus_core::backend::{CryptoError, KeyExchange, PendingExchange};
use cygnus_core::random::Random;
use ml_kem::ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey};
use ml_kem::{B32, Decapsulate, KeyExport, Seed};
use zeroize::{Zeroize, Zeroizing};

/// X25519's TLS group number.
pub(crate) const X25519_GROUP: u16 = 0x001d;

/// X25519MLKEM768's TLS group number.
pub(crate) const HYBRID_GROUP: u16 = 0x11ec;

/// The length of an X25519 key, public or private (RFC 7748 §6.1).
const X25519_KEY: usize = 32;

/// The length of an ML-KEM-768 encapsulation key (FIPS 203, Table 3).
const MLKEM_KEY: usize = 1184;

/// The length of an ML-KEM-768 ciphertext (FIPS 203, Table 3).
const MLKEM_CIPHERTEXT: usize = 1088;

/// X25519MLKEM768's dialing end's share: an encapsulation key, then an X25519 public key.
pub const CLIENT_SHARE: usize = MLKEM_KEY + X25519_KEY;

/// X25519MLKEM768's accepting end's share: a ciphertext, then an X25519 public key.
pub const SERVER_SHARE: usize = MLKEM_CIPHERTEXT + X25519_KEY;

/// `N` bytes drawn from `random`, wiped when they go; a failed draw fails the exchange.
fn drawn<const N: usize>(random: &dyn Random) -> Result<Zeroizing<[u8; N]>, CryptoError> {
    let mut bytes = Zeroizing::new([0u8; N]);
    random.fill(&mut bytes[..]).map_err(|error| CryptoError::new(format!("the generator failed: {error}")))?;
    Ok(bytes)
}

/// The refusal of a peer's share of the wrong length or shape, naming the group.
fn invalid_share(group: &str) -> CryptoError {
    CryptoError::new(format!("the peer's key share is not one of {group}"))
}

/// The public X25519 key of `private`: X25519(private, 9) (RFC 7748 §6.1).
fn x25519_public(private: &[u8; X25519_KEY]) -> [u8; X25519_KEY] {
    MontgomeryPoint::mul_base_clamped(*private).to_bytes()
}

/// The X25519 secret of `private` and the peer's public key `peer`, refused as the peer's fault when
/// the key is not 32 bytes or gives the secret of all zeros. Whether it is all zeros is asked by ORing
/// every byte, which takes the same time whatever the secret holds (RFC 7748 §6.1).
fn x25519_secret(private: &[u8; X25519_KEY], peer: &[u8], group: &str) -> Result<Zeroizing<[u8; X25519_KEY]>, CryptoError> {
    let peer: [u8; X25519_KEY] = peer.try_into().map_err(|_| invalid_share(group))?;
    let secret = Zeroizing::new(MontgomeryPoint(peer).mul_clamped(*private).to_bytes());
    if secret.iter().fold(0u8, |all, byte| all | byte) == 0 {
        return Err(invalid_share(group));
    }
    Ok(secret)
}

/// Two parts written one after the other into one buffer, which the share or the secret takes over
/// whole: it is never grown, so no copy of a secret is left behind in a freed one.
fn concatenated(first: &[u8], second: &[u8]) -> Vec<u8> {
    let mut both = Vec::with_capacity(first.len() + second.len());
    both.extend_from_slice(first);
    both.extend_from_slice(second);
    both
}

/// X25519, every private key drawn from the generator handed.
pub(crate) struct X25519;

impl fmt::Debug for X25519 {
    /// Its name, its number and whose it is.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "X25519 (0x{X25519_GROUP:04x}, RustCrypto)")
    }
}

/// An X25519 exchange started: the private key, wiped when dropped, and this end's public key.
struct X25519Started {
    /// The private key.
    private: Zeroizing<[u8; X25519_KEY]>,
    /// This end's public key.
    share: [u8; X25519_KEY],
}

impl PendingExchange for X25519Started {
    /// This end's public key.
    fn share(&self) -> &[u8] {
        &self.share
    }

    /// The secret of the private key and the peer's public key.
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let secret = x25519_secret(&self.private, peer, "X25519")?;
        Ok(Zeroizing::new(secret.to_vec()))
    }
}

impl KeyExchange for X25519 {
    /// `0x001d`.
    fn group(&self) -> u16 {
        X25519_GROUP
    }

    /// A fresh key pair, the private key 32 bytes drawn from `random`.
    fn start(&self, random: &dyn Random) -> Result<Box<dyn PendingExchange>, CryptoError> {
        let private = drawn::<X25519_KEY>(random)?;
        let share = x25519_public(&private);
        Ok(Box::new(X25519Started { private, share }))
    }
}

/// X25519MLKEM768, every secret of both halves drawn from the generator handed.
pub(crate) struct X25519MlKem768;

impl fmt::Debug for X25519MlKem768 {
    /// Its name, its number and whose it is.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "X25519MLKEM768 (0x{HYBRID_GROUP:04x}, RustCrypto)")
    }
}

/// The dialing end's half of an X25519MLKEM768 exchange: its keys, kept until the accepting end's
/// share arrives.
struct HybridStarted {
    /// The ML-KEM-768 decapsulation key, boxed and wiped when dropped.
    quantum: DecapsulationKey,
    /// The X25519 private key, wiped when dropped.
    classic: Zeroizing<[u8; X25519_KEY]>,
    /// The share sent to the accepting end.
    share: Vec<u8>,
}

impl PendingExchange for HybridStarted {
    /// The share sent to the accepting end.
    fn share(&self) -> &[u8] {
        &self.share
    }

    /// The dialing end's end: decapsulate the accepting end's ciphertext, finish X25519 with its key.
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        if peer.len() != SERVER_SHARE {
            return Err(invalid_share("X25519MLKEM768"));
        }
        let (ciphertext, classic_peer) = peer.split_at(MLKEM_CIPHERTEXT);
        let ciphertext = Ciphertext::try_from(ciphertext).map_err(|_| invalid_share("X25519MLKEM768"))?;
        let mut quantum = self.quantum.decapsulate(&ciphertext);
        let classic = x25519_secret(&self.classic, classic_peer, "X25519MLKEM768");
        let secret = classic.map(|classic| Zeroizing::new(concatenated(&quantum, &classic[..])));
        quantum.as_mut_slice().zeroize();
        secret
    }
}

impl KeyExchange for X25519MlKem768 {
    /// `0x11ec`.
    fn group(&self) -> u16 {
        HYBRID_GROUP
    }

    /// The dialing end's half: an ML-KEM-768 key pair from 64 drawn bytes, an X25519 one from 32.
    fn start(&self, random: &dyn Random) -> Result<Box<dyn PendingExchange>, CryptoError> {
        let seed = drawn::<64>(random)?;
        let quantum = DecapsulationKey::from_seed(Seed::from(*seed));
        let classic = drawn::<X25519_KEY>(random)?;
        let share = concatenated(&quantum.encapsulation_key().to_bytes(), &x25519_public(&classic));
        Ok(Box::new(HybridStarted { quantum, classic, share }))
    }

    /// The accepting end's whole part: an encapsulation to the dialing end's key from 32 drawn bytes,
    /// and a fresh X25519 key answering its X25519 key.
    fn respond(&self, peer: &[u8], random: &dyn Random) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
        if peer.len() != CLIENT_SHARE {
            return Err(invalid_share("X25519MLKEM768"));
        }
        let (key, classic_peer) = peer.split_at(MLKEM_KEY);
        let key = ml_kem::Key::<EncapsulationKey>::try_from(key).map_err(|_| invalid_share("X25519MLKEM768"))?;
        let key = EncapsulationKey::new(&key).map_err(|_| invalid_share("X25519MLKEM768"))?;
        let message = drawn::<32>(random)?;
        let (ciphertext, mut quantum) = key.encapsulate_deterministic(&B32::from(*message));
        let classic = drawn::<X25519_KEY>(random)?;
        let classic_secret = x25519_secret(&classic, classic_peer, "X25519MLKEM768");
        let secret = classic_secret.map(|classic_secret| Zeroizing::new(concatenated(&quantum, &classic_secret[..])));
        quantum.as_mut_slice().zeroize();
        Ok((concatenated(&ciphertext, &x25519_public(&classic)), secret?))
    }
}

/// The one X25519 of the process.
pub(crate) static X25519_EXCHANGE: X25519 = X25519;

/// The one X25519MLKEM768 of the process.
pub(crate) static HYBRID_EXCHANGE: X25519MlKem768 = X25519MlKem768;
