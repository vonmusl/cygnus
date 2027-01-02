//! # cygnus-sntrup761 — sntrup761 and X25519 at once, as a key exchange of a cygnus backend (spec 004,
//! FR-042; AD-01, AD-02).
//!
//! A TLS 1.3 group no stock TLS library speaks: **sntrup761** (Streamlined NTRU Prime, a key
//! encapsulation that resists a quantum computer) and **X25519** together, the hybrid OpenSSH's
//! `sntrup761x25519` also uses. The dialing end's share is a fresh sntrup761 public key followed by a
//! fresh X25519 public key; the accepting end encapsulates a secret to the first and answers with the
//! ciphertext followed by its own X25519 public key. The secret TLS derives the session's keys from is
//! the sntrup761 secret followed by the X25519 one, so reading a session takes breaking both: X25519
//! falls to a quantum computer, and sntrup761 is the younger design.
//!
//! cygnus implements no cryptography of its own (constitution, Principle III): this crate is a piece an
//! application may put in its backend, beside the key exchanges and suites of its choice — an
//! implementation of [`cygnus_core::backend::KeyExchange`], and nothing more. `cygnus-core` never
//! depends on it.
//!
//! No group number is registered for this hybrid, so the application chooses one, a private-use number
//! (RFC 8446 §4.2.7) — [`GROUP`] is the one cygnus has used. Every sntrup761 key pair and encapsulation
//! is drawn from 32 bytes of the generator the endpoint hands the exchange — its backend's, the one the
//! application chose —, which the crate expands with ChaCha20, and every X25519 private key is 32 bytes
//! of it; the exchange keeps no generator of its own, those bytes are wiped here, and a failed draw
//! fails the handshake. A peer's X25519 key that gives the secret of all zeros — a point of small
//! order — is refused, as RFC 7748 §6.1 advises.

#![warn(clippy::exhaustive_enums)]

use core::fmt;

use cygnus_core::backend::{CryptoError, KeyExchange, PendingExchange};
use cygnus_core::random::Random;
use curve25519_dalek::montgomery::MontgomeryPoint;
use sntrup761::{CIPHERTEXT_SIZE, Ciphertext, DecapsulationKey, EncapsulationKey, PUBLIC_KEY_SIZE};
use zeroize::Zeroizing;

/// A group number for the hybrid: a value of TLS 1.3's private-use range, 0xFE00 to 0xFEFF, the one
/// cygnus has used.
pub const GROUP: u16 = 0xFE31;

/// The length of an X25519 public key (RFC 7748 §6.1).
const X25519_KEY: usize = 32;

/// The dialing end's share: an sntrup761 public key, then an X25519 public key.
pub const CLIENT_SHARE: usize = PUBLIC_KEY_SIZE + X25519_KEY;

/// The accepting end's share: an sntrup761 ciphertext, then an X25519 public key.
pub const SERVER_SHARE: usize = CIPHERTEXT_SIZE + X25519_KEY;

/// sntrup761 + X25519, under a group number, drawing from the generator the endpoint hands it.
pub struct Sntrup761X25519 {
    /// The number the group goes by on the wire.
    group: u16,
}

/// A dialing end's half of an exchange: its keys, kept until the accepting end's share arrives.
struct Started {
    /// The sntrup761 secret key, wiped when it is dropped.
    secret: DecapsulationKey,
    /// The X25519 private key, wiped when it is dropped.
    classic: Zeroizing<[u8; X25519_KEY]>,
    /// The share sent to the accepting end.
    share: Vec<u8>,
}

/// 32 bytes of `random`, to draw a key pair or an encapsulation from; wiped when they go.
fn drawn(random: &dyn Random) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    random.fill(&mut bytes[..]).map_err(|error| CryptoError::new(format!("the generator failed: {error}")))?;
    Ok(bytes)
}

/// The refusal of a share of the wrong length or shape.
fn invalid_share() -> CryptoError {
    CryptoError::new("the peer's key share is not one of sntrup761 and X25519")
}

/// The public X25519 key of `private`: X25519(private, 9) (RFC 7748 §6.1).
fn x25519_public(private: &[u8; X25519_KEY]) -> [u8; X25519_KEY] {
    MontgomeryPoint::mul_base_clamped(*private).to_bytes()
}

/// A fresh X25519 key pair: the private key drawn from `random`, and its public key.
fn x25519_pair(random: &dyn Random) -> Result<(Zeroizing<[u8; X25519_KEY]>, [u8; X25519_KEY]), CryptoError> {
    let private = drawn(random)?;
    let public = x25519_public(&private);
    Ok((private, public))
}

/// The X25519 secret of `private` and the peer's public key `peer`, refused as the peer's fault when
/// the peer's key is not 32 bytes or gives the secret of all zeros. Whether it is all zeros is asked by
/// ORing every byte, which takes the same time whatever the secret holds (RFC 7748 §6.1).
fn x25519_secret(private: &[u8; X25519_KEY], peer: &[u8]) -> Result<Zeroizing<[u8; X25519_KEY]>, CryptoError> {
    let peer: [u8; X25519_KEY] = peer.try_into().map_err(|_| invalid_share())?;
    let secret = Zeroizing::new(MontgomeryPoint(peer).mul_clamped(*private).to_bytes());
    if secret.iter().fold(0u8, |all, byte| all | byte) == 0 {
        return Err(invalid_share());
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

impl Sntrup761X25519 {
    /// The hybrid under the number `group`, drawing from the generator each call is handed — the
    /// endpoint's backend's.
    pub const fn new(group: u16) -> Sntrup761X25519 {
        Sntrup761X25519 { group }
    }
}

impl fmt::Debug for Sntrup761X25519 {
    /// The group's name and number.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sntrup761x25519 (0x{:04x})", self.group)
    }
}

impl KeyExchange for Sntrup761X25519 {
    /// The number the application chose.
    fn group(&self) -> u16 {
        self.group
    }

    /// The dialing end's half: a fresh sntrup761 key pair and a fresh X25519 one, drawn from `random`.
    fn start(&self, random: &dyn Random) -> Result<Box<dyn PendingExchange>, CryptoError> {
        let (public, secret) = sntrup761::generate_key_from_seed(*drawn(random)?);
        let (classic, classic_public) = x25519_pair(random)?;
        let share = concatenated(public.as_ref(), &classic_public);
        Ok(Box::new(Started { secret, classic, share }))
    }

    /// The accepting end's whole part, which depends on the dialing end's share: encapsulate a secret
    /// to its sntrup761 key, and answer its X25519 key with a fresh one, both drawn from `random`.
    fn respond(&self, peer: &[u8], random: &dyn Random) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
        if peer.len() != CLIENT_SHARE {
            return Err(invalid_share());
        }
        let (public, classic_peer) = peer.split_at(PUBLIC_KEY_SIZE);
        let public = EncapsulationKey::try_from(public).map_err(|_| invalid_share())?;
        let (ciphertext, quantum) = public.encapsulate_deterministic(*drawn(random)?);
        let (classic, classic_public) = x25519_pair(random)?;
        let classic_secret = x25519_secret(&classic, classic_peer)?;
        Ok((concatenated(ciphertext.as_ref(), &classic_public), Zeroizing::new(concatenated(quantum.as_ref(), &classic_secret[..]))))
    }
}

impl PendingExchange for Started {
    /// The share sent to the accepting end.
    fn share(&self) -> &[u8] {
        &self.share
    }

    /// The dialing end's end: decapsulate the accepting end's ciphertext, finish X25519 with its key. A
    /// damaged ciphertext gives another secret, never an error (implicit rejection): the handshake then
    /// fails when the two ends' keys do not agree.
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        if peer.len() != SERVER_SHARE {
            return Err(invalid_share());
        }
        let Started { secret, classic, .. } = *self;
        let (ciphertext, classic_peer) = peer.split_at(CIPHERTEXT_SIZE);
        let ciphertext = Ciphertext::try_from(ciphertext).map_err(|_| invalid_share())?;
        let quantum = secret.decapsulate(&ciphertext);
        let classic_secret = x25519_secret(&classic, classic_peer)?;
        Ok(Zeroizing::new(concatenated(quantum.as_ref(), &classic_secret[..])))
    }
}

#[cfg(test)]
mod tests;
