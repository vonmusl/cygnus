//! # The key exchange — sntrup761 and X25519 at once (spec 004, FR-002; AD-01, AD-02).
//!
//! Every connection agrees its keys in one TLS 1.3 group only cygnus nodes speak: **sntrup761**
//! (Streamlined NTRU Prime, a key encapsulation that resists a quantum computer) and **X25519**
//! together, the hybrid OpenSSH's `sntrup761x25519` also uses. The client's share is a fresh sntrup761
//! public key followed by a fresh X25519 public key; the server encapsulates a secret to the first and
//! answers with the ciphertext followed by its own X25519 public key. The secret TLS derives the
//! session's keys from is the sntrup761 secret followed by the X25519 one, so reading a session takes
//! breaking both: X25519 falls to a quantum computer, and sntrup761 is the younger design.
//!
//! No group number is registered for this hybrid, so it is configurable, a private-use number
//! (RFC 8446 §4.2.7) by default — [`DEFAULT_GROUP`]. Every sntrup761 key pair and encapsulation is
//! drawn from 32 bytes of the application's generator, which the crate expands with ChaCha20, and every
//! X25519 private key is 32 bytes of it; those bytes are wiped here, and a failed draw fails the
//! handshake. A peer's X25519 key that gives the secret of all zeros — a point of small order — is
//! refused, as RFC 7748 §6.1 advises.

use std::fmt;

use curve25519_dalek::montgomery::MontgomeryPoint;
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error as TlsError, NamedGroup, PeerMisbehaved, ProtocolVersion};
use sntrup761::{CIPHERTEXT_SIZE, Ciphertext, DecapsulationKey, EncapsulationKey, PUBLIC_KEY_SIZE};
use zeroize::Zeroizing;

use crate::random::SharedRandom;

/// The group number on the wire by default: a value of TLS 1.3's private-use range, 0xFE00 to 0xFEFF.
pub const DEFAULT_GROUP: u16 = 0xFE31;

/// The length of an X25519 public key (RFC 7748 §6.1).
const X25519_KEY: usize = 32;

/// The client's share: an sntrup761 public key, then an X25519 public key.
pub(crate) const CLIENT_SHARE: usize = PUBLIC_KEY_SIZE + X25519_KEY;

/// The server's share: an sntrup761 ciphertext, then an X25519 public key.
pub(crate) const SERVER_SHARE: usize = CIPHERTEXT_SIZE + X25519_KEY;

/// sntrup761 + X25519, under a group number, drawing from a generator.
pub(crate) struct Hybrid {
    /// The number the group goes by on the wire.
    group: u16,
    /// The generator every key of the exchange is drawn from.
    random: SharedRandom,
}

/// A client's half of an exchange: its keys, kept until the server's share arrives.
struct Started {
    /// The group's number.
    group: u16,
    /// The sntrup761 secret key, wiped when it is dropped.
    secret: DecapsulationKey,
    /// The X25519 private key, wiped when it is dropped.
    classic: Zeroizing<[u8; X25519_KEY]>,
    /// The share sent to the server.
    share: Vec<u8>,
}

/// 32 bytes of `random`, to draw a key pair or an encapsulation from; wiped when they go.
fn drawn(random: &SharedRandom) -> Result<Zeroizing<[u8; 32]>, TlsError> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    random.fill(&mut bytes[..]).map_err(|_| TlsError::FailedToGetRandomBytes)?;
    Ok(bytes)
}

/// The refusal of a share of the wrong length or shape.
fn invalid_share() -> TlsError {
    TlsError::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare)
}

/// The public X25519 key of `private`: X25519(private, 9) (RFC 7748 §6.1).
fn x25519_public(private: &[u8; X25519_KEY]) -> [u8; X25519_KEY] {
    MontgomeryPoint::mul_base_clamped(*private).to_bytes()
}

/// A fresh X25519 key pair: the private key drawn from `random`, and its public key.
fn x25519_pair(random: &SharedRandom) -> Result<(Zeroizing<[u8; X25519_KEY]>, [u8; X25519_KEY]), TlsError> {
    let private = drawn(random)?;
    let public = x25519_public(&private);
    Ok((private, public))
}

/// The X25519 secret of `private` and the peer's public key `peer`, refused as the peer's fault when
/// the peer's key is not 32 bytes or gives the secret of all zeros. Whether it is all zeros is asked by
/// ORing every byte, which takes the same time whatever the secret holds (RFC 7748 §6.1).
fn x25519_secret(private: &[u8; X25519_KEY], peer: &[u8]) -> Result<Zeroizing<[u8; X25519_KEY]>, TlsError> {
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

impl Hybrid {
    /// The hybrid under the number `group`, drawing from `random`.
    pub(crate) fn new(group: u16, random: SharedRandom) -> Hybrid {
        Hybrid { group, random }
    }
}

impl fmt::Debug for Hybrid {
    /// The group's name and number.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sntrup761x25519 (0x{:04x})", self.group)
    }
}

impl SupportedKxGroup for Hybrid {
    /// The client's half: a fresh sntrup761 key pair and a fresh X25519 one.
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, TlsError> {
        let (public, secret) = sntrup761::generate_key_from_seed(*drawn(&self.random)?);
        let (classic, classic_public) = x25519_pair(&self.random)?;
        let share = concatenated(public.as_ref(), &classic_public);
        Ok(Box::new(Started { group: self.group, secret, classic, share }))
    }

    /// The server's whole part, which depends on the client's share: encapsulate a secret to its
    /// sntrup761 key, and answer its X25519 key with a fresh one.
    fn start_and_complete(&self, peer: &[u8]) -> Result<CompletedKeyExchange, TlsError> {
        if peer.len() != CLIENT_SHARE {
            return Err(invalid_share());
        }
        let (public, classic_peer) = peer.split_at(PUBLIC_KEY_SIZE);
        let public = EncapsulationKey::try_from(public).map_err(|_| invalid_share())?;
        let (ciphertext, quantum) = public.encapsulate_deterministic(*drawn(&self.random)?);
        let (classic, classic_public) = x25519_pair(&self.random)?;
        let classic_secret = x25519_secret(&classic, classic_peer)?;
        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key: concatenated(ciphertext.as_ref(), &classic_public),
            secret: SharedSecret::from(concatenated(quantum.as_ref(), &classic_secret[..])),
        })
    }

    /// Not a finite-field group: said here, so TLS's table of those is never reached.
    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    /// The configured number, as TLS reads numbers off the wire.
    fn name(&self) -> NamedGroup {
        NamedGroup::from(self.group)
    }

    /// TLS 1.3 only, the one version cygnus speaks.
    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

impl ActiveKeyExchange for Started {
    /// The client's end: decapsulate the server's ciphertext, finish X25519 with its key. A damaged
    /// ciphertext gives another secret, never an error (implicit rejection): the handshake then fails
    /// when the two ends' keys do not agree.
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, TlsError> {
        if peer.len() != SERVER_SHARE {
            return Err(invalid_share());
        }
        let Started { secret, classic, .. } = *self;
        let (ciphertext, classic_peer) = peer.split_at(CIPHERTEXT_SIZE);
        let ciphertext = Ciphertext::try_from(ciphertext).map_err(|_| invalid_share())?;
        let quantum = secret.decapsulate(&ciphertext);
        let classic_secret = x25519_secret(&classic, classic_peer)?;
        Ok(SharedSecret::from(concatenated(quantum.as_ref(), &classic_secret[..])))
    }

    /// Not a finite-field group.
    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    /// The share sent to the server.
    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    /// The configured number.
    fn group(&self) -> NamedGroup {
        NamedGroup::from(self.group)
    }
}

#[cfg(test)]
mod tests;
