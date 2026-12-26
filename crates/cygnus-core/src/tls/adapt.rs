//! # An application's own cryptography (spec 004, FR-032, FR-033; constitution, Principle III).
//!
//! The key exchange and the cipher suite are pluggable: besides the ones cygnus offers, an application
//! may bring its own, written with any code and any generator it trusts, through two small interfaces
//! that speak cygnus's types alone — [`CustomKeyExchange`] and [`CustomCipherSuite`]. This module makes
//! them the TLS library's, so that the rest of cygnus uses them as it uses its built-in ones.
//!
//! A key exchange names its TLS group number, starts with a public share, and completes with the
//! peer's share into a secret; a key encapsulation answers the client's share at once ([`respond`]).
//! A cipher suite names its TLS suite number and the hash of its key schedule, seals and opens a QUIC
//! packet in place under a key, a 12-byte nonce and the header as associated data, with a 16-byte tag,
//! and gives the 5-byte mask that protects the header from a key and a 16-byte sample (RFC 9001 §5.3,
//! §5.4). The nonce is the IV and the packet number — and the path, on a multipath connection — as
//! QUIC lays them out; the key schedule's hash and HKDF are the backend's of the hash named. QUIC never
//! protects TLS records, so a suite's record encrypter and decrypter refuse to be used.
//!
//! [`respond`]: CustomKeyExchange::respond

use std::fmt;
use std::sync::Arc;

use rustls::crypto::cipher::{AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, MessageDecrypter, MessageEncrypter, Nonce, OutboundOpaqueMessage, OutboundPlainMessage, Tls13AeadAlgorithm, UnsupportedOperationError};
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::quic::{self, HeaderProtectionKey, PacketKey, Tag};
use rustls::{CipherSuiteCommon, ConnectionTrafficSecrets, Error as TlsError, NamedGroup, ProtocolVersion, SupportedCipherSuite, Tls13CipherSuite};
use zeroize::Zeroizing;

/// The length of a QUIC packet's authentication tag, which every suite QUIC carries has.
pub const TAG_LEN: usize = 16;

/// The length of the sample header protection takes (RFC 9001 §5.4.2).
pub const SAMPLE_LEN: usize = 16;

/// What went wrong in an application's own cryptography, in its own words.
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

/// An application's own key exchange (FR-032), used as cygnus uses its built-in ones.
pub trait CustomKeyExchange: Send + Sync + fmt::Debug {
    /// The TLS group number it goes by on the wire.
    fn group(&self) -> u16;

    /// The dialing end's half: a fresh exchange, with its public share.
    fn start(&self) -> Result<Box<dyn PendingExchange>, CryptoError>;

    /// The accepting end's whole part, from the dialing end's share: its own share and the secret. By
    /// default it starts an exchange and completes it with the peer's share; a key encapsulation
    /// answers here at once, its share the ciphertext.
    fn respond(&self, peer: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
        let pending = self.start()?;
        let share = pending.share().to_vec();
        Ok((share, pending.complete(peer)?))
    }
}

/// The hash a cipher suite's key schedule runs on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hash {
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
}

/// An application's own cipher suite (FR-033), used as cygnus uses its built-in ones.
pub trait CustomCipherSuite: Send + Sync + fmt::Debug {
    /// The TLS cipher suite number it goes by on the wire.
    fn suite(&self) -> u16;

    /// The hash of its key schedule.
    fn hash(&self) -> Hash;

    /// The length of its keys, in bytes — the packet key's and the header protection key's.
    fn key_len(&self) -> usize;

    /// Seals `payload` in place under `key` and `nonce`, `aad` authenticated with it, and gives the
    /// 16-byte tag.
    fn seal(&self, key: &[u8], nonce: &[u8; 12], aad: &[u8], payload: &mut [u8]) -> Result<[u8; TAG_LEN], CryptoError>;

    /// Opens `payload` in place under `key` and `nonce`, `aad` and `tag` checked; refused when they do
    /// not check.
    fn open(&self, key: &[u8], nonce: &[u8; 12], aad: &[u8], payload: &mut [u8], tag: &[u8; TAG_LEN]) -> Result<(), CryptoError>;

    /// The 5-byte mask that protects a packet's header, from the header protection `key` and a
    /// `sample` of the packet (RFC 9001 §5.4.1).
    fn header_mask(&self, key: &[u8], sample: &[u8; SAMPLE_LEN]) -> Result<[u8; 5], CryptoError>;

    /// The packets one key may seal before it must change (RFC 9001 §6.6); 2^23 by default.
    fn confidentiality_limit(&self) -> u64 {
        1 << 23
    }

    /// The packets one key may fail to open before the connection must end; 2^36 by default.
    fn integrity_limit(&self) -> u64 {
        1 << 36
    }
}

/// The refusal of a peer's share, as TLS takes it.
fn refused_share(error: CryptoError) -> TlsError {
    TlsError::General(format!("the key exchange refused the peer's share: {error}"))
}

/// An application's key exchange started, as TLS holds it.
struct Active {
    /// The group's number.
    group: u16,
    /// The exchange started.
    pending: Box<dyn PendingExchange>,
}

impl ActiveKeyExchange for Active {
    /// The secret, from the peer's share.
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, TlsError> {
        let mut secret = self.pending.complete(peer).map_err(refused_share)?;
        Ok(SharedSecret::from(std::mem::take(&mut *secret)))
    }

    /// Not a finite-field group.
    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    /// This end's share.
    fn pub_key(&self) -> &[u8] {
        self.pending.share()
    }

    /// The group's number.
    fn group(&self) -> NamedGroup {
        NamedGroup::from(self.group)
    }
}

/// An application's key exchange as a TLS group.
pub(crate) struct Group(pub(crate) Arc<dyn CustomKeyExchange>);

impl fmt::Debug for Group {
    /// The application's own words for it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.0)
    }
}

impl SupportedKxGroup for Group {
    /// The dialing end's half.
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, TlsError> {
        let pending = self.0.start().map_err(|error| TlsError::General(format!("the key exchange could not start: {error}")))?;
        Ok(Box::new(Active { group: self.0.group(), pending }))
    }

    /// The accepting end's whole part.
    fn start_and_complete(&self, peer: &[u8]) -> Result<CompletedKeyExchange, TlsError> {
        let (pub_key, mut secret) = self.0.respond(peer).map_err(refused_share)?;
        Ok(CompletedKeyExchange { group: self.name(), pub_key, secret: SharedSecret::from(std::mem::take(&mut *secret)) })
    }

    /// Not a finite-field group.
    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    /// The number the application gave.
    fn name(&self) -> NamedGroup {
        NamedGroup::from(self.0.group())
    }

    /// TLS 1.3 only, the one version cygnus speaks.
    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

/// The refusal of a packet that does not open, as TLS takes it.
fn not_opened(_error: CryptoError) -> TlsError {
    TlsError::DecryptError
}

/// A QUIC packet key of an application's suite: its key and IV.
struct Packets {
    /// The suite.
    suite: Arc<dyn CustomCipherSuite>,
    /// The key.
    key: Zeroizing<Vec<u8>>,
    /// The IV the nonces come from.
    iv: Iv,
}

impl Packets {
    /// Seals `payload` under the nonce `nonce`, `header` its associated data.
    fn seal(&self, nonce: Nonce, header: &[u8], payload: &mut [u8]) -> Result<Tag, TlsError> {
        let tag = self.suite.seal(&self.key, &nonce.0, header, payload).map_err(|_| TlsError::EncryptError)?;
        Ok(Tag::from(&tag[..]))
    }

    /// Opens `payload` — the sealed bytes, then the tag — under the nonce `nonce`, `header` its
    /// associated data, and gives the plain bytes.
    fn open<'a>(&self, nonce: Nonce, header: &[u8], payload: &'a mut [u8]) -> Result<&'a [u8], TlsError> {
        let length = payload.len().checked_sub(TAG_LEN).ok_or(TlsError::DecryptError)?;
        let (sealed, tag) = payload.split_at_mut(length);
        let tag: [u8; TAG_LEN] = (&*tag).try_into().map_err(|_| TlsError::DecryptError)?;
        self.suite.open(&self.key, &nonce.0, header, sealed, &tag).map_err(not_opened)?;
        Ok(&payload[..length])
    }
}

impl PacketKey for Packets {
    /// Seals a packet of path 0.
    fn encrypt_in_place(&self, packet_number: u64, header: &[u8], payload: &mut [u8]) -> Result<Tag, TlsError> {
        self.seal(Nonce::new(&self.iv, packet_number), header, payload)
    }

    /// Seals a packet of path `path_id`, its nonce carrying the path.
    fn encrypt_in_place_for_path(&self, path_id: u32, packet_number: u64, header: &[u8], payload: &mut [u8]) -> Result<Tag, TlsError> {
        self.seal(Nonce::for_path(path_id, &self.iv, packet_number), header, payload)
    }

    /// Opens a packet of path 0.
    fn decrypt_in_place<'a>(&self, packet_number: u64, header: &[u8], payload: &'a mut [u8]) -> Result<&'a [u8], TlsError> {
        self.open(Nonce::new(&self.iv, packet_number), header, payload)
    }

    /// Opens a packet of path `path_id`.
    fn decrypt_in_place_for_path<'a>(&self, path_id: u32, packet_number: u64, header: &[u8], payload: &'a mut [u8]) -> Result<&'a [u8], TlsError> {
        self.open(Nonce::for_path(path_id, &self.iv, packet_number), header, payload)
    }

    /// 16 bytes.
    fn tag_len(&self) -> usize {
        TAG_LEN
    }

    /// The suite's.
    fn confidentiality_limit(&self) -> u64 {
        self.suite.confidentiality_limit()
    }

    /// The suite's.
    fn integrity_limit(&self) -> u64 {
        self.suite.integrity_limit()
    }
}

/// The header protection key of an application's suite.
struct Headers {
    /// The suite.
    suite: Arc<dyn CustomCipherSuite>,
    /// The key.
    key: Zeroizing<Vec<u8>>,
}

impl Headers {
    /// Applies the mask of `sample` to the first byte and the packet number, as RFC 9001 §5.4.1 does:
    /// the low four bits of a long header's first byte, the low five of a short one's, and as many
    /// bytes of the packet number as its length — read from the first byte unmasked, which it is
    /// before protecting and after unprotecting (`masked`).
    fn apply(&self, sample: &[u8], first: &mut u8, packet_number: &mut [u8], masked: bool) -> Result<(), TlsError> {
        let sample: [u8; SAMPLE_LEN] = sample.try_into().map_err(|_| TlsError::General("a header sample is not 16 bytes".to_string()))?;
        let mask = self.suite.header_mask(&self.key, &sample).map_err(|error| TlsError::General(format!("the header mask failed: {error}")))?;
        let bits = if *first & 0x80 == 0x80 { 0x0f } else { 0x1f };
        let plain = if masked { *first ^ (mask[0] & bits) } else { *first };
        let length = usize::from(plain & 0x03) + 1;
        if packet_number.len() < length || length > 4 {
            return Err(TlsError::General("a packet number is shorter than its header says".to_string()));
        }
        *first ^= mask[0] & bits;
        for (byte, mask) in packet_number.iter_mut().zip(&mask[1..]).take(length) {
            *byte ^= mask;
        }
        Ok(())
    }
}

impl HeaderProtectionKey for Headers {
    /// Protects a header.
    fn encrypt_in_place(&self, sample: &[u8], first: &mut u8, packet_number: &mut [u8]) -> Result<(), TlsError> {
        self.apply(sample, first, packet_number, false)
    }

    /// Unprotects a header.
    fn decrypt_in_place(&self, sample: &[u8], first: &mut u8, packet_number: &mut [u8]) -> Result<(), TlsError> {
        self.apply(sample, first, packet_number, true)
    }

    /// 16 bytes.
    fn sample_len(&self) -> usize {
        SAMPLE_LEN
    }
}

/// A TLS record encrypter that refuses: QUIC never protects TLS records.
struct NoRecords;

impl MessageEncrypter for NoRecords {
    /// Refused.
    fn encrypt(&mut self, _msg: OutboundPlainMessage<'_>, _seq: u64) -> Result<OutboundOpaqueMessage, TlsError> {
        Err(TlsError::EncryptError)
    }

    /// The tag's length, were it used.
    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + TAG_LEN
    }
}

impl MessageDecrypter for NoRecords {
    /// Refused.
    fn decrypt<'a>(&mut self, _msg: InboundOpaqueMessage<'a>, _seq: u64) -> Result<InboundPlainMessage<'a>, TlsError> {
        Err(TlsError::DecryptError)
    }
}

/// An application's suite as TLS's AEAD and QUIC's packet protection.
struct Aead(Arc<dyn CustomCipherSuite>);

impl Tls13AeadAlgorithm for Aead {
    /// Refused: QUIC never protects TLS records.
    fn encrypter(&self, _key: AeadKey, _iv: Iv) -> Box<dyn MessageEncrypter> {
        Box::new(NoRecords)
    }

    /// Refused, as the encrypter.
    fn decrypter(&self, _key: AeadKey, _iv: Iv) -> Box<dyn MessageDecrypter> {
        Box::new(NoRecords)
    }

    /// The suite's.
    fn key_len(&self) -> usize {
        self.0.key_len()
    }

    /// Never handed out.
    fn extract_keys(&self, _key: AeadKey, _iv: Iv) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Err(UnsupportedOperationError)
    }
}

impl quic::Algorithm for Aead {
    /// A packet key of `key` and `iv`.
    fn packet_key(&self, key: AeadKey, iv: Iv) -> Box<dyn PacketKey> {
        Box::new(Packets { suite: Arc::clone(&self.0), key: Zeroizing::new(key.as_ref().to_vec()), iv })
    }

    /// A header protection key of `key`.
    fn header_protection_key(&self, key: AeadKey) -> Box<dyn HeaderProtectionKey> {
        Box::new(Headers { suite: Arc::clone(&self.0), key: Zeroizing::new(key.as_ref().to_vec()) })
    }

    /// The suite's.
    fn aead_key_len(&self) -> usize {
        self.0.key_len()
    }
}

/// An application's suite as a TLS 1.3 suite, the hash and HKDF of its key schedule taken from
/// `same_hash`, the backend's suite of that hash — made `'static` for TLS, kept for the life of the
/// process.
pub(crate) fn suite(own: Arc<dyn CustomCipherSuite>, same_hash: &'static Tls13CipherSuite) -> SupportedCipherSuite {
    let aead: &'static Aead = Box::leak(Box::new(Aead(Arc::clone(&own))));
    let suite: &'static Tls13CipherSuite = Box::leak(Box::new(Tls13CipherSuite {
        common: CipherSuiteCommon { suite: rustls::CipherSuite::from(own.suite()), hash_provider: same_hash.common.hash_provider, confidentiality_limit: own.confidentiality_limit() },
        hkdf_provider: same_hash.hkdf_provider,
        aead_alg: aead,
        quic: Some(aead),
    }));
    SupportedCipherSuite::Tls13(suite)
}
