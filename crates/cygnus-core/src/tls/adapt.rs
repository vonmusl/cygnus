//! # The application's backend, as the TLS library takes it (spec 004, FR-018, FR-032, FR-033,
//! FR-040; constitution, Principle III).
//!
//! The backend speaks cygnus's interfaces (`crate::backend`); this module makes each piece the TLS
//! library's, so that no type of the TLS library reaches an application:
//! - a key exchange becomes a TLS group ([`Group`]), holding the backend's generator, which it hands
//!   to the exchange on every call: the dialing end starts it, the accepting end
//!   answers the dialing end's share at once ([`crate::backend::KeyExchange::respond`]);
//! - a cipher suite becomes a TLS 1.3 suite ([`suite`]), its transcript hash and HKDF the key
//!   schedule's, and one keyed AEAD sealing QUIC's packets — the nonce the IV with the packet number,
//!   and the path on a multipath connection, folded in (RFC 9001 §5.3) —, TLS's records — the nonce the
//!   IV with the record's sequence number folded in, the associated data the record's header (RFC 8446
//!   §5.2, §5.3) —, which a relay over TCP carries, and the transport's address-validation tokens;
//!   QUIC's header protection is the suite's mask, applied as RFC 9001 §5.4.1 says;
//! - the generator gives every random value the TLS library draws ([`Source`]);
//! - the Web PKI's checks become the TLS library's signature algorithms ([`Signature`]).
//!
//! The TLS library also asks for a key provider: the transport signs with the node's key through its
//! own resolver, so the one given here loads no key ([`NO_KEYS`]).
//!
//! A key is expanded once, when the TLS library sets it; a backend that refuses one gives the TLS
//! library a key that refuses every packet and record, so the connection fails rather than running
//! unprotected.

use std::fmt;
use std::sync::Arc;

use rustls::crypto::cipher::{make_tls13_aad, AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, MessageDecrypter, MessageEncrypter, Nonce, OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload, Tls13AeadAlgorithm, UnsupportedOperationError};
use rustls::crypto::hash::{self, HashAlgorithm};
use rustls::crypto::tls13::{Hkdf, HkdfExpander, OkmBlock, OutputLengthError};
use rustls::crypto::{hmac, ActiveKeyExchange, CompletedKeyExchange, GetRandomFailed, KeyProvider, SecureRandom, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::pki_types::{AlgorithmIdentifier, InvalidSignature, PrivateKeyDer, SignatureVerificationAlgorithm};
use rustls::quic::{self, HeaderProtectionKey, PacketKey, Tag};
use rustls::sign::SigningKey;
use rustls::{CipherSuiteCommon, ConnectionTrafficSecrets, ContentType, Error as TlsError, NamedGroup, ProtocolVersion, SupportedCipherSuite, Tls13CipherSuite};

use crate::backend::{Aead, CipherSuite, CryptoError, Hash, HashState, HeaderProtection, KeyExchange, KeySchedule, PendingExchange, WebPki, NONCE_LEN, SAMPLE_LEN, TAG_LEN};
use crate::random::Random;

/// The longest output HKDF-Expand gives: 255 blocks of the hash (RFC 5869 §2.3, which RFC 8446 §7.1
/// uses).
const HKDF_BLOCKS: usize = 255;

/// The refusal of a peer's share, as TLS takes it.
fn refused_share(error: CryptoError) -> TlsError {
    TlsError::General(format!("the key exchange refused the peer's share: {error}"))
}

/// A key exchange started, as TLS holds it.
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

/// A key exchange of the backend as a TLS group, with the generator the endpoint hands it: the TLS
/// library starts a group with no generator, so the group holds the backend's.
pub(crate) struct Group {
    /// The key exchange.
    pub(crate) exchange: &'static dyn KeyExchange,
    /// The backend's generator, handed to every exchange it starts and every share it answers.
    pub(crate) random: &'static dyn Random,
}

impl fmt::Debug for Group {
    /// The backend's own words for it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.exchange)
    }
}

impl SupportedKxGroup for Group {
    /// The number the backend gave.
    fn name(&self) -> NamedGroup {
        NamedGroup::from(self.exchange.group())
    }

    /// The dialing end's half, its secrets from the backend's generator.
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, TlsError> {
        let pending = self.exchange.start(self.random).map_err(|error| TlsError::General(format!("the key exchange could not start: {error}")))?;
        Ok(Box::new(Active { group: self.exchange.group(), pending }))
    }

    /// The accepting end's whole part, its secrets from the backend's generator.
    fn start_and_complete(&self, peer: &[u8]) -> Result<CompletedKeyExchange, TlsError> {
        let (pub_key, mut secret) = self.exchange.respond(peer, self.random).map_err(refused_share)?;
        Ok(CompletedKeyExchange { group: self.name(), pub_key, secret: SharedSecret::from(std::mem::take(&mut *secret)) })
    }

    /// Not a finite-field group.
    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    /// TLS 1.3 only, the one version cygnus speaks.
    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

/// A hash of the key schedule running over a transcript, as TLS holds it.
struct Running {
    /// The hash.
    hash: Hash,
    /// Its state.
    state: Box<dyn HashState>,
}

impl Running {
    /// The output of `state`, ended.
    fn output(hash: Hash, state: Box<dyn HashState>) -> hash::Output {
        let mut out = [0u8; 64];
        state.finish(&mut out[..hash.output_len()]);
        hash::Output::new(&out[..hash.output_len()])
    }
}

impl hash::Context for Running {
    /// The hash so far, the running one left as it was.
    fn fork_finish(&self) -> hash::Output {
        Running::output(self.hash, self.state.fork())
    }

    /// A copy that runs on apart.
    fn fork(&self) -> Box<dyn hash::Context> {
        Box::new(Running { hash: self.hash, state: self.state.fork() })
    }

    /// The hash, ended.
    fn finish(self: Box<Self>) -> hash::Output {
        Running::output(self.hash, self.state)
    }

    /// Feeds `data`.
    fn update(&mut self, data: &[u8]) {
        self.state.update(data);
    }
}

/// The key schedule of a suite as TLS's hash and HKDF.
struct Schedule(&'static dyn KeySchedule);

impl Schedule {
    /// The length of the schedule's hash.
    fn len(&self) -> usize {
        self.0.hash().output_len()
    }

    /// An expander over the pseudorandom key HKDF-Extract gives of `secret` under `salt` — no salt
    /// standing for the hash's length of zeros (RFC 5869 §2.2).
    fn extracted(&self, salt: Option<&[u8]>, secret: &[u8]) -> Box<dyn HkdfExpander> {
        let mut prk = [0u8; 64];
        self.0.extract(salt.unwrap_or(&[]), secret, &mut prk[..self.len()]);
        Box::new(Expander { schedule: self.0, prk: OkmBlock::new(&prk[..self.len()]) })
    }
}

impl hash::Hash for Schedule {
    /// A running hash, empty.
    fn start(&self) -> Box<dyn hash::Context> {
        Box::new(Running { hash: self.0.hash(), state: self.0.start() })
    }

    /// The hash of `data`, at once.
    fn hash(&self, data: &[u8]) -> hash::Output {
        let mut state = self.0.start();
        state.update(data);
        Running::output(self.0.hash(), state)
    }

    /// The hash's length.
    fn output_len(&self) -> usize {
        self.len()
    }

    /// Which hash, as TLS names it.
    fn algorithm(&self) -> HashAlgorithm {
        match self.0.hash() {
            Hash::Sha256 => HashAlgorithm::SHA256,
            Hash::Sha384 => HashAlgorithm::SHA384,
        }
    }
}

impl Hkdf for Schedule {
    /// HKDF-Extract of the hash's length of zeros.
    fn extract_from_zero_ikm(&self, salt: Option<&[u8]>) -> Box<dyn HkdfExpander> {
        let zeros = [0u8; 64];
        self.extracted(salt, &zeros[..self.len()])
    }

    /// HKDF-Extract of `secret`.
    fn extract_from_secret(&self, salt: Option<&[u8]>, secret: &[u8]) -> Box<dyn HkdfExpander> {
        self.extracted(salt, secret)
    }

    /// An expander over a pseudorandom key already made.
    fn expander_for_okm(&self, okm: &OkmBlock) -> Box<dyn HkdfExpander> {
        Box::new(Expander { schedule: self.0, prk: OkmBlock::new(okm.as_ref()) })
    }

    /// The HMAC of `message` under `key`.
    fn hmac_sign(&self, key: &OkmBlock, message: &[u8]) -> hmac::Tag {
        let mut tag = [0u8; 64];
        self.0.hmac(key.as_ref(), &[message], &mut tag[..self.len()]);
        hmac::Tag::new(&tag[..self.len()])
    }
}

/// HKDF-Expand over one pseudorandom key.
struct Expander {
    /// The key schedule.
    schedule: &'static dyn KeySchedule,
    /// The pseudorandom key, wiped when dropped.
    prk: OkmBlock,
}

impl HkdfExpander for Expander {
    /// The hash's length.
    fn hash_len(&self) -> usize {
        self.schedule.hash().output_len()
    }

    /// `output` filled, refused past 255 blocks of the hash before the backend is asked.
    fn expand_slice(&self, info: &[&[u8]], output: &mut [u8]) -> Result<(), OutputLengthError> {
        if output.len() > HKDF_BLOCKS * self.hash_len() {
            return Err(OutputLengthError);
        }
        self.schedule.expand(self.prk.as_ref(), info, output);
        Ok(())
    }

    /// One block of the hash.
    fn expand_block(&self, info: &[&[u8]]) -> OkmBlock {
        let mut block = [0u8; 64];
        self.schedule.expand(self.prk.as_ref(), info, &mut block[..self.hash_len()]);
        OkmBlock::new(&block[..self.hash_len()])
    }
}

/// The refusal of a packet or record that does not open, as TLS takes it.
fn not_opened(_error: CryptoError) -> TlsError {
    TlsError::DecryptError
}

/// A key the backend refused, as an AEAD that refuses everything: the connection fails rather than
/// sending a byte it could not protect.
struct Refusing;

impl Aead for Refusing {
    /// Refused.
    fn seal(&self, _: &[u8; NONCE_LEN], _: &[u8], _: &mut [u8]) -> Result<[u8; TAG_LEN], CryptoError> {
        Err(CryptoError::new("the backend refused the key"))
    }

    /// Refused.
    fn open(&self, _: &[u8; NONCE_LEN], _: &[u8], _: &mut [u8], _: &[u8; TAG_LEN]) -> Result<(), CryptoError> {
        Err(CryptoError::new("the backend refused the key"))
    }
}

impl HeaderProtection for Refusing {
    /// Refused.
    fn mask(&self, _: &[u8; SAMPLE_LEN]) -> Result<[u8; 5], CryptoError> {
        Err(CryptoError::new("the backend refused the key"))
    }
}

/// The suite's AEAD under `key`, or one that refuses everything when the backend refuses the key.
fn aead(suite: &dyn CipherSuite, key: &AeadKey) -> Box<dyn Aead> {
    suite.aead(key.as_ref()).unwrap_or_else(|_| Box::new(Refusing))
}

/// Opens `payload` — the sealed bytes, then the tag — in place under `nonce` and `aad`, and gives the
/// length of the plain bytes.
fn opened(aead: &dyn Aead, nonce: &[u8; NONCE_LEN], aad: &[u8], payload: &mut [u8]) -> Result<usize, TlsError> {
    let length = payload.len().checked_sub(TAG_LEN).ok_or(TlsError::DecryptError)?;
    let (sealed, tag) = payload.split_at_mut(length);
    let tag: [u8; TAG_LEN] = (&*tag).try_into().map_err(|_| TlsError::DecryptError)?;
    aead.open(nonce, aad, sealed, &tag).map_err(not_opened)?;
    Ok(length)
}

/// A QUIC packet key: the suite's AEAD under it, and the IV the nonces come from.
struct Packets {
    /// The AEAD.
    aead: Box<dyn Aead>,
    /// The IV.
    iv: Iv,
    /// The suite's limits: confidentiality, integrity.
    limits: (u64, u64),
}

impl Packets {
    /// Seals `payload` under `nonce`, `header` its associated data.
    fn seal(&self, nonce: Nonce, header: &[u8], payload: &mut [u8]) -> Result<Tag, TlsError> {
        let tag = self.aead.seal(&nonce.0, header, payload).map_err(|_| TlsError::EncryptError)?;
        Ok(Tag::from(&tag[..]))
    }

    /// Opens `payload` — the sealed bytes, then the tag — under `nonce`, `header` its associated data,
    /// and gives the plain bytes.
    fn open<'a>(&self, nonce: Nonce, header: &[u8], payload: &'a mut [u8]) -> Result<&'a [u8], TlsError> {
        let length = opened(&*self.aead, &nonce.0, header, payload)?;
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
        self.limits.0
    }

    /// The suite's.
    fn integrity_limit(&self) -> u64 {
        self.limits.1
    }
}

/// QUIC's header protection under one key.
struct Headers(Box<dyn HeaderProtection>);

impl Headers {
    /// Applies the mask of `sample` to the first byte and the packet number, as RFC 9001 §5.4.1 does:
    /// the low four bits of a long header's first byte, the low five of a short one's, and as many
    /// bytes of the packet number as its length — read from the first byte unmasked, which it is
    /// before protecting and after unprotecting (`masked`).
    fn apply(&self, sample: &[u8], first: &mut u8, packet_number: &mut [u8], masked: bool) -> Result<(), TlsError> {
        let sample: [u8; SAMPLE_LEN] = sample.try_into().map_err(|_| TlsError::General("a header sample is not 16 bytes".to_string()))?;
        let mask = self.0.mask(&sample).map_err(|error| TlsError::General(format!("the header mask failed: {error}")))?;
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

/// TLS's records under one key, sealed and opened as TLS 1.3 does (RFC 8446 §5.2): the content type
/// after the bytes, the record's header as associated data, the nonce the IV with the sequence number
/// folded in.
struct Records {
    /// The AEAD.
    aead: Box<dyn Aead>,
    /// The IV.
    iv: Iv,
}

impl MessageEncrypter for Records {
    /// The bytes, the content type and the tag.
    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + TAG_LEN
    }

    /// Seals a record.
    fn encrypt(&mut self, msg: OutboundPlainMessage<'_>, seq: u64) -> Result<OutboundOpaqueMessage, TlsError> {
        let total = self.encrypted_payload_len(msg.payload.len());
        let mut payload = PrefixedPayload::with_capacity(total);
        payload.extend_from_chunks(&msg.payload);
        payload.extend_from_slice(&[u8::from(msg.typ)]);
        let tag = self.aead.seal(&Nonce::new(&self.iv, seq).0, &make_tls13_aad(total), payload.as_mut()).map_err(|_| TlsError::EncryptError)?;
        payload.extend_from_slice(&tag);
        Ok(OutboundOpaqueMessage::new(ContentType::ApplicationData, ProtocolVersion::TLSv1_2, payload))
    }
}

impl MessageDecrypter for Records {
    /// Opens a record, its padding and content type taken off.
    fn decrypt<'a>(&mut self, mut msg: InboundOpaqueMessage<'a>, seq: u64) -> Result<InboundPlainMessage<'a>, TlsError> {
        let aad = make_tls13_aad(msg.payload.len());
        let length = opened(&*self.aead, &Nonce::new(&self.iv, seq).0, &aad, &mut msg.payload)?;
        msg.payload.truncate(length);
        msg.into_tls13_unpadded_message()
    }
}

/// A cipher suite of the backend as TLS's AEAD and QUIC's packet protection.
struct Protection(&'static dyn CipherSuite);

impl Tls13AeadAlgorithm for Protection {
    /// The records' encrypter under `key` and `iv`.
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        Box::new(Records { aead: aead(self.0, &key), iv })
    }

    /// The records' decrypter under `key` and `iv`.
    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        Box::new(Records { aead: aead(self.0, &key), iv })
    }

    /// The suite's.
    fn key_len(&self) -> usize {
        self.0.key_len()
    }

    /// Never handed out: no key leaves cygnus for a kernel's TLS.
    fn extract_keys(&self, _key: AeadKey, _iv: Iv) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Err(UnsupportedOperationError)
    }
}

impl quic::Algorithm for Protection {
    /// A packet key of `key` and `iv`.
    fn packet_key(&self, key: AeadKey, iv: Iv) -> Box<dyn PacketKey> {
        Box::new(Packets { aead: aead(self.0, &key), iv, limits: (self.0.confidentiality_limit(), self.0.integrity_limit()) })
    }

    /// A header protection key of `key`.
    fn header_protection_key(&self, key: AeadKey) -> Box<dyn HeaderProtectionKey> {
        let protection = self.0.header_protection(key.as_ref()).unwrap_or_else(|_| Box::new(Refusing));
        Box::new(Headers(protection))
    }

    /// The suite's.
    fn aead_key_len(&self) -> usize {
        self.0.key_len()
    }
}

/// A cipher suite of the backend as a TLS 1.3 suite — its hash and HKDF the key schedule's, its AEAD
/// and packet protection the suite's —, made `'static` for TLS, kept for the life of the process.
pub(crate) fn suite(own: &'static dyn CipherSuite) -> SupportedCipherSuite {
    let protection: &'static Protection = Box::leak(Box::new(Protection(own)));
    let schedule: &'static Schedule = Box::leak(Box::new(Schedule(own.key_schedule())));
    let suite: &'static Tls13CipherSuite = Box::leak(Box::new(Tls13CipherSuite {
        common: CipherSuiteCommon { suite: rustls::CipherSuite::from(own.suite()), hash_provider: schedule, confidentiality_limit: own.confidentiality_limit() },
        hkdf_provider: schedule,
        aead_alg: protection,
        quic: Some(protection),
    }));
    SupportedCipherSuite::Tls13(suite)
}

/// What TLS draws — the randoms of every handshake, and anything else it asks for — taken from the
/// backend's generator (FR-018).
pub(crate) struct Source(pub(crate) &'static dyn Random);

impl fmt::Debug for Source {
    /// A fixed text: a generator's state is never shown.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the backend's generator")
    }
}

impl SecureRandom for Source {
    /// `buf` filled by the generator; a draw that fails fails the handshake.
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        self.0.fill(buf).map_err(|_| GetRandomFailed)
    }
}

/// The key provider TLS asks for, which loads no key: the transport signs with the node's key through
/// its own resolver, and nothing else is ever signed.
#[derive(Debug)]
pub(crate) struct NoKeys;

/// The one there is.
pub(crate) static NO_KEYS: NoKeys = NoKeys;

impl KeyProvider for NoKeys {
    /// Refused: no key is loaded through the provider.
    fn load_private_key(&self, _key_der: PrivateKeyDer<'static>) -> Result<Arc<dyn SigningKey>, TlsError> {
        Err(TlsError::General("cygnus loads no signing key through the provider: the transport signs with the node's identity key".to_string()))
    }
}

/// A signature check of the backend's Web PKI as one of TLS's signature algorithms.
#[derive(Debug)]
pub(crate) struct Signature(pub(crate) &'static dyn WebPki);

impl SignatureVerificationAlgorithm for Signature {
    /// Whether `signature` is `public_key`'s signature of `message`, as the backend checks it.
    fn verify_signature(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), InvalidSignature> {
        self.0.verify(public_key, message, signature).map_err(|_| InvalidSignature)
    }

    /// The backend's identifier of the key's algorithm.
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        AlgorithmIdentifier::from_slice(self.0.public_key_algorithm())
    }

    /// The backend's identifier of the signature's algorithm.
    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        AlgorithmIdentifier::from_slice(self.0.signature_algorithm())
    }
}
