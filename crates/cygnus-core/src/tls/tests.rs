//! The tests of the TLS profile and the credentials, with the throwaway keys and chains
//! `scripts/chain.sh testset` makes. Real handshakes, over the transport, are in `crate::transport`'s
//! socket suite.

use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use crate::chain::tests::{chain, chains_dir, key};
use crate::random::{Random, RandomError};

/// A generator for the tests: the operating system's, counting what is drawn from it.
pub(crate) struct Counting(pub(crate) AtomicUsize);

impl Random for Counting {
    /// Fills from the operating system and counts.
    fn fill(&self, dest: &mut [u8]) -> Result<(), RandomError> {
        self.0.fetch_add(dest.len(), Ordering::SeqCst);
        crate::random::OsRandom.fill(dest)
    }
}

/// A fresh counting generator.
pub(crate) fn counting() -> Arc<Counting> {
    Arc::new(Counting(AtomicUsize::new(0)))
}

/// The identity key of the throwaway node `name`.
pub(crate) fn identity(name: &str) -> IdentityKey {
    let text = std::fs::read_to_string(chains_dir().join(format!("{name}.key.pem"))).unwrap();
    IdentityKey::from_pkcs8_pem(&text).unwrap()
}

/// The credentials of the throwaway node `name`: its chain and its key.
pub(crate) fn credentials(name: &str) -> Credentials {
    Credentials::new(chain(name), identity(name)).unwrap()
}

/// A key exchange of the tests' own: X25519, through the backend's, by hand under its own number —
/// so that it agrees with the built-in X25519 on the wire only if cygnus's adapter is right. It counts
/// the exchanges started and those completed.
#[derive(Debug, Default)]
pub(crate) struct ByHandX25519 {
    /// The exchanges started, as the dialing end or the accepting one.
    pub(crate) started: AtomicUsize,
    /// The exchanges completed into a secret.
    pub(crate) completed: Arc<AtomicUsize>,
}

/// An exchange of [`ByHandX25519`] started.
struct ByHandPending {
    /// The backend's exchange.
    active: Box<dyn rustls::crypto::ActiveKeyExchange>,
    /// Where completions are counted.
    completed: Arc<AtomicUsize>,
}

impl PendingExchange for ByHandPending {
    /// The backend's share.
    fn share(&self) -> &[u8] {
        self.active.pub_key()
    }

    /// The backend's secret, counted.
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let secret = self.active.complete(peer).map_err(|error| CryptoError::new(error.to_string()))?;
        self.completed.fetch_add(1, Ordering::SeqCst);
        Ok(Zeroizing::new(secret.secret_bytes().to_vec()))
    }
}

impl CustomKeyExchange for ByHandX25519 {
    /// X25519's number, 0x001D.
    fn group(&self) -> u16 {
        0x001D
    }

    /// A fresh X25519 exchange, counted.
    fn start(&self) -> Result<Box<dyn PendingExchange>, CryptoError> {
        let active = rustls::crypto::aws_lc_rs::kx_group::X25519.start().map_err(|error| CryptoError::new(error.to_string()))?;
        self.started.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(ByHandPending { active, completed: Arc::clone(&self.completed) }))
    }
}

/// A cipher suite of the tests' own: ChaCha20-Poly1305 through the backend's primitives, by hand under
/// its own number — so that it agrees with the built-in suite on the wire only if cygnus's adapter
/// builds the nonces and applies the header mask exactly as RFC 9001 says. It counts what it seals.
#[derive(Debug, Default)]
pub(crate) struct ByHandChaCha {
    /// The packets sealed.
    pub(crate) sealed: AtomicUsize,
}

/// The backend's ChaCha20-Poly1305 packet protection.
fn chacha() -> &'static dyn rustls::quic::Algorithm {
    match rustls::crypto::aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256 {
        SupportedCipherSuite::Tls13(suite) => suite.quic.unwrap(),
        SupportedCipherSuite::Tls12(_) => unreachable!(),
    }
}

/// `key` as the backend takes it.
fn aead_key(key: &[u8]) -> Result<rustls::crypto::cipher::AeadKey, CryptoError> {
    let bytes: [u8; 32] = key.try_into().map_err(|_| CryptoError::new("a key of 32 bytes"))?;
    Ok(rustls::crypto::cipher::AeadKey::from(bytes))
}

impl CustomCipherSuite for ByHandChaCha {
    /// ChaCha20-Poly1305's number, 0x1303.
    fn suite(&self) -> u16 {
        0x1303
    }

    /// SHA-256.
    fn hash(&self) -> Hash {
        Hash::Sha256
    }

    /// 32 bytes.
    fn key_len(&self) -> usize {
        32
    }

    /// Seals under the nonce given: the backend's packet key, its IV the nonce and the packet number
    /// zero.
    fn seal(&self, key: &[u8], nonce: &[u8; 12], aad: &[u8], payload: &mut [u8]) -> Result<[u8; 16], CryptoError> {
        let packets = chacha().packet_key(aead_key(key)?, rustls::crypto::cipher::Iv::new(*nonce));
        let tag = packets.encrypt_in_place(0, aad, payload).map_err(|error| CryptoError::new(error.to_string()))?;
        self.sealed.fetch_add(1, Ordering::SeqCst);
        tag.as_ref().try_into().map_err(|_| CryptoError::new("a tag of 16 bytes"))
    }

    /// Opens under the nonce given, as [`ByHandChaCha::seal`] seals.
    fn open(&self, key: &[u8], nonce: &[u8; 12], aad: &[u8], payload: &mut [u8], tag: &[u8; 16]) -> Result<(), CryptoError> {
        let packets = chacha().packet_key(aead_key(key)?, rustls::crypto::cipher::Iv::new(*nonce));
        let mut whole = [&payload[..], &tag[..]].concat();
        let plain = packets.decrypt_in_place(0, aad, &mut whole).map_err(|error| CryptoError::new(error.to_string()))?;
        payload.copy_from_slice(plain);
        Ok(())
    }

    /// The backend's mask, read off a short header whose first byte says four packet-number bytes: the
    /// low five bits of the first byte's mask, and the four bytes of the packet number's.
    fn header_mask(&self, key: &[u8], sample: &[u8; 16]) -> Result<[u8; 5], CryptoError> {
        let headers = chacha().header_protection_key(aead_key(key)?);
        let (mut first, mut number) = (0x03u8, [0u8; 4]);
        headers.encrypt_in_place(sample, &mut first, &mut number).map_err(|error| CryptoError::new(error.to_string()))?;
        Ok([first ^ 0x03, number[0], number[1], number[2], number[3]])
    }
}

/// The numbers of a provider's groups, in order.
fn group_numbers(provider: &CryptoProvider) -> Vec<u16> {
    provider.kx_groups.iter().map(|group| u16::from(group.name())).collect()
}

/// The numbers of a provider's suites, in order.
fn suite_numbers(provider: &CryptoProvider) -> Vec<u16> {
    provider.cipher_suites.iter().map(|suite| u16::from(suite.suite())).collect()
}

/// FR-002 (constitution, Principle III): between peers, by default, X25519MLKEM768 then X25519 and
/// ChaCha20-Poly1305 then AES-256-GCM — AES-128-GCM in no default —, Ed25519 alone checked.
#[test]
fn the_peers_provider_offers_the_default_in_order() {
    let random: SharedRandom = counting();
    let provider = provider(&random, DEFAULT_GROUP, &Profile::peers());
    assert_eq!(group_numbers(&provider), vec![0x11EC, 0x001D]);
    assert_eq!(suite_numbers(&provider), vec![0x1303, 0x1302]);
    assert_eq!(provider.signature_verification_algorithms.supported_schemes(), vec![SignatureScheme::ED25519]);
}

/// FR-034: toward the transport's servers, by default, the backend's standard lists less
/// AES-128-GCM, post-quantum first, and every signature scheme the Web PKI uses.
#[test]
fn the_servers_provider_speaks_their_standard() {
    let random: SharedRandom = counting();
    let provider = servers_provider(&random, DEFAULT_GROUP, &Profile::servers());
    assert_eq!(group_numbers(&provider), vec![0x11EC, 0x001D, 0x0017, 0x0018]);
    assert_eq!(suite_numbers(&provider), vec![0x1303, 0x1302]);
    let schemes = provider.signature_verification_algorithms.supported_schemes();
    for scheme in [SignatureScheme::ECDSA_NISTP256_SHA256, SignatureScheme::ECDSA_NISTP384_SHA384, SignatureScheme::RSA_PSS_SHA256, SignatureScheme::ED25519] {
        assert!(schemes.contains(&scheme), "{scheme:?}");
    }
}

/// FR-031: every built-in key exchange and suite, in the order given, cygnus's hybrid under the number
/// given; each named by its word.
#[test]
fn every_built_in_is_offered_in_the_order_given() {
    let random: SharedRandom = counting();
    let exchanges: Vec<KeyExchange> = KEY_EXCHANGES.iter().rev().map(|(_, kx)| kx.clone()).collect();
    let suites: Vec<CipherSuite> = CIPHER_SUITES.iter().rev().map(|(_, suite)| suite.clone()).collect();
    let provider = provider(&random, 0xFE42, &Profile { key_exchanges: exchanges.clone(), cipher_suites: suites.clone() });
    assert_eq!(group_numbers(&provider), vec![0xFE42, 0x0018, 0x0017, 0x001D, 0x0202, 0x0201, 0x11EB, 0x11EC]);
    assert_eq!(suite_numbers(&provider), vec![0x1301, 0x1302, 0x1303]);
    for kx in exchanges {
        assert_eq!(KeyExchange::from_word(kx.word().unwrap()), Some(kx));
    }
    for suite in suites {
        assert_eq!(CipherSuite::from_word(suite.word().unwrap()), Some(suite));
    }
    assert_eq!(KeyExchange::from_word("x448"), None);
}

/// FR-032, FR-033: an application's own key exchange and suite are offered under their numbers, each
/// made once however many providers name it.
#[test]
fn an_applications_own_is_offered_and_kept_once() {
    let random: SharedRandom = counting();
    let kx = KeyExchange::Custom(Arc::new(ByHandX25519::default()));
    let suite = CipherSuite::Custom(Arc::new(ByHandChaCha::default()));
    assert_eq!(kx.word(), None);
    let profile = Profile { key_exchanges: vec![kx], cipher_suites: vec![suite] };
    let first = provider(&random, DEFAULT_GROUP, &profile);
    let second = provider(&random, DEFAULT_GROUP, &profile);
    assert_eq!(group_numbers(&first), vec![0x001D]);
    assert_eq!(suite_numbers(&first), vec![0x1303]);
    assert!(std::ptr::addr_eq(first.kx_groups[0], second.kx_groups[0]));
}

/// FR-018: what TLS draws comes from the instance's generator.
#[test]
fn the_provider_draws_from_the_instances_generator() {
    let generator = counting();
    let random: SharedRandom = generator.clone();
    let provider = provider(&random, DEFAULT_GROUP, &Profile::peers());
    let mut buf = [0u8; 32];
    provider.secure_random.fill(&mut buf).unwrap();
    assert_eq!(generator.0.load(Ordering::SeqCst), 32);
}

/// FR-003: credentials must hold their chain's leaf key; a node whose key is an authority presents an
/// empty chain.
#[test]
fn credentials_must_hold_their_chains_key() {
    assert!(matches!(Credentials::new(chain("node-a"), identity("node-b")), Err(Error::Credentials { .. })));
    assert_eq!(credentials("node-a").public_key(), key("node-a"));
    assert!(Credentials::new(Chain::empty(), identity("root")).is_ok());
}

/// FR-003: debug formatting shows the identifier and never the key.
#[test]
fn debug_never_shows_the_key() {
    let text = format!("{:?}", credentials("node-a"));
    assert!(text.contains(&key("node-a").id().to_string()), "{text}");
    assert!(!text.contains("PRIVATE"));
}
