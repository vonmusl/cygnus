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

/// FR-002 (constitution, Principle III): by default, X25519MLKEM768 then X25519 and ChaCha20-Poly1305
/// then AES-256-GCM, then AES-128-GCM last, which QUIC's Initial packets take; Ed25519 alone checked.
#[test]
fn the_peers_provider_offers_the_default_in_order() {
    let random: SharedRandom = counting();
    let provider = provider(&random, DEFAULT_GROUP, &Profile::peers());
    assert_eq!(group_numbers(&provider), vec![0x11EC, 0x001D]);
    assert_eq!(suite_numbers(&provider), vec![0x1303, 0x1302, 0x1301]);
    assert_eq!(provider.signature_verification_algorithms.supported_schemes(), vec![SignatureScheme::ED25519]);
}

/// FR-034: the transport's servers' certificates are checked with every signature scheme the Web PKI
/// uses, where a peer's proof is Ed25519 alone.
#[test]
fn the_servers_are_checked_under_the_web_pki() {
    let schemes = web_pki_provider().signature_verification_algorithms.supported_schemes();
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
    assert!(text.contains(&key("node-a").to_string()), "{text}");
    assert!(!text.contains("PRIVATE"));
}

/// The certificate of the throwaway relay `name` (`scripts/chain.sh cert`), as DER.
pub(crate) fn relay_certificate(name: &str) -> rustls::pki_types::CertificateDer<'static> {
    use rustls::pki_types::pem::PemObject;
    rustls::pki_types::CertificateDer::from_pem_file(chains_dir().join(format!("{name}.crt.pem"))).expect("a certificate")
}

/// The TLS configuration a stock relay server of the tests serves the throwaway relay `name`'s
/// certificate with: ring's provider, as iroh's relay server is built with, so that it has no ML-KEM
/// and a peer agrees X25519 with it (spec 004, FR-034).
pub(crate) fn relay_server_config(name: &str) -> rustls::ServerConfig {
    use rustls::pki_types::pem::PemObject;
    let key = rustls::pki_types::PrivateKeyDer::from_pem_file(chains_dir().join(format!("{name}.key.pem"))).expect("a key");
    rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_no_client_auth()
        .with_single_cert(vec![relay_certificate(name)], key)
        .expect("the relay's certificate and key")
}

/// What a relay check is told of the relays a node knows: fixed. It writes down every refusal.
struct Fixed(crate::relay::known::Pinned, std::sync::Mutex<Vec<&'static str>>);

impl relay::Pins for Fixed {
    /// The same for every host.
    fn pinned(&self, _: &crate::relay::Host) -> crate::relay::known::Pinned {
        self.0.clone()
    }

    /// Written down.
    fn refused(&self, _: &crate::relay::Host, why: &'static str) {
        self.1.lock().unwrap().push(why);
    }
}

/// A Web PKI verifier for the tests: it refuses every certificate, and says it was asked.
#[derive(Debug)]
struct Refusing(AtomicUsize);

impl rustls::client::danger::ServerCertVerifier for Refusing {
    /// Refused, counted.
    fn verify_server_cert(&self, _: &rustls::pki_types::CertificateDer<'_>, _: &[rustls::pki_types::CertificateDer<'_>], _: &rustls::pki_types::ServerName<'_>, _: &[u8], _: rustls::pki_types::UnixTime) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err(rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer))
    }

    /// Never reached.
    fn verify_tls12_signature(&self, _: &[u8], _: &rustls::pki_types::CertificateDer<'_>, _: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("not reached".into()))
    }

    /// Never reached.
    fn verify_tls13_signature(&self, _: &[u8], _: &rustls::pki_types::CertificateDer<'_>, _: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("not reached".into()))
    }

    /// None.
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        Vec::new()
    }
}

/// Spec 013 FR-001, spec 004 FR-034: a relay's certificate passes when its key is one pinned for the
/// host — whatever its name says —, fails when it is another key or no relay is known there, and goes
/// to the Web PKI only where a relay is declared under it.
#[test]
fn a_relay_is_checked_by_its_key() {
    use rustls::client::danger::ServerCertVerifier;
    use rustls::pki_types::{ServerName, UnixTime};
    let check = |keys: Vec<PublicKey>, web_pki: bool| {
        let refusing = Arc::new(Refusing(AtomicUsize::new(0)));
        let pins = Arc::new(Fixed(crate::relay::known::Pinned { keys, web_pki }, std::sync::Mutex::new(Vec::new())));
        (relay::verifier(Arc::clone(&pins) as Arc<dyn relay::Pins>, Arc::clone(&refusing) as Arc<dyn ServerCertVerifier>, web_pki_provider()), refusing, pins)
    };
    let certificate = relay_certificate("relay");
    let name = ServerName::try_from("elsewhere.example").expect("a name");
    let verify = |verifier: &Arc<dyn ServerCertVerifier>| verifier.verify_server_cert(&certificate, &[], &name, &[], UnixTime::now());
    let (pinned, asked, told) = check(vec![key("relay-b"), key("relay")], false);
    assert!(verify(&pinned).is_ok(), "its key is pinned, and its name is not read");
    assert!(told.1.lock().unwrap().is_empty());
    let (other, _, told) = check(vec![key("relay-b")], false);
    assert!(verify(&other).is_err(), "another key");
    assert_eq!(*told.1.lock().unwrap(), ["its key is none of those declared there"]);
    let (unknown, _, told) = check(Vec::new(), false);
    assert!(verify(&unknown).is_err(), "no relay known at the host");
    assert_eq!(*told.1.lock().unwrap(), ["no relay is declared or announced there"]);
    let (stock, refused, told) = check(Vec::new(), true);
    assert!(verify(&stock).is_err() && refused.0.load(Ordering::SeqCst) == 1, "the Web PKI decides where a relay is declared under it");
    assert_eq!(*told.1.lock().unwrap(), ["it is not valid under the Web PKI"]);
    assert_eq!(asked.0.load(Ordering::SeqCst), 0, "a pinned key never asks the Web PKI");
    assert!(pinned.supported_verify_schemes().contains(&SignatureScheme::ED25519));
}
