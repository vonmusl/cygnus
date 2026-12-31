//! The tests of TLS: the provider made of the application's backend, its adapters checked against
//! RFC 9001's vectors and against an implementation they share no code with — rustls's own over AWS-LC
//! —, the checks of the transport's servers, and the credentials, with the throwaway keys and chains
//! `scripts/chain.sh testset` makes. Real handshakes, over the transport, are in `crate::transport`'s
//! socket suite.

use std::sync::atomic::{AtomicUsize, Ordering};

use rustls::crypto::cipher::{AeadKey, InboundOpaqueMessage, Iv, OutboundChunks, OutboundPlainMessage};
use rustls::crypto::tls13::OkmBlock;
use rustls::quic::{Keys, Version};
use rustls::{ContentType, ProtocolVersion, Tls13CipherSuite};

use super::*;
use crate::chain::tests::{chain, chains_dir, key};
use crate::test_backend::{backend, exchange, suite, CountedExchange, Tests};

/// The identity key of the throwaway node `name`.
pub(crate) fn identity(name: &str) -> IdentityKey {
    let text = std::fs::read_to_string(chains_dir().join(format!("{name}.key.pem"))).unwrap();
    IdentityKey::from_pkcs8_pem(&text).unwrap()
}

/// The credentials of the throwaway node `name`: its chain and its key.
pub(crate) fn credentials(name: &str) -> Credentials {
    Credentials::new(chain(name), identity(name)).unwrap()
}

/// The numbers of a provider's groups, in order.
fn group_numbers(provider: &CryptoProvider) -> Vec<u16> {
    provider.kx_groups.iter().map(|group| u16::from(group.name())).collect()
}

/// The numbers of a provider's suites, in order.
fn suite_numbers(provider: &CryptoProvider) -> Vec<u16> {
    provider.cipher_suites.iter().map(|suite| u16::from(suite.suite())).collect()
}

/// FR-032, FR-033, FR-037: the provider offers the backend's key exchanges and suites, each in the
/// backend's order — whatever it is —, and checks a peer's signature with Ed25519 alone, the
/// identity's.
#[test]
fn the_provider_offers_the_backends_lists_in_its_order() {
    let default = provider(backend());
    assert_eq!(group_numbers(&default), vec![0x11EC, 0x001D]);
    assert_eq!(suite_numbers(&default), vec![0x1303, 0x1302, 0x1301]);
    assert_eq!(default.signature_verification_algorithms.supported_schemes(), vec![SignatureScheme::ED25519]);
    let other = provider(Tests::chosen(&["secp256r1", "x25519"], &["aes-128-gcm", "aes-256-gcm"]));
    assert_eq!(group_numbers(&other), vec![0x0017, 0x001D]);
    assert_eq!(suite_numbers(&other), vec![0x1301, 0x1302]);
}

/// FR-032, FR-041: each object of a backend is made the TLS library's once, recognized by its own
/// pointer — two backends that hold the same suite share it, and another object under the same number
/// is one of its own —; a key exchange is made a group once per generator it is handed, so two
/// backends that hold the same exchange each hand it their own; each backend's generator is its own
/// source; and no provider is set for the whole process.
#[test]
fn each_object_is_made_once_and_known_by_its_pointer() {
    let counted = CountedExchange::of("x25519");
    let one = Tests::of(vec![counted], vec![suite("aes-128-gcm")], Vec::new());
    let two = Tests::of(vec![counted, exchange("x25519mlkem768")], vec![suite("aes-128-gcm")], Vec::new());
    let three = Tests::of(vec![CountedExchange::of("x25519")], vec![suite("aes-128-gcm")], Vec::new());
    let (first, second, third) = (provider(one), provider(two), provider(three));
    assert!(std::ptr::addr_eq(first.kx_groups[0], provider(one).kx_groups[0]), "one object with one generator, one group");
    assert!(!std::ptr::addr_eq(first.kx_groups[0], second.kx_groups[0]), "one object with two generators, one group");
    assert!(!std::ptr::addr_eq(first.kx_groups[0], third.kx_groups[0]), "another object under the same number");
    drop(first.kx_groups[0].start().unwrap());
    assert!(counted.handed(one), "the exchange was not handed its backend's generator");
    drop(second.kx_groups[0].start().unwrap());
    assert!(counted.handed(two), "the exchange was handed another backend's generator");
    let common = |provider: &CryptoProvider| match provider.cipher_suites[0] {
        SupportedCipherSuite::Tls13(suite) => suite as *const Tls13CipherSuite,
        SupportedCipherSuite::Tls12(_) => unreachable!("cygnus speaks TLS 1.3 alone"),
    };
    assert_eq!(common(&first), common(&second), "one suite, made once");
    assert!(!std::ptr::addr_eq(first.secure_random, second.secure_random), "each backend draws from its own generator");
    assert!(std::ptr::addr_eq(first.secure_random, provider(one).secure_random));
    assert!(CryptoProvider::get_default().is_none(), "a provider set for the whole process");
}

/// FR-018: what TLS draws comes from the backend's generator.
#[test]
fn the_provider_draws_from_the_backends_generator() {
    let chosen = Tests::chosen(&["x25519"], &["aes-128-gcm"]);
    let mut buf = [0u8; 32];
    provider(chosen).secure_random.fill(&mut buf).unwrap();
    assert_eq!(chosen.drawn(), 32);
}

/// A key exchange that draws its secret from the generator it is handed and gives it as its share —
/// whose generator its secrets come from, told by the bytes.
#[derive(Debug)]
struct Drawing;

/// A [`Drawing`] exchange started: the bytes drawn.
struct Drawn([u8; 32]);

impl crate::backend::PendingExchange for Drawn {
    /// The bytes drawn.
    fn share(&self) -> &[u8] {
        &self.0
    }

    /// The bytes drawn, again.
    fn complete(self: Box<Self>, _: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>, crate::backend::CryptoError> {
        Ok(zeroize::Zeroizing::new(self.0.to_vec()))
    }
}

impl crate::backend::KeyExchange for Drawing {
    /// X25519's number.
    fn group(&self) -> u16 {
        0x001D
    }

    /// 32 bytes drawn from `random`.
    fn start(&self, random: &dyn Random) -> Result<Box<dyn crate::backend::PendingExchange>, crate::backend::CryptoError> {
        let mut drawn = [0u8; 32];
        random.fill(&mut drawn).map_err(|error| crate::backend::CryptoError::new(format!("the generator failed: {error}")))?;
        Ok(Box::new(Drawn(drawn)))
    }
}

/// The one [`Drawing`] exchange.
static DRAWING: Drawing = Drawing;

/// FR-032: the group the TLS library starts hands the exchange the backend's generator, on either
/// end — what the exchange draws is drawn from the backend, and from nothing else.
#[test]
fn the_exchange_draws_from_the_backends_generator() {
    let chosen = Tests::of(vec![&DRAWING], vec![suite("aes-128-gcm")], Vec::new());
    let group = provider(chosen).kx_groups[0];
    let before = chosen.drawn();
    let started = group.start().unwrap();
    assert_eq!(chosen.drawn() - before, 32, "the dialing end's secret was not drawn from the backend");
    assert_ne!(started.pub_key(), [0u8; 32]);
    let completed = group.start_and_complete(&[7u8; 32]).unwrap();
    assert_eq!(chosen.drawn() - before, 64, "the accepting end's secret was not drawn from the backend");
    assert_eq!(completed.pub_key.len(), 32);
}

/// A backend whose generator always fails, with the tests' lists.
struct Exhausted;

impl Random for Exhausted {
    /// Always fails.
    fn fill(&self, dest: &mut [u8]) -> Result<(), crate::random::RandomError> {
        Err(crate::random::RandomError::Failed { length: dest.len(), reason: "the test's generator always fails".into() })
    }
}

impl Backend for Exhausted {
    /// The tests' key exchanges.
    fn key_exchanges(&self) -> &[&'static dyn crate::backend::KeyExchange] {
        backend().key_exchanges()
    }

    /// The tests' cipher suites.
    fn cipher_suites(&self) -> &[&'static dyn crate::backend::CipherSuite] {
        backend().cipher_suites()
    }
}

/// Spec 001 FR-002, FR-018: a generator that fails fails what TLS draws from it — no handshake
/// starts —, and nothing is drawn elsewhere or invented.
#[test]
fn a_failing_generator_fails_the_handshake() {
    static EXHAUSTED: Exhausted = Exhausted;
    let exhausted = provider(&EXHAUSTED);
    let mut buf = [0u8; 32];
    assert!(exhausted.secure_random.fill(&mut buf).is_err());
    assert_eq!(buf, [0u8; 32], "nothing invented");
    let config = rustls::ClientConfig::builder_with_provider(exhausted)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Refusing(AtomicUsize::new(0))))
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from("peer.invalid").unwrap();
    let error = rustls::ClientConnection::new(Arc::new(config), name).unwrap_err();
    assert_eq!(error, rustls::Error::FailedToGetRandomBytes);
}

/// A backend whose generator always fails, whose one key exchange draws from it.
struct ExhaustedDrawing;

/// [`ExhaustedDrawing`]'s one key exchange.
static DRAWING_ONLY: [&dyn crate::backend::KeyExchange; 1] = [&DRAWING];

impl Random for ExhaustedDrawing {
    /// Always fails.
    fn fill(&self, dest: &mut [u8]) -> Result<(), crate::random::RandomError> {
        Err(crate::random::RandomError::Failed { length: dest.len(), reason: "the test's generator always fails".into() })
    }
}

impl Backend for ExhaustedDrawing {
    /// The exchange that draws.
    fn key_exchanges(&self) -> &[&'static dyn crate::backend::KeyExchange] {
        &DRAWING_ONLY
    }

    /// The tests' cipher suites.
    fn cipher_suites(&self) -> &[&'static dyn crate::backend::CipherSuite] {
        backend().cipher_suites()
    }
}

/// FR-032 (User Story 7, edge case): a generator that fails when a key exchange draws from it fails the
/// exchange, on either end — no share is sent, and nothing is drawn elsewhere.
#[test]
fn a_failing_generator_fails_the_key_exchange() {
    static EXHAUSTED: ExhaustedDrawing = ExhaustedDrawing;
    let group = provider(&EXHAUSTED).kx_groups[0];
    let error = group.start().err().expect("an exchange started on a failing generator");
    assert!(error.to_string().contains("the generator failed"), "{error}");
    assert!(group.start_and_complete(&[7u8; 32]).is_err(), "a share answered on a failing generator");
}

/// FR-034, FR-040: the transport's servers are checked with the backend's own Web PKI algorithms —
/// every scheme the Web PKI uses, here AWS-LC's —, a handshake's Ed25519 by the identity's own, and,
/// with a backend that gives none, with no Web PKI at all.
#[test]
fn the_servers_are_checked_by_the_backends_algorithms() {
    let checks = web_pki(backend());
    let algorithms = checks.web_pki.expect("the tests' backend gives Web PKI checks");
    let schemes = algorithms.supported_schemes();
    for scheme in [SignatureScheme::ECDSA_NISTP256_SHA256, SignatureScheme::ECDSA_NISTP384_SHA384, SignatureScheme::RSA_PSS_SHA256, SignatureScheme::ED25519] {
        assert!(schemes.contains(&scheme), "{scheme:?}");
    }
    let handshakes = checks.handshakes.supported_schemes();
    assert_eq!(handshakes[0], SignatureScheme::ED25519);
    assert!(handshakes.contains(&SignatureScheme::ECDSA_NISTP256_SHA256));
    assert!(std::ptr::addr_eq(checks.handshakes.mapping[0].1[0], &ED25519 as &dyn SignatureVerificationAlgorithm), "Ed25519 is the identity's");
    assert!(std::ptr::addr_eq(web_pki(backend()).handshakes.all, checks.handshakes.all), "one list, made once");
    let bare = web_pki(Tests::of(vec![exchange("x25519")], vec![suite("aes-128-gcm")], Vec::new()));
    assert!(bare.web_pki.is_none());
    assert_eq!(bare.handshakes.supported_schemes(), vec![SignatureScheme::ED25519]);
}

/// The backend's suite of `word`, as the TLS library takes it.
fn adapted(word: &str) -> &'static Tls13CipherSuite {
    match adapt::suite(suite(word)) {
        SupportedCipherSuite::Tls13(suite) => suite,
        SupportedCipherSuite::Tls12(_) => unreachable!("cygnus speaks TLS 1.3 alone"),
    }
}

/// rustls's own suite over AWS-LC of `word`: an implementation the adapters share no code with.
fn stock(word: &str) -> &'static Tls13CipherSuite {
    use rustls::crypto::aws_lc_rs::cipher_suite::{TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256};
    let suite = match word {
        "chacha20-poly1305" => TLS13_CHACHA20_POLY1305_SHA256,
        "aes-256-gcm" => TLS13_AES_256_GCM_SHA384,
        _ => TLS13_AES_128_GCM_SHA256,
    };
    suite.tls13().expect("a TLS 1.3 suite")
}

/// The bytes of a hexadecimal text.
fn hex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap()).collect()
}

/// The QUIC Initial keys of `suite` for the RFC's connection ID, on `side`.
fn initial(suite: &'static Tls13CipherSuite, side: rustls::Side) -> Keys {
    Keys::initial(Version::V1, suite, suite.quic.expect("a QUIC suite"), &hex("8394c8f03e515708"), side)
}

/// FR-002 (004 AD-05): the backend's AES-128-GCM protects QUIC's Initial packets as RFC 9001's
/// Appendix A says — its key schedule derives the RFC's keys, its mask hides the client's and the
/// server's headers exactly as there.
#[test]
fn the_initial_packets_are_protected_as_rfc_9001_says() {
    let aes = adapted("aes-128-gcm");
    let (client, server) = (initial(aes, rustls::Side::Client), initial(aes, rustls::Side::Server));
    let (mut first, mut number) = (0xc3u8, [0x00u8, 0x00, 0x00, 0x02]);
    client.local.header.encrypt_in_place(&hex("d1b1c98dd7689fb8ec11d242b123dc9b"), &mut first, &mut number).unwrap();
    assert_eq!((first, number), (0xc0, [0x7b, 0x9a, 0xec, 0x34]), "A.2, the client's Initial");
    let (mut first, mut number) = (0xc1u8, [0x00u8, 0x01]);
    server.local.header.encrypt_in_place(&hex("2cd0991cd25b0aac406a5816b6394100"), &mut first, &mut number).unwrap();
    assert_eq!((first, number), (0xcf, [0xc0, 0xd9]), "A.3, the server's Initial");
    let theirs = initial(stock("aes-128-gcm"), rustls::Side::Client);
    let header = hex("c300000001088394c8f03e5157080000449e00000002");
    let (mut ours_sealed, mut theirs_sealed) = (b"CRYPTO frame".to_vec(), b"CRYPTO frame".to_vec());
    let ours_tag = client.local.packet.encrypt_in_place(2, &header, &mut ours_sealed).unwrap();
    let theirs_tag = theirs.local.packet.encrypt_in_place(2, &header, &mut theirs_sealed).unwrap();
    assert_eq!((ours_sealed, ours_tag.as_ref()), (theirs_sealed, theirs_tag.as_ref()), "the RFC's key and IV");
}

/// FR-033: every suite of the backend seals and masks QUIC's packets as an implementation the
/// adapters share no code with does — on path 0 and on another path of a multipath connection, a long
/// header and a short one —, and opens what that one seals.
#[test]
fn packets_match_an_implementation_of_their_own() {
    for word in ["chacha20-poly1305", "aes-256-gcm", "aes-128-gcm"] {
        let (ours, theirs) = (initial(adapted(word), rustls::Side::Client), initial(stock(word), rustls::Side::Client));
        let header = b"a packet's header";
        for (path, number) in [(0u32, 0u64), (0, 1 << 40), (3, 7)] {
            let (mut ours_sealed, mut theirs_sealed) = (b"a payload".to_vec(), b"a payload".to_vec());
            let ours_tag = if path == 0 { ours.local.packet.encrypt_in_place(number, header, &mut ours_sealed) } else { ours.local.packet.encrypt_in_place_for_path(path, number, header, &mut ours_sealed) }.unwrap();
            let theirs_tag = if path == 0 { theirs.local.packet.encrypt_in_place(number, header, &mut theirs_sealed) } else { theirs.local.packet.encrypt_in_place_for_path(path, number, header, &mut theirs_sealed) }.unwrap();
            assert_eq!((&ours_sealed, ours_tag.as_ref()), (&theirs_sealed, theirs_tag.as_ref()), "{word}, path {path}, packet {number}");
            let open = |sealed: &mut Vec<u8>| if path == 0 { ours.local.packet.decrypt_in_place(number, header, sealed).map(<[u8]>::to_vec) } else { ours.local.packet.decrypt_in_place_for_path(path, number, header, sealed).map(<[u8]>::to_vec) };
            let sealed = [&theirs_sealed[..], theirs_tag.as_ref()].concat();
            assert_eq!(open(&mut sealed.clone()).unwrap(), b"a payload", "{word}, path {path}");
            let mut damaged = sealed;
            damaged[0] ^= 1;
            assert!(open(&mut damaged).is_err(), "{word}, path {path}: a damaged packet opened");
        }
        assert_eq!(ours.local.packet.tag_len(), 16);
        assert_eq!(ours.local.packet.confidentiality_limit(), theirs.local.packet.confidentiality_limit(), "{word}");
        assert_eq!(ours.local.packet.integrity_limit(), theirs.local.packet.integrity_limit(), "{word}");
        for first in [0xc3u8, 0x41] {
            let sample = [0x5au8; 16];
            let (mut ours_first, mut ours_number) = (first, [1u8, 2, 3, 4]);
            let (mut theirs_first, mut theirs_number) = (first, [1u8, 2, 3, 4]);
            ours.local.header.encrypt_in_place(&sample, &mut ours_first, &mut ours_number).unwrap();
            theirs.local.header.encrypt_in_place(&sample, &mut theirs_first, &mut theirs_number).unwrap();
            assert_eq!((ours_first, ours_number), (theirs_first, theirs_number), "{word}, first byte {first:#x}");
            ours.local.header.decrypt_in_place(&sample, &mut ours_first, &mut ours_number).unwrap();
            assert_eq!((ours_first, ours_number), (first, [1, 2, 3, 4]), "{word}, unmasked");
        }
    }
}

/// A record of `typ` holding `payload`.
fn record(typ: ContentType, payload: &[u8]) -> OutboundPlainMessage<'_> {
    OutboundPlainMessage { typ, version: ProtocolVersion::TLSv1_3, payload: OutboundChunks::Single(payload) }
}

/// FR-033: every suite of the backend seals TLS's records as an implementation the adapters share no
/// code with does — its content type inside, its header the associated data, its nonce the IV with the
/// sequence number —, opens what that one seals, and refuses one damaged.
#[test]
fn records_match_an_implementation_of_their_own() {
    for word in ["chacha20-poly1305", "aes-256-gcm"] {
        let (ours, theirs) = (adapted(word), stock(word));
        let (key, iv) = (|| AeadKey::from([7u8; 32]), || Iv::new([9u8; 12]));
        let sealed = ours.aead_alg.encrypter(key(), iv()).encrypt(record(ContentType::Handshake, b"a record"), 5).unwrap().encode();
        let expected = theirs.aead_alg.encrypter(key(), iv()).encrypt(record(ContentType::Handshake, b"a record"), 5).unwrap().encode();
        assert_eq!(sealed, expected, "{word}");
        let mut body = expected[5..].to_vec();
        let opened = ours.aead_alg.decrypter(key(), iv()).decrypt(InboundOpaqueMessage::new(ContentType::ApplicationData, ProtocolVersion::TLSv1_2, &mut body), 5).unwrap();
        assert_eq!((opened.typ, opened.payload), (ContentType::Handshake, &b"a record"[..]), "{word}");
        let mut damaged = expected[5..].to_vec();
        damaged[0] ^= 1;
        let refused = ours.aead_alg.decrypter(key(), iv()).decrypt(InboundOpaqueMessage::new(ContentType::ApplicationData, ProtocolVersion::TLSv1_2, &mut damaged), 5);
        assert!(matches!(refused, Err(rustls::Error::DecryptError)), "{word}");
    }
}

/// A key the backend refuses refuses every record and packet: nothing is sent unprotected. Here a
/// 32-byte key to AES-128-GCM, which takes 16.
#[test]
fn a_key_the_backend_refuses_seals_nothing() {
    let aes = adapted("aes-128-gcm");
    let refused = aes.aead_alg.encrypter(AeadKey::from([7u8; 32]), Iv::new([9u8; 12])).encrypt(record(ContentType::ApplicationData, b"plain"), 0);
    assert!(matches!(refused, Err(rustls::Error::EncryptError)));
    let packets = aes.quic.unwrap().packet_key(AeadKey::from([7u8; 32]), Iv::new([9u8; 12]));
    assert!(packets.encrypt_in_place(0, b"header", &mut b"plain".to_vec()).is_err());
    let headers = aes.quic.unwrap().header_protection_key(AeadKey::from([7u8; 32]));
    assert!(headers.encrypt_in_place(&[0u8; 16], &mut 0xc3, &mut [0u8; 4]).is_err());
}

/// FR-033: the backend's key schedule hashes, extracts, expands and signs as an implementation the
/// adapters share no code with does, and an HKDF output past 255 hashes is refused before the
/// backend is asked.
#[test]
fn the_key_schedule_matches_an_implementation_of_its_own() {
    for word in ["chacha20-poly1305", "aes-256-gcm"] {
        let (ours, theirs) = (adapted(word), stock(word));
        assert_eq!(ours.common.hash_provider.algorithm(), theirs.common.hash_provider.algorithm());
        assert_eq!(ours.common.hash_provider.hash(b"abc").as_ref(), theirs.common.hash_provider.hash(b"abc").as_ref(), "{word}");
        let (mut running, mut expected) = (ours.common.hash_provider.start(), theirs.common.hash_provider.start());
        running.update(b"a transcript");
        expected.update(b"a transcript");
        assert_eq!(running.fork_finish().as_ref(), expected.fork_finish().as_ref());
        running.update(b", on");
        expected.update(b", on");
        assert_eq!(running.finish().as_ref(), expected.finish().as_ref());
        for salt in [None, Some(&b"a salt"[..])] {
            let (ours_prk, theirs_prk) = (ours.hkdf_provider.extract_from_secret(salt, b"a secret"), theirs.hkdf_provider.extract_from_secret(salt, b"a secret"));
            assert_eq!(ours_prk.expand_block(&[b"info", b" parts"]).as_ref(), theirs_prk.expand_block(&[b"info", b" parts"]).as_ref(), "{word}, {salt:?}");
            let (zero, theirs_zero) = (ours.hkdf_provider.extract_from_zero_ikm(salt), theirs.hkdf_provider.extract_from_zero_ikm(salt));
            assert_eq!(zero.expand_block(&[b"info"]).as_ref(), theirs_zero.expand_block(&[b"info"]).as_ref(), "{word}, zeros");
            let (mut long, mut theirs_long) = (vec![0u8; 100], vec![0u8; 100]);
            ours_prk.expand_slice(&[b"long"], &mut long).unwrap();
            theirs_prk.expand_slice(&[b"long"], &mut theirs_long).unwrap();
            assert_eq!(long, theirs_long);
            let most = 255 * ours_prk.hash_len();
            assert!(ours_prk.expand_slice(&[b"most"], &mut vec![0u8; most]).is_ok());
            assert!(ours_prk.expand_slice(&[b"past"], &mut vec![0u8; most + 1]).is_err());
        }
        let block = OkmBlock::new(b"a key of the schedule");
        assert_eq!(ours.hkdf_provider.hmac_sign(&block, b"a message").as_ref(), theirs.hkdf_provider.hmac_sign(&block, b"a message").as_ref(), "{word}");
        assert_eq!(ours.hkdf_provider.expander_for_okm(&block).expand_block(&[b"x"]).as_ref(), theirs.hkdf_provider.expander_for_okm(&block).expand_block(&[b"x"]).as_ref());
    }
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

/// Spec 013 FR-001, spec 004 FR-034, FR-040: a relay's certificate passes when its key is one pinned for the
/// host — whatever its name says —, fails when it is another key or no relay is known there, and goes
/// to the Web PKI only where a relay is declared under it — and is refused there when the backend gives
/// no Web PKI check.
#[test]
fn a_relay_is_checked_by_its_key() {
    use rustls::client::danger::ServerCertVerifier;
    use rustls::pki_types::{ServerName, UnixTime};
    let check = |keys: Vec<PublicKey>, web_pki: bool| {
        let refusing = Arc::new(Refusing(AtomicUsize::new(0)));
        let pins = Arc::new(Fixed(crate::relay::known::Pinned { keys, web_pki }, std::sync::Mutex::new(Vec::new())));
        let verifier = relay::verifier(Arc::clone(&pins) as Arc<dyn relay::Pins>, Some(Arc::clone(&refusing) as Arc<dyn ServerCertVerifier>), super::web_pki(backend()).handshakes);
        (verifier, refusing, pins)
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
    let pins = Arc::new(Fixed(crate::relay::known::Pinned { keys: Vec::new(), web_pki: true }, std::sync::Mutex::new(Vec::new())));
    let bare = relay::verifier(Arc::clone(&pins) as Arc<dyn relay::Pins>, None, web_pki(Tests::of(vec![exchange("x25519")], vec![suite("aes-128-gcm")], Vec::new())).handshakes);
    assert!(verify(&bare).is_err(), "a backend with no Web PKI check checks no relay under it");
    assert_eq!(*pins.1.lock().unwrap(), ["the backend gives no Web PKI check"]);
}
