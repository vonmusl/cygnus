//! The tests of the backend (spec 004, FR-043): the profile and the lists `new` takes or refuses; the
//! key schedules against RFC 5869's known answers and, for SHA-384, which RFC 5869 gives none of,
//! OpenSSL 3's HKDF on the same inputs — an implementation that shares no code with AWS-LC, whose same
//! commands give RFC 5869's answers for SHA-256 —; the suites against RFC 9001's Appendix A; the
//! generator; X25519 from the generator handed, against RFC 7748's; and a Web PKI check against a
//! signature AWS-LC makes.

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};

use super::*;

/// The bytes of a hexadecimal text.
fn hex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap()).collect()
}

/// The TLS numbers of a backend's key exchanges and suites, in order.
fn numbers(backend: &AwsLc) -> (Vec<u16>, Vec<u16>) {
    (backend.key_exchanges().iter().map(|one| one.group()).collect(), backend.cipher_suites().iter().map(|one| one.suite()).collect())
}

/// FR-043: the profile is the constitution's, in its order, and a backend `cygnus-core` takes; one for
/// the process, with AWS-LC's Web PKI checks.
#[test]
fn the_profile_is_the_constitutions() {
    let profile = AwsLc::recommended();
    assert_eq!(numbers(profile), (vec![0x11ec, 0x001d], vec![0x1303, 0x1302, 0x1301]));
    assert_eq!(check(profile), Ok(()));
    assert!(std::ptr::eq(profile, AwsLc::recommended()), "one profile for the process");
    assert!(!profile.web_pki().is_empty(), "AWS-LC's Web PKI checks");
    assert!(std::ptr::eq(profile.web_pki(), web_pki()), "one table for the process");
}

/// FR-043: an application's lists are kept in its order, each piece the one object of the process.
#[test]
fn lists_of_ones_own_are_kept_in_their_order() {
    let own = AwsLc::new(&[Exchange::X25519, Exchange::X25519MlKem768], &[Suite::Aes128Gcm, Suite::ChaCha20Poly1305]).expect("a backend");
    assert_eq!(numbers(&own), (vec![0x001d, 0x11ec], vec![0x1301, 0x1303]));
    assert_eq!(check(&own), Ok(()));
    assert!(std::ptr::addr_eq(own.key_exchanges()[0], Exchange::X25519.get()));
    assert!(std::ptr::addr_eq(own.cipher_suites()[1], Suite::ChaCha20Poly1305.get()));
}

/// FR-043: a list that is empty, names a piece twice, or leaves out AES-128-GCM is refused, by
/// `cygnus-core`'s own judgement, naming why.
#[test]
fn a_list_is_refused_naming_why() {
    let refused = |exchanges: &[Exchange], suites: &[Suite]| AwsLc::new(exchanges, suites).expect_err("refused");
    assert_eq!(refused(&[], &[Suite::Aes128Gcm]), Refused::NoKeyExchange);
    assert_eq!(refused(&[Exchange::X25519], &[]), Refused::NoCipherSuite);
    assert_eq!(refused(&[Exchange::X25519, Exchange::X25519], &[Suite::Aes128Gcm]), Refused::Twice { what: "key exchanges", number: 0x001d });
    assert_eq!(refused(&[Exchange::X25519], &[Suite::Aes256Gcm, Suite::Aes128Gcm, Suite::Aes256Gcm]), Refused::Twice { what: "cipher suites", number: 0x1302 });
    let initial = refused(&[Exchange::X25519MlKem768], &[Suite::ChaCha20Poly1305, Suite::Aes256Gcm]);
    assert_eq!(initial, Refused::NoInitial);
    assert!(initial.to_string().contains("TLS_AES_128_GCM_SHA256"), "{initial}");
}

/// Each suite is the one its number names: its key length, its hash and RFC 9001 §6.6's limits.
#[test]
fn each_suite_is_what_its_number_names() {
    for (piece, number, key_len, hash, limits) in [
        (Suite::ChaCha20Poly1305, 0x1303, 32, Hash::Sha256, (u64::MAX, 1 << 36)),
        (Suite::Aes256Gcm, 0x1302, 32, Hash::Sha384, (1 << 23, 1 << 52)),
        (Suite::Aes128Gcm, 0x1301, 16, Hash::Sha256, (1 << 23, 1 << 52)),
    ] {
        let one = piece.get();
        assert_eq!((one.suite(), one.key_len(), one.key_schedule().hash()), (number, key_len, hash), "{piece:?}");
        assert_eq!((one.confidentiality_limit(), one.integrity_limit()), limits, "{piece:?}");
    }
    assert_eq!((Exchange::X25519MlKem768.get().group(), Exchange::X25519.get().group()), (0x11ec, 0x001d));
}

/// The HKDF of `schedule` on RFC 5869's inputs `ikm`, `salt` and `info`: its PRK and its OKM of
/// `length` bytes.
fn hkdf(schedule: &dyn KeySchedule, ikm: &[u8], salt: &[u8], info: &[u8], length: usize) -> (Vec<u8>, Vec<u8>) {
    let mut prk = vec![0u8; schedule.hash().output_len()];
    schedule.extract(salt, ikm, &mut prk);
    let mut okm = vec![0u8; length];
    schedule.expand(&prk, &[info], &mut okm);
    (prk, okm)
}

/// The key schedules give RFC 5869's answers for SHA-256 (A.1, A.3: a salt and none), and OpenSSL 3's
/// for SHA-384 on the same inputs; HKDF's info is read in parts, one after the other.
#[test]
fn the_key_schedules_give_the_known_answers() {
    let ikm = [0x0bu8; 22];
    let (salt, info) = (hex("000102030405060708090a0b0c"), hex("f0f1f2f3f4f5f6f7f8f9"));
    let sha256 = Suite::Aes128Gcm.get().key_schedule();
    assert_eq!(hkdf(sha256, &ikm, &salt, &info, 42), (hex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"), hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")), "RFC 5869 A.1");
    assert_eq!(hkdf(sha256, &ikm, &[], &[], 42), (hex("19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04"), hex("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8")), "RFC 5869 A.3");
    let sha384 = Suite::Aes256Gcm.get().key_schedule();
    assert_eq!(hkdf(sha384, &ikm, &salt, &info, 42), (hex("704b39990779ce1dc548052c7dc39f303570dd13fb39f7acc564680bef80e8dec70ee9a7e1f3e293ef68eceb072a5ade"), hex("9b5097a86038b805309076a44b3a9f38063e25b516dcbf369f394cfab43685f748b6457763e4f0204fc5")), "OpenSSL, A.1's inputs");
    assert_eq!(hkdf(sha384, &ikm, &[], &[], 42), (hex("10e40cf072a4c5626e43dd22c1cf727d4bb140975c9ad0cbc8e45b40068f8f0ba57cdb598af9dfa6963a96899af047e5"), hex("c8c96e710f89b0d7990bca68bcdec8cf854062e54c73a7abc743fade9b242daacc1cea5670415b52849c")), "OpenSSL, A.3's inputs");
    let prk = hkdf(sha256, &ikm, &salt, &info, 42).0;
    let mut parted = [0u8; 42];
    sha256.expand(&prk, &[&info[..3], &info[3..]], &mut parted);
    assert_eq!(parted.to_vec(), hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"), "info in parts");
}

/// The digests are SHA-256's and SHA-384's — "abc", FIPS 180's first example —, and a fork runs on
/// apart from where it was taken.
#[test]
fn the_digests_are_the_hashes_they_name() {
    for (schedule, digest) in [
        (Suite::ChaCha20Poly1305.get().key_schedule(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        (Suite::Aes256Gcm.get().key_schedule(), "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"),
    ] {
        let mut running = schedule.start();
        running.update(b"ab");
        let mut fork = running.fork();
        running.update(b"c");
        fork.update(b"c");
        let (mut one, mut other) = (vec![0u8; schedule.hash().output_len()], vec![0u8; schedule.hash().output_len()]);
        running.finish(&mut one);
        fork.finish(&mut other);
        assert_eq!((one, other), (hex(digest), hex(digest)), "{schedule:?}");
    }
}

/// HKDF-Expand of `secret` over one of RFC 9001 A.1's whole HkdfLabels, into `length` bytes.
fn expand(schedule: &dyn KeySchedule, secret: &[u8], label: &str, length: usize) -> Vec<u8> {
    let mut out = vec![0u8; length];
    schedule.expand(secret, &[&hex(label)], &mut out);
    out
}

/// The nonce of packet `number` under `iv` (RFC 9001 §5.3).
fn nonce(iv: &[u8], number: u64) -> [u8; NONCE_LEN] {
    let mut nonce: [u8; NONCE_LEN] = iv.try_into().unwrap();
    for (at, byte) in number.to_be_bytes().iter().enumerate() {
        nonce[NONCE_LEN - 8 + at] ^= byte;
    }
    nonce
}

/// `TLS_AES_128_GCM_SHA256` protects QUIC's Initial packets as RFC 9001's Appendix A says: the initial
/// secret, each side's secret, key, IV and header-protection key (A.1), the client's and the server's
/// masks (A.2, A.3), and the server's Initial sealed to the RFC's very bytes, opened back, and refused
/// once damaged (A.3).
#[test]
fn the_initial_packets_are_protected_as_rfc_9001_says() {
    let aes = Suite::Aes128Gcm.get();
    let schedule = aes.key_schedule();
    let mut initial = [0u8; 32];
    schedule.extract(&hex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"), &hex("8394c8f03e515708"), &mut initial);
    assert_eq!(initial.to_vec(), hex("7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44"), "A.1, initial_secret");
    let (key, iv, hp) = ("00100e746c7331332071756963206b657900", "000c0d746c733133207175696320697600", "00100d746c733133207175696320687000");
    let client = expand(schedule, &initial, "00200f746c73313320636c69656e7420696e00", 32);
    assert_eq!(client, hex("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"), "A.1, client_initial_secret");
    assert_eq!(expand(schedule, &client, key, 16), hex("1f369613dd76d5467730efcbe3b1a22d"), "A.1, the client's key");
    assert_eq!(expand(schedule, &client, iv, 12), hex("fa044b2f42a3fd3b46fb255c"), "A.1, the client's IV");
    assert_eq!(expand(schedule, &client, hp, 16), hex("9f50449e04a0e810283a1e9933adedd2"), "A.1, the client's hp");
    let server = expand(schedule, &initial, "00200f746c7331332073657276657220696e00", 32);
    assert_eq!(server, hex("3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b"), "A.1, server_initial_secret");
    let (server_key, server_iv, server_hp) = (expand(schedule, &server, key, 16), expand(schedule, &server, iv, 12), expand(schedule, &server, hp, 16));
    assert_eq!((server_key.clone(), server_iv.clone(), server_hp.clone()), (hex("cf3a5331653c364c88f0f379b6067e37"), hex("0ac1493ca1905853b0bba03e"), hex("c206b8d9b9f0f37644430b490eeaa314")), "A.1, the server's key, IV and hp");
    let mask = |key: &[u8], sample: &str| aes.header_protection(key).unwrap().mask(&hex(sample).try_into().unwrap()).unwrap().to_vec();
    assert_eq!(mask(&hex("9f50449e04a0e810283a1e9933adedd2"), "d1b1c98dd7689fb8ec11d242b123dc9b"), hex("437b9aec36"), "A.2, the client's mask");
    assert_eq!(mask(&server_hp, "2cd0991cd25b0aac406a5816b6394100"), hex("2ec0d8356a"), "A.3, the server's mask");
    let header = hex("c1000000010008f067a5502a4262b50040750001");
    let payload = hex("02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf73988cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c940d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00020304");
    let sealed = hex("5a482cd0991cd25b0aac406a5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc42158407dd074ee");
    let aead = aes.aead(&server_key).unwrap();
    let mut body = payload.clone();
    let tag = aead.seal(&nonce(&server_iv, 1), &header, &mut body).unwrap();
    assert_eq!([body.clone(), tag.to_vec()].concat(), sealed, "A.3, the server's Initial sealed");
    aead.open(&nonce(&server_iv, 1), &header, &mut body, &tag).unwrap();
    assert_eq!(body, payload, "A.3, opened back");
    let mut damaged = sealed[..payload.len()].to_vec();
    damaged[0] ^= 1;
    assert!(aead.open(&nonce(&server_iv, 1), &header, &mut damaged, &tag).is_err(), "a damaged packet opened");
}

/// `TLS_CHACHA20_POLY1305_SHA256` protects a short-header packet as RFC 9001's A.5 says: the key, IV
/// and header-protection key from the secret, the packet sealed, its mask.
#[test]
fn chacha20_poly1305_protects_as_rfc_9001_says() {
    let chacha = Suite::ChaCha20Poly1305.get();
    let schedule = chacha.key_schedule();
    let secret = hex("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b");
    let key = expand(schedule, &secret, "00200e746c7331332071756963206b657900", 32);
    assert_eq!(key, hex("c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8"), "A.5, key");
    let iv = expand(schedule, &secret, "000c0d746c733133207175696320697600", 12);
    assert_eq!(iv, hex("e0459b3474bdd0e44a41c144"), "A.5, iv");
    let hp = expand(schedule, &secret, "00200d746c733133207175696320687000", 32);
    assert_eq!(hp, hex("25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4"), "A.5, hp");
    assert_eq!(nonce(&iv, 654_360_564).to_vec(), hex("e0459b3474bdd0e46d417eb0"), "A.5, nonce");
    let mut body = vec![0x01u8];
    let tag = chacha.aead(&key).unwrap().seal(&nonce(&iv, 654_360_564), &hex("4200bff4"), &mut body).unwrap();
    assert_eq!([body, tag.to_vec()].concat(), hex("655e5cd55c41f69080575d7999c25a5bfb"), "A.5, the payload sealed");
    let mask = chacha.header_protection(&hp).unwrap().mask(&hex("5e5cd55c41f69080575d7999c25a5bfb").try_into().unwrap()).unwrap();
    assert_eq!(mask.to_vec(), hex("aefefe7d03"), "A.5, mask");
}

/// `TLS_AES_256_GCM_SHA384` seals and opens under a key of 32 bytes, refuses a damaged packet, and
/// refuses a key of AES-128's length.
#[test]
fn aes_256_gcm_seals_and_opens() {
    let aes = Suite::Aes256Gcm.get();
    let aead = aes.aead(&[7u8; 32]).unwrap();
    let mut body = b"a packet".to_vec();
    let tag = aead.seal(&[9u8; NONCE_LEN], b"a header", &mut body).unwrap();
    assert_ne!(body, b"a packet");
    let mut damaged = body.clone();
    damaged[0] ^= 1;
    assert!(aead.open(&[9u8; NONCE_LEN], b"a header", &mut damaged, &tag).is_err());
    aead.open(&[9u8; NONCE_LEN], b"a header", &mut body, &tag).unwrap();
    assert_eq!(body, b"a packet");
    assert!(aes.aead(&[7u8; 16]).is_err(), "a key of 16 bytes");
    assert_eq!(aes.header_protection(&[7u8; 32]).unwrap().mask(&[5u8; SAMPLE_LEN]).unwrap().len(), 5);
}

/// A generator that gives the bytes it holds, then fails: an X25519 private key handed to the exchange.
struct Given([u8; 32]);

impl Random for Given {
    /// The bytes held, for a draw of 32; any other draw fails.
    fn fill(&self, dest: &mut [u8]) -> Result<(), RandomError> {
        if dest.len() != 32 {
            return Err(RandomError::Failed { length: dest.len(), reason: "the test's generator gives 32 bytes".into() });
        }
        dest.copy_from_slice(&self.0);
        Ok(())
    }
}

/// A generator that always fails.
struct Failing;

impl Random for Failing {
    /// Always fails.
    fn fill(&self, dest: &mut [u8]) -> Result<(), RandomError> {
        Err(RandomError::Failed { length: dest.len(), reason: "the test's generator always fails".into() })
    }
}

/// `text`, 32 bytes of hexadecimal.
fn key32(text: &str) -> [u8; 32] {
    hex(text).try_into().unwrap()
}

/// RFC 7748 §6.1's private and public keys, Alice's then Bob's, and their shared secret.
const ALICE: (&str, &str) = ("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
const BOB: (&str, &str) = ("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb", "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
const SHARED: &str = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";

/// FR-032, FR-043: X25519's private key is the generator handed's bytes — RFC 7748 §6.1's keys give its
/// public keys and its shared secret, from either end —, a key of small order is refused, and a failing
/// generator fails the exchange.
#[test]
fn x25519_draws_its_key_from_the_generator_handed() {
    let x25519 = Exchange::X25519.get();
    let alice = x25519.start(&Given(key32(ALICE.0))).unwrap();
    assert_eq!(alice.share(), hex(ALICE.1));
    assert_eq!(&alice.complete(&hex(BOB.1)).unwrap()[..], &hex(SHARED)[..]);
    let (share, secret) = x25519.respond(&hex(ALICE.1), &Given(key32(BOB.0))).unwrap();
    assert_eq!((share, &secret[..]), (hex(BOB.1), &hex(SHARED)[..]));
    assert!(x25519.respond(&[0u8; 32], &Generator).is_err(), "a peer key of small order");
    assert!(x25519.respond(&[9u8; 31], &Generator).is_err(), "a peer key of 31 bytes");
    let error = x25519.start(&Failing).err().expect("an exchange on a failing generator");
    assert!(error.reason().contains("the generator failed"), "{error}");
}

/// AD-12: X25519MLKEM768's secrets are AWS-LC's own — two exchanges handed a generator that gives the
/// same bytes each time still draw different shares.
#[test]
fn x25519mlkem768_draws_from_aws_lc() {
    let hybrid = Exchange::X25519MlKem768.get();
    let (one, two) = (hybrid.start(&Given([7; 32])).unwrap(), hybrid.start(&Given([7; 32])).unwrap());
    assert_eq!(one.share().len(), 1184 + 32);
    assert_ne!(one.share(), two.share());
}

/// The generator fills what it is asked, and two draws differ; the backend's and the piece's are the
/// same generator.
#[test]
fn the_generator_draws() {
    let (mut one, mut other) = ([0u8; 32], [0u8; 32]);
    AwsLc::recommended().fill(&mut one).unwrap();
    Generator.fill(&mut other).unwrap();
    assert_ne!(one, [0u8; 32]);
    assert_ne!(one, other);
}

/// A Web PKI check verifies a signature AWS-LC makes, and refuses it damaged; the checks name the
/// schemes a relay's certificate is signed with.
#[test]
fn a_web_pki_check_verifies() {
    let schemes: Vec<Option<u16>> = web_pki().iter().map(|check| check.scheme()).collect();
    for scheme in [0x0807, 0x0403, 0x0804] {
        assert!(schemes.contains(&Some(scheme)), "scheme {scheme:#06x} among {schemes:?}");
    }
    let ed25519 = web_pki().iter().find(|check| check.scheme() == Some(0x0807)).expect("Ed25519");
    let pair = Ed25519KeyPair::generate().unwrap();
    let signature = pair.sign(b"a certificate");
    ed25519.verify(pair.public_key().as_ref(), b"a certificate", signature.as_ref()).expect("verified");
    let mut damaged = signature.as_ref().to_vec();
    damaged[0] ^= 1;
    assert!(ed25519.verify(pair.public_key().as_ref(), b"a certificate", &damaged).is_err());
    assert!(web_pki().iter().all(|check| !check.public_key_algorithm().is_empty() && !check.signature_algorithm().is_empty()));
}
