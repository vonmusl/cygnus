//! The tests of the backend (spec 004, FR-045; SC-008): the profile and the lists `new` takes or
//! refuses; ML-KEM-768 against OpenSSL 3.5's on the same seeds and bytes — an implementation that shares
//! no code with RustCrypto —; X25519 against RFC 7748's; X25519MLKEM768's layout, its refusals, and the
//! same shares from the same drawn bytes; the hybrid and X25519 agreed with AWS-LC's (`cygnus-aws-lc`)
//! from either end; the key schedules against RFC 5869's answers and OpenSSL's; the suites against RFC
//! 9001's Appendix A and against AWS-LC's.

use std::sync::Mutex;
use std::vec;
use std::vec::Vec;

use cygnus_core::backend::{check, Hash, KeySchedule, Refused, NONCE_LEN, SAMPLE_LEN};
use sha2::{Digest, Sha256};

use super::*;

/// The bytes of a hexadecimal text.
fn hex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap()).collect()
}

/// The SHA-256 of `bytes`, in hexadecimal.
fn sha256(bytes: &[u8]) -> std::string::String {
    Sha256::digest(bytes).iter().map(|byte| std::format!("{byte:02x}")).collect()
}

/// A generator that hands out the bytes of its script, in order, and fails once they run out — so that
/// what an exchange draws, and in which order, is the test's to say.
struct Script(Mutex<(Vec<u8>, usize)>);

impl Script {
    /// A script of `parts`, one after the other.
    fn of(parts: &[&[u8]]) -> Script {
        Script(Mutex::new((parts.concat(), 0)))
    }

    /// Whether every byte of the script was drawn.
    fn spent(&self) -> bool {
        let script = self.0.lock().unwrap();
        script.1 == script.0.len()
    }
}

impl Random for Script {
    /// The script's next bytes.
    fn fill(&self, dest: &mut [u8]) -> Result<(), RandomError> {
        let mut script = self.0.lock().unwrap();
        let (bytes, at) = &mut *script;
        let Some(next) = bytes.get(*at..*at + dest.len()) else {
            return Err(RandomError::Failed { length: dest.len(), reason: "the script ran out".into() });
        };
        dest.copy_from_slice(next);
        *at += dest.len();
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

/// The operating system's generator, through AWS-LC's: fresh bytes for the tests that need them.
fn fresh() -> &'static dyn Random {
    &cygnus_aws_lc::Generator
}

/// The TLS numbers of a backend's key exchanges and suites, in order.
fn numbers<R: Random + 'static>(backend: &RustCrypto<R>) -> (Vec<u16>, Vec<u16>) {
    (backend.key_exchanges().iter().map(|one| one.group()).collect(), backend.cipher_suites().iter().map(|one| one.suite()).collect())
}

/// FR-045: the profile is the constitution's, in its order, a backend `cygnus-core` takes, with no Web
/// PKI check; its generator is the application's.
#[test]
fn the_profile_is_the_constitutions() {
    let profile = RustCrypto::recommended(Script::of(&[&[7; 4]]));
    assert_eq!(numbers(&profile), (vec![0x11ec, 0x001d], vec![0x1303, 0x1302, 0x1301]));
    assert_eq!(check(&profile), Ok(()));
    assert!(profile.web_pki().is_empty(), "no Web PKI check");
    let mut drawn = [0u8; 4];
    profile.fill(&mut drawn).unwrap();
    assert_eq!(drawn, [7; 4], "the backend's bytes are the application's generator's");
    assert!(profile.random().spent());
}

/// FR-045: an application's lists are kept in its order, each piece the one object of the process.
#[test]
fn lists_of_ones_own_are_kept_in_their_order() {
    let own = RustCrypto::new(Failing, &[Exchange::X25519, Exchange::X25519MlKem768], &[Suite::Aes128Gcm, Suite::ChaCha20Poly1305]).expect("a backend");
    assert_eq!(numbers(&own), (vec![0x001d, 0x11ec], vec![0x1301, 0x1303]));
    assert!(std::ptr::addr_eq(own.key_exchanges()[0], Exchange::X25519.get()));
    assert!(std::ptr::addr_eq(own.cipher_suites()[1], Suite::ChaCha20Poly1305.get()));
}

/// FR-045: a list that is empty, names a piece twice, or leaves out AES-128-GCM is refused, by
/// `cygnus-core`'s own judgement, naming why.
#[test]
fn a_list_is_refused_naming_why() {
    let refused = |exchanges: &[Exchange], suites: &[Suite]| RustCrypto::new(Failing, exchanges, suites).expect_err("refused");
    assert_eq!(refused(&[], &[Suite::Aes128Gcm]), Refused::NoKeyExchange);
    assert_eq!(refused(&[Exchange::X25519], &[]), Refused::NoCipherSuite);
    assert_eq!(refused(&[Exchange::X25519, Exchange::X25519], &[Suite::Aes128Gcm]), Refused::Twice { what: "key exchanges", number: 0x001d });
    assert_eq!(refused(&[Exchange::X25519MlKem768], &[Suite::ChaCha20Poly1305, Suite::Aes256Gcm]), Refused::NoInitial);
}

/// RFC 7748 §6.1's private and public keys, Alice's then Bob's, and their shared secret.
const ALICE: (&str, &str) = ("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
const BOB: (&str, &str) = ("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb", "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
const SHARED: &str = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";

/// FR-032, FR-045: X25519's private key is the bytes drawn from the generator handed — RFC 7748 §6.1's
/// keys give its public keys and its shared secret, from either end —; a peer's key of small order or
/// of the wrong length is refused; a failing generator fails the exchange.
#[test]
fn x25519_is_rfc_7748s_from_the_generator_handed() {
    let x25519 = Exchange::X25519.get();
    let alice = x25519.start(&Script::of(&[&hex(ALICE.0)])).unwrap();
    assert_eq!(alice.share(), hex(ALICE.1));
    assert_eq!(&alice.complete(&hex(BOB.1)).unwrap()[..], &hex(SHARED)[..]);
    let (share, secret) = x25519.respond(&hex(ALICE.1), &Script::of(&[&hex(BOB.0)])).unwrap();
    assert_eq!((share, &secret[..]), (hex(BOB.1), &hex(SHARED)[..]));
    assert!(x25519.respond(&[0u8; 32], fresh()).is_err(), "a peer key of small order");
    assert!(x25519.respond(&[9u8; 31], fresh()).is_err(), "a peer key of 31 bytes");
    assert!(x25519.start(&Failing).err().is_some_and(|error| error.reason().contains("the generator failed")));
}

/// One of OpenSSL's ML-KEM-768 answers: the seed, the encapsulation's bytes, the SHA-256 of the
/// encapsulation key and of the ciphertext, and the secret.
type Answer = ([u8; 64], [u8; 32], &'static str, &'static str, &'static str);

/// OpenSSL 3.5.10's ML-KEM-768 on two seeds (d ‖ z) and encapsulation bytes (m): the SHA-256 of the
/// encapsulation key and of the ciphertext, and the secret — `openssl genpkey -algorithm ML-KEM-768
/// -pkeyopt hexseed:…`, then `openssl pkeyutl -encap -pkeyopt hexikme:…`.
const OPENSSL: [Answer; 2] = [
    (
        {
            let mut seed = [0u8; 64];
            let mut at = 0;
            while at < 64 {
                seed[at] = at as u8;
                at += 1;
            }
            seed
        },
        {
            let mut message = [0u8; 32];
            let mut at = 0;
            while at < 32 {
                message[at] = 64 + at as u8;
                at += 1;
            }
            message
        },
        "0b7934c83125c788995e2ba6bd761e33046b3e40571be53e023309a29f398cc9",
        "dbf4e9aa48b078ad46ec1c9c47bda8c2d2fec9d0e7a21bd48d2238a2abedb856",
        "9cddd089ffe70e3996e76f7c8d06746df34d07e8657bc0fcf2bb0e1c3084aea1",
    ),
    (
        {
            let mut seed = [0x5au8; 64];
            let mut at = 0;
            while at < 32 {
                seed[at] = 0xa5;
                at += 1;
            }
            seed
        },
        [0x3c; 32],
        "414e6f6776ce23b244a59acfc490afc23f68aaf618c3ceb7396dc314fe573ca2",
        "04f4f320ce727ac9bb39bc5dace5150989c611a423fe37b17e5b070db19fe247",
        "475c564f3770ea6f5407c00d61c53ef98331ee1286ac5dd0eff3706f602b96a0",
    ),
];

/// FR-045, SC-008: X25519MLKEM768 from the generator handed, laid out as TLS-MLKEM fixes it — the
/// dialing end's share OpenSSL's ML-KEM-768 encapsulation key for the seed drawn, then X25519's public
/// key for the key drawn; the accepting end's share OpenSSL's ciphertext for the bytes drawn, then its
/// X25519 public key; the secret OpenSSL's ML-KEM secret, then RFC 7748's —, every scripted byte drawn,
/// and both ends reaching the one secret.
#[test]
fn x25519mlkem768_is_openssls_ml_kem_and_rfc_7748s_x25519() {
    let hybrid = Exchange::X25519MlKem768.get();
    for (seed, message, key, ciphertext, secret) in OPENSSL {
        let dialing_script = Script::of(&[&seed, &hex(ALICE.0)]);
        let dialing = hybrid.start(&dialing_script).unwrap();
        assert!(dialing_script.spent(), "the dialing end drew other bytes than its seed and its X25519 key");
        let share = dialing.share().to_vec();
        assert_eq!(share.len(), CLIENT_SHARE);
        assert_eq!((sha256(&share[..1184]), &share[1184..]), (std::string::String::from(key), &hex(ALICE.1)[..]), "the dialing end's share");
        let accepting_script = Script::of(&[&message, &hex(BOB.0)]);
        let (answer, agreed) = hybrid.respond(&share, &accepting_script).unwrap();
        assert!(accepting_script.spent(), "the accepting end drew other bytes than its encapsulation's and its X25519 key");
        assert_eq!(answer.len(), SERVER_SHARE);
        assert_eq!((sha256(&answer[..1088]), &answer[1088..]), (std::string::String::from(ciphertext), &hex(BOB.1)[..]), "the accepting end's share");
        assert_eq!(&agreed[..], &[hex(secret), hex(SHARED)].concat()[..], "the secret: ML-KEM's, then X25519's");
        assert_eq!(&dialing.complete(&answer).unwrap()[..], &agreed[..], "the dialing end's secret");
    }
}

/// FR-032, SC-008: the same drawn bytes give the same shares and the same secret; other bytes, others.
#[test]
fn the_same_bytes_give_the_same_shares() {
    let hybrid = Exchange::X25519MlKem768.get();
    let script = || Script::of(&[&[1u8; 64], &[2u8; 32], &[3u8; 32], &[4u8; 32]]);
    let (one, two) = (script(), script());
    let (first, second) = (hybrid.start(&one).unwrap(), hybrid.start(&two).unwrap());
    assert_eq!(first.share(), second.share());
    let (answer_one, secret_one) = hybrid.respond(first.share(), &one).unwrap();
    let (answer_two, secret_two) = hybrid.respond(first.share(), &two).unwrap();
    assert_eq!((answer_one.clone(), &secret_one[..]), (answer_two, &secret_two[..]));
    let other = hybrid.start(fresh()).unwrap();
    assert_ne!(first.share(), other.share());
    assert_eq!(&first.complete(&answer_one).unwrap()[..], &secret_one[..]);
}

/// Whether `result` is the hybrid's refusal of a peer's share.
fn refused<T>(result: Result<T, cygnus_core::backend::CryptoError>) -> bool {
    result.err().is_some_and(|error| error.reason().contains("is not one of X25519MLKEM768"))
}

/// FR-045: the hybrid refuses a dialing end's share of any other length, an encapsulation key FIPS
/// 203's check refuses — a coefficient of q or more —, an X25519 key of small order, and an accepting
/// end's share of any other length; a damaged ciphertext gives another secret, not an error.
#[test]
fn the_hybrid_refuses_what_is_not_a_share() {
    let hybrid = Exchange::X25519MlKem768.get();
    for length in [0, 32, CLIENT_SHARE - 1, CLIENT_SHARE + 1, SERVER_SHARE] {
        assert!(refused(hybrid.respond(&vec![1u8; length], fresh())), "a dialing share of {length} bytes");
    }
    let dialing = hybrid.start(fresh()).unwrap();
    let mut beyond = dialing.share().to_vec();
    beyond[..3].copy_from_slice(&[0xff; 3]);
    assert!(refused(hybrid.respond(&beyond, fresh())), "an encapsulation key with a coefficient of 4095");
    let mut small = dialing.share().to_vec();
    small[1184..].fill(0);
    assert!(refused(hybrid.respond(&small, fresh())), "an X25519 key of small order");
    let (answer, secret) = hybrid.respond(dialing.share(), fresh()).unwrap();
    for length in [0, SERVER_SHARE - 1, SERVER_SHARE + 1, CLIENT_SHARE] {
        let again = hybrid.start(fresh()).unwrap();
        assert!(refused(again.complete(&vec![1u8; length])), "an accepting share of {length} bytes");
    }
    let mut damaged = answer.clone();
    damaged[17] ^= 0x10;
    let other = dialing.complete(&damaged).unwrap();
    assert_ne!(&other[..], &secret[..], "a damaged ciphertext gave the same secret");
}

/// FR-032 (User Story 7, edge case): a generator that fails fails the hybrid's exchange on either end,
/// and nothing is invented.
#[test]
fn a_failing_generator_fails_the_exchange() {
    let hybrid = Exchange::X25519MlKem768.get();
    assert!(hybrid.start(&Failing).err().is_some_and(|error| error.reason().contains("the generator failed")));
    let share = hybrid.start(fresh()).unwrap().share().to_vec();
    assert!(hybrid.respond(&share, &Failing).err().is_some_and(|error| error.reason().contains("the generator failed")));
    let short = Script::of(&[&[1u8; 64]]);
    assert!(hybrid.start(&short).is_err(), "an exchange started with half its secrets");
}

/// SC-008: each key exchange agrees with AWS-LC's — rustls's X25519MLKEM768 and AWS-LC's X25519, an
/// implementation that shares no code with RustCrypto —, whichever end starts.
#[test]
fn the_exchanges_agree_with_aws_lcs() {
    for (ours, theirs) in [(Exchange::X25519MlKem768.get(), cygnus_aws_lc::Exchange::X25519MlKem768.get()), (Exchange::X25519.get(), cygnus_aws_lc::Exchange::X25519.get())] {
        let dialing = ours.start(fresh()).unwrap();
        let (answer, their_secret) = theirs.respond(dialing.share(), fresh()).unwrap();
        assert_eq!(&dialing.complete(&answer).unwrap()[..], &their_secret[..], "{ours:?} dialing");
        let dialing = theirs.start(fresh()).unwrap();
        let (answer, our_secret) = ours.respond(dialing.share(), fresh()).unwrap();
        assert_eq!(&dialing.complete(&answer).unwrap()[..], &our_secret[..], "{ours:?} answering");
    }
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
        assert!(one.aead(&vec![7u8; key_len + 1]).is_err() && one.header_protection(&vec![7u8; key_len - 1]).is_err(), "{piece:?} took a key of another length");
    }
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

/// SC-008: each suite seals what AWS-LC's opens and opens what AWS-LC's seals, refuses what is damaged,
/// and masks a header as AWS-LC's does.
#[test]
fn the_suites_agree_with_aws_lcs() {
    for (ours, theirs) in [(Suite::ChaCha20Poly1305, cygnus_aws_lc::Suite::ChaCha20Poly1305), (Suite::Aes256Gcm, cygnus_aws_lc::Suite::Aes256Gcm), (Suite::Aes128Gcm, cygnus_aws_lc::Suite::Aes128Gcm)] {
        let (ours, theirs) = (ours.get(), theirs.get());
        let key: Vec<u8> = (0..ours.key_len()).map(|at| at as u8 ^ 0x5c).collect();
        let (our_aead, their_aead) = (ours.aead(&key).unwrap(), theirs.aead(&key).unwrap());
        let nonce = [3u8; NONCE_LEN];
        for length in [0, 1, 63, 64, 65, 1200] {
            let plain: Vec<u8> = (0..length).map(|at| (at * 7) as u8).collect();
            let mut body = plain.clone();
            let tag = our_aead.seal(&nonce, b"header", &mut body).unwrap();
            let mut theirs_body = plain.clone();
            assert_eq!(their_aead.seal(&nonce, b"header", &mut theirs_body).unwrap(), tag, "{ours:?}, {length} bytes");
            assert_eq!(theirs_body, body, "{ours:?}, {length} bytes");
            their_aead.open(&nonce, b"header", &mut theirs_body, &tag).unwrap();
            assert_eq!(theirs_body, plain);
            our_aead.open(&nonce, b"header", &mut body, &tag).unwrap();
            assert_eq!(body, plain);
            if length > 0 {
                let mut sealed = plain.clone();
                let tag = their_aead.seal(&nonce, b"header", &mut sealed).unwrap();
                sealed[length - 1] ^= 1;
                assert!(our_aead.open(&nonce, b"header", &mut sealed, &tag).is_err(), "{ours:?}: a damaged packet opened");
            }
        }
        let sample = [0x9du8; SAMPLE_LEN];
        assert_eq!(ours.header_protection(&key).unwrap().mask(&sample).unwrap(), theirs.header_protection(&key).unwrap().mask(&sample).unwrap(), "{ours:?}'s mask");
    }
}
