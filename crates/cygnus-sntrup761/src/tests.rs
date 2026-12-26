//! The key exchange, share by share, and the pinned sntrup761 crate against NTRU Prime's own known
//! answers (spec 004, FR-002; AD-01, AD-02).

use std::sync::Arc;

use rustls::crypto::aws_lc_rs::kx_group::X25519;
use rustls::crypto::SupportedKxGroup;
use rustls::{NamedGroup, PeerMisbehaved};
use sntrup761::rand::rand_core::{Infallible, TryCryptoRng, TryRng};
use sntrup761::{CIPHERTEXT_SIZE, Ciphertext, DecapsulationKey, EncapsulationKey, PUBLIC_KEY_SIZE};

use super::*;
use crate::random::{Random, RandomError};
use crate::tls::tests::counting;

/// The first three vectors of NTRU Prime's known-answer test for sntrup761 —
/// `ntruprime-20201007/KAT/kem/sntrup761/kat_kem.rsp`.
const KAT: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/sntrup761/kat_kem.rsp"));

/// The bytes the KAT's generator handed out for each of those vectors: the keypair's, then the
/// encapsulation's, each as a little-endian u32 length and its bytes.
const DRAWS: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/sntrup761/kat-draws.bin"));

/// The hybrid of the tests, under the default number, drawing from the operating system.
fn hybrid() -> Hybrid {
    Hybrid::new(DEFAULT_GROUP, counting())
}

/// A generator that gives the same bytes every time: two exchanges drawing from it draw the same keys.
struct Fixed;

impl Random for Fixed {
    /// Fills with 0x42.
    fn fill(&self, dest: &mut [u8]) -> Result<(), RandomError> {
        dest.fill(0x42);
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

/// Both ends of one exchange reach one 64-byte secret, over shares of the sizes the wire carries.
#[test]
fn both_ends_reach_one_secret() {
    let hybrid = hybrid();
    let client = hybrid.start().unwrap();
    assert_eq!(client.pub_key().len(), CLIENT_SHARE);
    assert_eq!(client.group(), NamedGroup::Unknown(DEFAULT_GROUP));
    let server = hybrid.start_and_complete(client.pub_key()).unwrap();
    assert_eq!(server.pub_key.len(), SERVER_SHARE);
    assert_eq!(server.group, NamedGroup::Unknown(DEFAULT_GROUP));
    let secret = client.complete(&server.pub_key).unwrap();
    assert_eq!(secret.secret_bytes().len(), 64);
    assert_eq!(secret.secret_bytes(), server.secret.secret_bytes());
}

/// The sizes the wire carries: 1190 bytes from the client, 1071 from the server.
#[test]
fn the_shares_have_their_sizes() {
    assert_eq!(CLIENT_SHARE, 1190);
    assert_eq!(SERVER_SHARE, 1071);
}

/// Two exchanges never share a key or a secret: each draws its own.
#[test]
fn every_exchange_draws_fresh_keys() {
    let hybrid = hybrid();
    let (first, second) = (hybrid.start().unwrap(), hybrid.start().unwrap());
    assert_ne!(first.pub_key()[..PUBLIC_KEY_SIZE], second.pub_key()[..PUBLIC_KEY_SIZE]);
    assert_ne!(first.pub_key()[PUBLIC_KEY_SIZE..], second.pub_key()[PUBLIC_KEY_SIZE..]);
    let (one, two) = (hybrid.start_and_complete(first.pub_key()).unwrap(), hybrid.start_and_complete(first.pub_key()).unwrap());
    assert_ne!(one.pub_key, two.pub_key);
    assert_ne!(one.secret.secret_bytes(), two.secret.secret_bytes());
}

/// Every key of an exchange comes from the instance's generator: with one that gives the same bytes
/// every time, two exchanges draw the very same keys — which no other source would.
#[test]
fn the_exchange_draws_its_keys_from_the_instances_generator() {
    let fixed = Hybrid::new(DEFAULT_GROUP, Arc::new(Fixed));
    let (first, second) = (fixed.start().unwrap(), fixed.start().unwrap());
    assert_eq!(first.pub_key(), second.pub_key());
    let (one, two) = (fixed.start_and_complete(first.pub_key()).unwrap(), fixed.start_and_complete(first.pub_key()).unwrap());
    assert_eq!(one.pub_key, two.pub_key);
}

/// A generator that fails fails the exchange, and nothing is invented (001 FR-002).
#[test]
fn a_failing_generator_fails_the_exchange() {
    let failing = Hybrid::new(DEFAULT_GROUP, Arc::new(Failing));
    assert_eq!(failing.start().err(), Some(TlsError::FailedToGetRandomBytes));
    let share = hybrid().start().unwrap().pub_key().to_vec();
    assert_eq!(failing.start_and_complete(&share).err(), Some(TlsError::FailedToGetRandomBytes));
}

/// The secret is the sntrup761 secret, then the X25519 one: the server's answer to a share built here
/// from keys this test holds, taken apart and completed with those keys.
#[test]
fn the_secret_is_the_sntrup761_secret_then_the_x25519_one() {
    let (public, secret) = sntrup761::generate_key_from_seed([7; 32]);
    let classic = X25519.start().unwrap();
    let share = [public.as_ref(), classic.pub_key()].concat();
    let server = hybrid().start_and_complete(&share).unwrap();
    let (ciphertext, classic_peer) = server.pub_key.split_at(CIPHERTEXT_SIZE);
    let quantum = secret.decapsulate(&Ciphertext::try_from(ciphertext).unwrap());
    let classic = classic.complete(classic_peer).unwrap();
    let expected = [quantum.as_ref(), classic.secret_bytes()].concat();
    assert_eq!(server.secret.secret_bytes(), &expected[..]);
}

/// A ciphertext damaged on the way gives the client another secret, not an error — sntrup761's
/// implicit rejection — so the handshake fails when the two ends' keys disagree.
#[test]
fn a_damaged_ciphertext_gives_another_secret() {
    let hybrid = hybrid();
    for bit in [0, 7, 8 * 517 + 3, 8 * (CIPHERTEXT_SIZE - 1) + 7] {
        let client = hybrid.start().unwrap();
        let server = hybrid.start_and_complete(client.pub_key()).unwrap();
        let mut damaged = server.pub_key.clone();
        damaged[bit / 8] ^= 1 << (bit % 8);
        let secret = client.complete(&damaged).unwrap();
        assert_ne!(secret.secret_bytes(), server.secret.secret_bytes(), "bit {bit}");
    }
}

/// A share one byte short, one byte long or empty is refused on either side, as a peer's fault.
#[test]
fn a_share_of_the_wrong_length_is_refused() {
    let hybrid = hybrid();
    let refused = TlsError::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);
    let client = hybrid.start().unwrap();
    for len in [0, CLIENT_SHARE - 1, CLIENT_SHARE + 1, SERVER_SHARE] {
        assert_eq!(hybrid.start_and_complete(&vec![1u8; len]).err(), Some(refused.clone()), "client share of {len}");
    }
    let server = hybrid.start_and_complete(client.pub_key()).unwrap();
    for len in [0, SERVER_SHARE - 1, SERVER_SHARE + 1, CLIENT_SHARE] {
        let client = hybrid.start().unwrap();
        let share = [&server.pub_key[..], &[0u8; CLIENT_SHARE]].concat();
        assert_eq!(client.complete(&share[..len]).err(), Some(refused.clone()), "server share of {len}");
    }
}

/// On x86_64 these tests run sntrup761's AVX2 code, as a shipped build does: built without it
/// (`tests/native.sh`) they would hold the portable code, which ships nowhere, so they do not build.
#[cfg(target_arch = "x86_64")]
const _: () = assert!(cfg!(target_feature = "avx2"), "built without AVX2: sntrup761 would run its portable code here");

/// Hands out given bytes in order, whatever the size of each draw, and counts what is left.
struct Replay<'a>(&'a [u8]);

impl TryRng for Replay<'_> {
    type Error = Infallible;

    /// Four bytes, little-endian.
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    /// Eight bytes, little-endian.
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    /// The next bytes, in order.
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        let (drawn, rest) = self.0.split_at(dst.len());
        dst.copy_from_slice(drawn);
        self.0 = rest;
        Ok(())
    }
}

impl TryCryptoRng for Replay<'_> {}

/// The bytes of a hexadecimal text.
fn hex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

/// One field of the KAT text, as bytes.
fn field(vector: &str, name: &str) -> Vec<u8> {
    hex(vector.lines().find_map(|line| line.strip_prefix(name)?.strip_prefix(" = ")).unwrap())
}

/// The next length-prefixed run of `bytes`, and what follows it.
fn run(bytes: &[u8]) -> (&[u8], &[u8]) {
    let (len, rest) = bytes.split_at(4);
    rest.split_at(u32::from_le_bytes(len.try_into().unwrap()) as usize)
}

/// The pinned crate, fed the bytes NTRU Prime's generator handed out, makes the KAT's keys, ciphertexts
/// and secrets, drawing every byte and no more; and decapsulates the KAT's ciphertexts.
#[test]
fn the_pinned_crate_gives_ntru_primes_known_answers() {
    let vectors: Vec<&str> = KAT.split("\n\n").filter(|part| part.contains("count = ")).collect();
    assert_eq!(vectors.len(), 3);
    let mut draws = DRAWS;
    for vector in vectors {
        let (keypair, rest) = run(draws);
        let (encapsulation, rest) = run(rest);
        draws = rest;
        let (pk, sk, ct, ss) = (field(vector, "pk"), field(vector, "sk"), field(vector, "ct"), field(vector, "ss"));

        let mut replay = Replay(keypair);
        let (public, secret) = sntrup761::generate_key(&mut replay);
        assert!(replay.0.is_empty(), "the keypair left bytes undrawn");
        assert_eq!(public.as_ref(), &pk[..]);
        assert_eq!(secret.as_ref(), &sk[..]);

        let mut replay = Replay(encapsulation);
        let (ciphertext, shared) = EncapsulationKey::try_from(&pk[..]).unwrap().encapsulate(&mut replay);
        assert!(replay.0.is_empty(), "the encapsulation left bytes undrawn");
        assert_eq!(ciphertext.as_ref(), &ct[..]);
        assert_eq!(shared.as_ref(), &ss[..]);

        let opened = DecapsulationKey::try_from(&sk[..]).unwrap().decapsulate(&Ciphertext::try_from(&ct[..]).unwrap());
        assert_eq!(opened.as_ref(), &ss[..]);
    }
    assert!(draws.is_empty());
}

/// 32 bytes from their hexadecimal text.
fn bytes32(text: &str) -> [u8; 32] {
    hex(text).try_into().unwrap()
}

/// cygnus's X25519 is RFC 7748's: the test vector of §6.1 gives both public keys and the secret both
/// ends reach.
#[test]
fn x25519_gives_rfc_7748s_answers() {
    let alice = bytes32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    let bob = bytes32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    let alice_public = bytes32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    let bob_public = bytes32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    let shared = bytes32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    assert_eq!(x25519_public(&alice), alice_public);
    assert_eq!(x25519_public(&bob), bob_public);
    assert_eq!(*x25519_secret(&alice, &bob_public).unwrap(), shared);
    assert_eq!(*x25519_secret(&bob, &alice_public).unwrap(), shared);
}

/// A peer's X25519 key of small order — u = 0, u = 1 — gives the secret of all zeros: refused on
/// either side as the peer's fault.
#[test]
fn an_x25519_key_of_small_order_is_refused() {
    let hybrid = hybrid();
    let refused = TlsError::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);
    let mut one = [0u8; 32];
    one[0] = 1;
    for small in [[0u8; 32], one] {
        let client = hybrid.start().unwrap();
        let share = [&client.pub_key()[..PUBLIC_KEY_SIZE], &small[..]].concat();
        assert_eq!(hybrid.start_and_complete(&share).err(), Some(refused.clone()));
        let server = hybrid.start_and_complete(client.pub_key()).unwrap();
        let answer = [&server.pub_key[..CIPHERTEXT_SIZE], &small[..]].concat();
        assert_eq!(client.complete(&answer).err(), Some(refused.clone()));
    }
}
