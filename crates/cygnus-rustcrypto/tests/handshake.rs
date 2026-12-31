//! The backend carries connections (spec 004, FR-045; User Story 7, scenario 6; SC-008): two endpoints
//! on the profile connect; an endpoint on the profile and one on `cygnus-aws-lc`'s agree
//! X25519MLKEM768 and ChaCha20-Poly1305, whichever dials — the hybrid's two layouts, RustCrypto's and
//! rustls's over AWS-LC, agreeing on the wire —; an endpoint on lists of its own — X25519, AES-256-GCM
//! — dials one that offers the whole profile, and they agree those. What a handshake agreed is told by
//! the pieces themselves, wrapped here to count what they complete and seal. Every random byte of the
//! crate's side comes from the application's generator, counted. With the throwaway keys and chains
//! `scripts/chain.sh testset` makes, which `tests/native.sh` names in `CYGNUS_TEST_CHAINS`.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use cygnus_aws_lc::AwsLc;
use cygnus_core::admission::GroupName;
use cygnus_core::backend::{Aead, Backend, CipherSuite, CryptoError, HeaderProtection, KeyExchange, KeySchedule, PendingExchange, NONCE_LEN, TAG_LEN};
use cygnus_core::chain::Chain;
use cygnus_core::config::Options;
use cygnus_core::identity::{IdentityKey, PublicKey};
use cygnus_core::lists::{Blacklist, Group, Lists, Whitelist};
use cygnus_core::order::Timeless;
use cygnus_core::random::{Random, RandomError};
use cygnus_core::tls::Credentials;
use cygnus_core::transport::Endpoint;
use cygnus_rustcrypto::{Exchange, RustCrypto, Suite};
use zeroize::Zeroizing;

/// The application's generator of the tests: the operating system's, through AWS-LC's, every byte
/// drawn counted.
#[derive(Debug, Default)]
struct Counting(AtomicUsize);

impl Random for Counting {
    /// AWS-LC's bytes, counted.
    fn fill(&self, dest: &mut [u8]) -> Result<(), RandomError> {
        self.0.fetch_add(dest.len(), Ordering::SeqCst);
        cygnus_aws_lc::Generator.fill(dest)
    }
}

/// `value`, for the life of the test process.
fn kept<T>(value: T) -> &'static T {
    Box::leak(Box::new(value))
}

/// The text of the throwaway file `name`.
fn text(name: &str) -> String {
    let folder = PathBuf::from(std::env::var_os("CYGNUS_TEST_CHAINS").expect("CYGNUS_TEST_CHAINS names the throwaway chains: run the tests through tests/native.sh"));
    std::fs::read_to_string(folder.join(name)).unwrap_or_else(|error| panic!("reading {name}: {error}"))
}

/// The public key of the throwaway node `name`.
fn key(name: &str) -> PublicKey {
    PublicKey::from_text(text(&format!("{name}.pub")).trim()).expect("a key")
}

/// The credentials of the throwaway node `name`.
fn credentials(name: &str) -> Credentials {
    let chain = Chain::from_text(&text(&format!("{name}.chain"))).expect("a chain");
    Credentials::new(chain, IdentityKey::from_pkcs8_pem(&text(&format!("{name}.key.pem"))).expect("a key")).expect("credentials")
}

/// The nodes under the root, to depth 2, admitted.
fn lists() -> Lists {
    Lists::new(Whitelist::new(vec![Group::new(key("root"), 2, GroupName::new("regular").expect("a name"))]), Blacklist::default())
}

/// One of the crate's key exchanges, counting the exchanges it completes.
#[derive(Debug)]
struct CountedExchange {
    /// The crate's key exchange.
    inner: &'static dyn KeyExchange,
    /// The exchanges completed.
    completed: &'static AtomicUsize,
}

/// An exchange of a [`CountedExchange`] started.
struct Started(Box<dyn PendingExchange>, &'static AtomicUsize);

impl PendingExchange for Started {
    /// Its share.
    fn share(&self) -> &[u8] {
        self.0.share()
    }

    /// Completed, and counted.
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let secret = self.0.complete(peer)?;
        self.1.fetch_add(1, Ordering::SeqCst);
        Ok(secret)
    }
}

impl KeyExchange for CountedExchange {
    /// The crate's number.
    fn group(&self) -> u16 {
        self.inner.group()
    }

    /// Started, with the generator handed; its completion counted.
    fn start(&self, random: &dyn Random) -> Result<Box<dyn PendingExchange>, CryptoError> {
        Ok(Box::new(Started(self.inner.start(random)?, self.completed)))
    }

    /// Answered with the generator handed, and counted.
    fn respond(&self, peer: &[u8], random: &dyn Random) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
        let answer = self.inner.respond(peer, random)?;
        self.completed.fetch_add(1, Ordering::SeqCst);
        Ok(answer)
    }
}

/// One of the crate's suites, counting the packets and records its keys seal.
#[derive(Debug)]
struct CountedSuite {
    /// The crate's suite.
    inner: &'static dyn CipherSuite,
    /// The packets and records sealed.
    sealed: &'static AtomicUsize,
}

/// An AEAD of a [`CountedSuite`].
struct Sealing(Box<dyn Aead>, &'static AtomicUsize);

impl Aead for Sealing {
    /// Sealed, and counted.
    fn seal(&self, nonce: &[u8; NONCE_LEN], aad: &[u8], in_out: &mut [u8]) -> Result<[u8; TAG_LEN], CryptoError> {
        self.1.fetch_add(1, Ordering::SeqCst);
        self.0.seal(nonce, aad, in_out)
    }

    /// Opened.
    fn open(&self, nonce: &[u8; NONCE_LEN], aad: &[u8], in_out: &mut [u8], tag: &[u8; TAG_LEN]) -> Result<(), CryptoError> {
        self.0.open(nonce, aad, in_out, tag)
    }
}

impl CipherSuite for CountedSuite {
    /// The crate's number.
    fn suite(&self) -> u16 {
        self.inner.suite()
    }

    /// The crate's.
    fn key_len(&self) -> usize {
        self.inner.key_len()
    }

    /// The crate's.
    fn key_schedule(&self) -> &'static dyn KeySchedule {
        self.inner.key_schedule()
    }

    /// The crate's, its seals counted.
    fn aead(&self, key: &[u8]) -> Result<Box<dyn Aead>, CryptoError> {
        Ok(Box::new(Sealing(self.inner.aead(key)?, self.sealed)))
    }

    /// The crate's.
    fn header_protection(&self, key: &[u8]) -> Result<Box<dyn HeaderProtection>, CryptoError> {
        self.inner.header_protection(key)
    }

    /// The crate's.
    fn confidentiality_limit(&self) -> u64 {
        self.inner.confidentiality_limit()
    }

    /// The crate's.
    fn integrity_limit(&self) -> u64 {
        self.inner.integrity_limit()
    }
}

/// A backend of the application's own type, made of the crate's pieces, each counted: the profile's
/// key exchanges and suites in its order, over the application's generator.
#[derive(Debug)]
struct Composed {
    /// The key exchanges, counted, in the profile's order.
    exchanges: [&'static CountedExchange; 2],
    /// The suites, counted, in the profile's order.
    suites: [&'static CountedSuite; 3],
    /// The same, as the interface takes them.
    exchange_list: Vec<&'static dyn KeyExchange>,
    /// The same, as the interface takes them.
    suite_list: Vec<&'static dyn CipherSuite>,
    /// The application's generator.
    random: Counting,
}

impl Random for Composed {
    /// The application's generator.
    fn fill(&self, dest: &mut [u8]) -> Result<(), RandomError> {
        self.random.fill(dest)
    }
}

impl Backend for Composed {
    /// The counted key exchanges.
    fn key_exchanges(&self) -> &[&'static dyn KeyExchange] {
        &self.exchange_list
    }

    /// The counted suites.
    fn cipher_suites(&self) -> &[&'static dyn CipherSuite] {
        &self.suite_list
    }
}

/// A backend of the crate's pieces in the profile's order, each counted, kept for the process.
fn composed() -> &'static Composed {
    let exchanges = [Exchange::X25519MlKem768, Exchange::X25519].map(|one| kept(CountedExchange { inner: one.get(), completed: kept(AtomicUsize::new(0)) }));
    let suites = [Suite::ChaCha20Poly1305, Suite::Aes256Gcm, Suite::Aes128Gcm].map(|one| kept(CountedSuite { inner: one.get(), sealed: kept(AtomicUsize::new(0)) }));
    let exchange_list = exchanges.iter().map(|one| *one as &'static dyn KeyExchange).collect();
    let suite_list = suites.iter().map(|one| *one as &'static dyn CipherSuite).collect();
    kept(Composed { exchanges, suites, exchange_list, suite_list, random: Counting::default() })
}

/// The exchanges completed by each key exchange of `backend`, and the seals of each of its suites.
fn counts(backend: &Composed) -> ([usize; 2], [usize; 3]) {
    (backend.exchanges.map(|one| one.completed.load(Ordering::SeqCst)), backend.suites.map(|one| one.sealed.load(Ordering::SeqCst)))
}

/// The endpoint of the throwaway node `name` on `backend`, on loopback.
async fn endpoint<B: Backend>(name: &str, backend: &'static B) -> Endpoint {
    let options = Options { listen: "127.0.0.1:0".parse().expect("an address"), opening: Duration::from_secs(5), ..Options::default() };
    Endpoint::bind(options, credentials(name), Arc::new(lists()), backend, Box::new(Timeless::new(0))).await.unwrap_or_else(|error| panic!("binding {name}: {error}"))
}

/// `dialer` dials `accepting`, which then sends `message` back over a stream it opens; once the
/// dialer has it, every packet the accepting end sealed for it is counted.
async fn exchange_over(dialer: &Endpoint, accepting: &Endpoint, name: &str, message: &[u8]) {
    let at = accepting.local();
    let (dialed, accepted) = tokio::join!(dialer.dial(key(name), &at), accepting.accept());
    let (to_accepting, to_dialer) = (dialed.expect("a connection"), accepted.expect("an accepted connection"));
    assert_eq!(to_accepting.peer().public_key(), key(name));
    let mut stream = to_dialer.open(7).await.expect("a stream");
    stream.send(&[message]).await.expect("sent");
    stream.finish().expect("finished");
    let (_, mut received) = to_accepting.accept().await.expect("the stream");
    assert_eq!(received.receive().await.expect("received").expect("a message"), message);
}

/// FR-045, User Story 7 scenario 6: two endpoints that both take the profile, each over its own
/// generator, connect and carry the application's bytes; every byte each drew came from its own.
#[tokio::test(flavor = "multi_thread")]
async fn two_endpoints_on_the_profile_connect() {
    let (on_a, on_b) = (kept(RustCrypto::recommended(Counting::default())), kept(RustCrypto::recommended(Counting::default())));
    let (a, b) = (endpoint("node-a", on_a).await, endpoint("node-b", on_b).await);
    exchange_over(&a, &b, "node-b", b"both on the profile").await;
    assert!(on_a.random().0.load(Ordering::SeqCst) >= 64 + 32 + 32, "the dialing end drew its secrets and its random from its own generator");
    assert!(on_b.random().0.load(Ordering::SeqCst) >= 32 + 32 + 32, "the accepting end drew its secrets and its random from its own generator");
}

/// FR-045, SC-008: an endpoint on `cygnus-aws-lc`'s profile and one on this crate's pieces in the
/// profile's order agree X25519MLKEM768 and ChaCha20-Poly1305, whichever dials — the hybrid computed
/// by RustCrypto on one end and by rustls over AWS-LC on the other —, never X25519 nor AES-256-GCM.
#[tokio::test(flavor = "multi_thread")]
async fn the_profile_agrees_the_hybrid_with_aws_lc() {
    let pieces = composed();
    let (theirs, ours) = (endpoint("node-a", AwsLc::recommended()).await, endpoint("node-b", pieces).await);
    exchange_over(&theirs, &ours, "node-b", b"answered by RustCrypto").await;
    let ([hybrid, x25519], [chacha, aes_256, aes_128]) = counts(pieces);
    assert_eq!((hybrid, x25519), (1, 0), "the key exchanges completed on the accepting end");
    assert!(chacha > 0 && aes_256 == 0 && aes_128 > 0, "sealed: ChaCha20-Poly1305 {chacha}, AES-256-GCM {aes_256}, AES-128-GCM {aes_128}");
    exchange_over(&ours, &theirs, "node-a", b"started by RustCrypto").await;
    let ([hybrid, x25519], [_, aes_256, _]) = counts(pieces);
    assert_eq!((hybrid, x25519, aes_256), (2, 0, 0), "the key exchanges completed on the dialing end");
}

/// FR-045, User Story 7 scenario 6: an endpoint on lists of its own — X25519, then AES-256-GCM with
/// AES-128-GCM — dials one that offers the whole profile, and they agree what the dialer listed.
#[tokio::test(flavor = "multi_thread")]
async fn lists_of_ones_own_are_agreed() {
    let own = kept(RustCrypto::new(Counting::default(), &[Exchange::X25519], &[Suite::Aes256Gcm, Suite::Aes128Gcm]).expect("a backend"));
    let pieces = composed();
    let (a, b) = (endpoint("node-a", own).await, endpoint("node-b", pieces).await);
    exchange_over(&a, &b, "node-b", b"over X25519 and AES-256-GCM").await;
    let ([hybrid, x25519], [chacha, aes_256, _]) = counts(pieces);
    assert_eq!((hybrid, x25519), (0, 1), "the key exchanges completed");
    assert!(aes_256 > 0 && chacha == 0, "sealed: AES-256-GCM {aes_256}, ChaCha20-Poly1305 {chacha}");
}
