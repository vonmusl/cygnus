//! The hybrid carries a connection (spec 004, FR-042): two endpoints whose backend's one key exchange
//! is sntrup761 + X25519 — the rest the tests' backend of cygnus-core, AWS-LC — connect, each end
//! completing the hybrid once, and carry the application's bytes; an end that does not offer it is
//! refused. With the throwaway keys and chains `scripts/chain.sh testset` makes, which
//! `tests/native.sh` names in `CYGNUS_TEST_CHAINS`.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use cygnus_core::admission::GroupName;
use cygnus_core::backend::{CryptoError, KeyExchange, PendingExchange};
use cygnus_core::chain::Chain;
use cygnus_core::config::Options;
use cygnus_core::identity::{IdentityKey, PublicKey};
use cygnus_core::lists::{Blacklist, Group, Lists, Whitelist};
use cygnus_core::order::Timeless;
use cygnus_core::random::Random;
use cygnus_core::tls::Credentials;
use cygnus_core::transport::{Endpoint, Error};
use cygnus_sntrup761::{Sntrup761X25519, GROUP};
use zeroize::Zeroizing;

/// cygnus-core's tests' backend: AWS-LC, the tests' alone.
#[allow(dead_code, reason = "the test uses part of the tests' backend")]
#[path = "../../cygnus-core/tests/backend/mod.rs"]
mod backend;

use backend::{exchange, kept, suite, Tests};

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

/// The hybrid, counting the exchanges it completes on either end.
#[derive(Debug)]
struct Counted {
    /// The hybrid.
    hybrid: Sntrup761X25519,
    /// The exchanges completed.
    completed: &'static AtomicUsize,
}

/// An exchange of the hybrid started, its completion counted.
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

impl KeyExchange for Counted {
    /// The hybrid's number.
    fn group(&self) -> u16 {
        self.hybrid.group()
    }

    /// Started, drawing from the generator handed.
    fn start(&self, random: &dyn Random) -> Result<Box<dyn PendingExchange>, CryptoError> {
        Ok(Box::new(Started(self.hybrid.start(random)?, self.completed)))
    }

    /// Answered, and counted, drawing from the generator handed.
    fn respond(&self, peer: &[u8], random: &dyn Random) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError> {
        let answer = self.hybrid.respond(peer, random)?;
        self.completed.fetch_add(1, Ordering::SeqCst);
        Ok(answer)
    }
}

/// A backend whose one key exchange is the hybrid, handed the backend's generator; its
/// suites ChaCha20-Poly1305 then AES-128-GCM. The count of exchanges completed comes with it.
fn hybrid_only() -> (&'static Tests, &'static AtomicUsize) {
    let completed: &'static AtomicUsize = kept(AtomicUsize::new(0));
    let counted: &'static Counted = kept(Counted { hybrid: Sntrup761X25519::new(GROUP), completed });
    (Tests::of(vec![counted], vec![suite("chacha20-poly1305"), suite("aes-128-gcm")], Vec::new()), completed)
}

/// The endpoint of the throwaway node `name` on `chosen`, on loopback.
async fn endpoint(name: &str, chosen: &'static Tests) -> Endpoint {
    let options = Options { listen: "127.0.0.1:0".parse().expect("an address"), opening: Duration::from_secs(5), ..Options::default() };
    Endpoint::bind(options, credentials(name), Arc::new(lists()), chosen, Box::new(Timeless::new(0))).await.unwrap_or_else(|error| panic!("binding {name}: {error}"))
}

/// FR-042: two endpoints whose one key exchange is the hybrid connect, each end completing it, and
/// carry the application's bytes.
#[tokio::test(flavor = "multi_thread")]
async fn the_hybrid_carries_a_connection() {
    let ((on_a, completed_a), (on_b, completed_b)) = (hybrid_only(), hybrid_only());
    let (a, b) = (endpoint("node-a", on_a).await, endpoint("node-b", on_b).await);
    let at = b.local();
    let (dialed, accepted) = tokio::join!(a.dial(key("node-b"), &at), b.accept());
    let (to_b, from_a) = (dialed.expect("a connection"), accepted.expect("an accepted connection"));
    assert_eq!(to_b.peer().public_key(), key("node-b"));
    assert_eq!((completed_a.load(Ordering::SeqCst), completed_b.load(Ordering::SeqCst)), (1, 1));
    let mut stream = to_b.open(7).await.expect("a stream");
    stream.send(&[b"over sntrup761 and X25519"]).await.expect("sent");
    stream.finish().expect("finished");
    let (_, mut received) = from_a.accept().await.expect("the stream");
    assert_eq!(received.receive().await.expect("received").expect("a message"), b"over sntrup761 and X25519");
}

/// FR-042: an end that does not offer the hybrid shares no key exchange with one that offers it alone,
/// and the two do not connect.
#[tokio::test(flavor = "multi_thread")]
async fn an_end_without_the_hybrid_is_refused() {
    let (on_a, _) = hybrid_only();
    let classic = Tests::of(vec![exchange("x25519")], vec![suite("chacha20-poly1305"), suite("aes-128-gcm")], Vec::new());
    let (a, b) = (endpoint("node-a", on_a).await, endpoint("node-b", classic).await);
    let error = a.dial(key("node-b"), &b.local()).await.expect_err("no key exchange in common");
    assert!(matches!(error, Error::Handshake { .. } | Error::Timeout { .. }), "{error}");
}
