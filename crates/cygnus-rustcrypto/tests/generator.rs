//! Every random byte from the application's generator (spec 004, FR-046; User Story 7, scenario 7;
//! SC-009): a program built with the random-number library's hook set — `getrandom`'s custom backend,
//! `--cfg getrandom_backend="custom"` — sends every draw of the transport to a function it defines,
//! here over the same generator its backend is built with. Two endpoints connect, admit each other and
//! carry a message on a stream; the hook was called, and the backend drew from the same generator.
//!
//! Built only with the flag: `tests/native.sh` runs it as a stage of its own, in a target directory of
//! its own, since the flag changes every crate's build. With the throwaway keys and chains
//! `scripts/chain.sh testset` makes, which `tests/native.sh` names in `CYGNUS_TEST_CHAINS`.
//!
//! The generator here is ChaCha20's key stream under a fixed key: a test's, whose bytes are the same
//! on every run, never a program's.

#![cfg(getrandom_backend = "custom")]

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Duration;

use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use cygnus_core::admission::GroupName;
use cygnus_core::chain::Chain;
use cygnus_core::config::Options;
use cygnus_core::identity::{IdentityKey, PublicKey};
use cygnus_core::lists::{Blacklist, Group, Lists, Whitelist};
use cygnus_core::order::Timeless;
use cygnus_core::random::{Random, RandomError};
use cygnus_core::tls::Credentials;
use cygnus_core::transport::Endpoint;
use cygnus_rustcrypto::RustCrypto;

/// The application's one generator: a key stream behind a lock, and the bytes drawn from it — through
/// the hook, and through the backend.
struct Generator {
    /// The key stream.
    stream: Mutex<ChaCha20>,
    /// The bytes the transport drew through the hook.
    hooked: AtomicUsize,
    /// The bytes the backend drew.
    backend: AtomicUsize,
}

impl Generator {
    /// The next `dest.len()` bytes of the key stream, into `dest`.
    fn draw(&self, dest: &mut [u8]) {
        dest.fill(0);
        self.stream.lock().unwrap_or_else(PoisonError::into_inner).apply_keystream(dest);
    }
}

/// The program's generator, made on first use.
static GENERATOR: LazyLock<Generator> = LazyLock::new(|| Generator { stream: Mutex::new(ChaCha20::new(&[0x42; 32].into(), &[0x24; 12].into())), hooked: AtomicUsize::new(0), backend: AtomicUsize::new(0) });

/// The hook `getrandom` calls for every draw of the program — the transport's, and its random-number
/// library's, which seeds its own generators from it —, as an application defines it once.
///
/// # Safety
///
/// `getrandom` hands a buffer of `len` writable bytes, which may hold no value yet.
#[unsafe(no_mangle)]
unsafe extern "Rust" fn __getrandom_v03_custom(dest: *mut u8, len: usize) -> Result<(), getrandom::Error> {
    // SAFETY: `dest` is `len` writable bytes (the hook's contract); they are given a value before a
    // slice is made of them.
    let dest = unsafe {
        std::ptr::write_bytes(dest, 0, len);
        std::slice::from_raw_parts_mut(dest, len)
    };
    GENERATOR.draw(dest);
    GENERATOR.hooked.fetch_add(len, Ordering::SeqCst);
    Ok(())
}

/// The application's generator as its backend takes it.
struct Application;

impl Random for Application {
    /// The program's generator's next bytes.
    fn fill(&self, dest: &mut [u8]) -> Result<(), RandomError> {
        GENERATOR.draw(dest);
        GENERATOR.backend.fetch_add(dest.len(), Ordering::SeqCst);
        Ok(())
    }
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

/// The endpoint of the throwaway node `name` on the program's backend, admitting the nodes under the
/// root to depth 2.
async fn endpoint(name: &str, backend: &'static RustCrypto<Application>) -> Endpoint {
    let lists = Lists::new(Whitelist::new(vec![Group::new(key("root"), 2, GroupName::new("regular").expect("a name"))]), Blacklist::default());
    let options = Options { listen: "127.0.0.1:0".parse().expect("an address"), opening: Duration::from_secs(5), ..Options::default() };
    Endpoint::bind(options, credentials(name), Arc::new(lists), backend, Box::new(Timeless::new(0))).await.unwrap_or_else(|error| panic!("binding {name}: {error}"))
}

/// FR-046, SC-009: with the hook set, two endpoints on the profile over the program's generator
/// connect, admit each other and carry a message; the transport drew through the hook, and the
/// backend from the same generator.
#[tokio::test(flavor = "multi_thread")]
async fn every_draw_comes_from_the_applications_generator() {
    let backend: &'static RustCrypto<Application> = Box::leak(Box::new(RustCrypto::recommended(Application)));
    let (a, b) = (endpoint("node-a", backend).await, endpoint("node-b", backend).await);
    let at = b.local();
    let (dialed, accepted) = tokio::join!(a.dial(key("node-b"), &at), b.accept());
    let (to_b, from_a) = (dialed.expect("a connection"), accepted.expect("an accepted connection"));
    assert_eq!(to_b.peer().public_key(), key("node-b"));
    let mut stream = to_b.open(7).await.expect("a stream");
    stream.send(&[b"every byte from one generator"]).await.expect("sent");
    stream.finish().expect("finished");
    let (_, mut received) = from_a.accept().await.expect("the stream");
    assert_eq!(received.receive().await.expect("received").expect("a message"), b"every byte from one generator");
    let (hooked, drawn) = (GENERATOR.hooked.load(Ordering::SeqCst), GENERATOR.backend.load(Ordering::SeqCst));
    println!("the transport drew {hooked} bytes through the hook, the backend {drawn}, all from one generator");
    assert!(hooked > 0, "the transport drew nothing through the hook");
    assert!(drawn >= (32 + 64 + 32) + (32 + 32 + 32), "the backend drew {drawn} bytes: the dialing end's random, ML-KEM seed and X25519 key, the accepting end's random, encapsulation and X25519 key");
}
