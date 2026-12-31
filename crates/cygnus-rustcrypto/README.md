# cygnus-rustcrypto

**A cryptographic backend for a [cygnus](https://github.com/vonmusl/cygnus) application in Rust alone, on RustCrypto: what cygnus recommends, and every secret from your own generator.**

🦢 `cygnus-core` implements no cryptography but the identity's Ed25519: every key exchange, cipher suite, hash and random byte comes from the backend the application hands to each endpoint, and cygnus ships no default. This crate is one backend you may take whole, or take apart. It is cygnus's choice for a program with no standard library: one family of implementations, written in Rust alone, part of which the transport already compiles.

| What | Offered |
|---|---|
| Key exchanges | X25519MLKEM768 (`0x11ec`), X25519 (`0x001d`) |
| Cipher suites | ChaCha20-Poly1305 (`0x1303`), AES-256-GCM (`0x1302`), AES-128-GCM (`0x1301`) |
| The Web PKI | none: declare a relay by its key, or add checks of your own |
| Random bytes | yours: the generator you build the backend with; none shipped |

🎲 Every secret comes from your generator. The endpoint hands its backend's generator to every key exchange, and the exchanges here draw from it alone: X25519's private key, ML-KEM-768's key pair from the 64 bytes FIPS 203 takes (d ‖ z), and its encapsulation from the 32 it takes (m). The same drawn bytes give the same shares; a generator that fails fails the handshake, and nothing is drawn elsewhere. The TLS randoms come from the same generator.

🔐 Post-quantum first, always beside a classical half; Bernstein's cipher first, then a 256-bit key; AES-128-GCM last, since QUIC protects its Initial packets with it and every backend must give it. Every primitive is RustCrypto's; the one construction written here is X25519MLKEM768's two halves laid side by side as the draft that defines the group fixes them. The crate builds with no standard library.

⚠️ Not all of it has had a public security audit. RustCrypto's AEADs and ciphers carry NCC Group's audit of them; its ML-KEM says it was never independently audited, and its SHA-2, HMAC and HKDF state no audit; a large part of curve25519-dalek is formally verified. Each is an *Accepted Deviation* in the [specification](https://github.com/vonmusl/cygnus/tree/master/specs/004-transport), with its safeguard — ML-KEM-768 tested against OpenSSL's, X25519 against RFC 7748, the suites against RFC 9001, and handshakes agreed with AWS-LC's backend from either end — and its way out.

## 🧩 Use

```rust
use cygnus_core::random::{Random, RandomError};
use cygnus_rustcrypto::{Exchange, RustCrypto, Suite};

// Your generator: the one every random byte of your program comes from.
struct Mine;
impl Random for Mine {
    fn fill(&self, dest: &mut [u8]) -> Result<(), RandomError> {
        // ...
    }
}

// The profile over it, kept for the program as `Endpoint::bind` asks.
let backend: &'static RustCrypto<Mine> = Box::leak(Box::new(RustCrypto::recommended(Mine)));

// Or lists of your own, in your order.
let own = RustCrypto::new(Mine, &[Exchange::X25519], &[Suite::Aes256Gcm, Suite::Aes128Gcm])?;
```

`RustCrypto::new` refuses, with `cygnus-core`'s own `backend::Refused`, a list that is empty, names a piece twice, or leaves out `Suite::Aes128Gcm`. To mix in a key exchange or a suite of your own, write a backend of your own type and take the pieces from here: `Exchange::get` and `Suite::get`.

## 🎲 The transport's own draws

The transport under `cygnus-core` draws some random bytes of its own — QUIC's connection IDs, its reset and token keys, the seeds of its random-number library's generators — through `getrandom`, the one place they all go. `getrandom` offers a program one hook: built with `--cfg getrandom_backend="custom"`, it calls a function the program defines instead of the operating system. Define it once, over the same generator you build the backend with, and every byte the transport draws comes from your generator too:

```rust
// In your program, once. Build with RUSTFLAGS='--cfg getrandom_backend="custom"'.
#[unsafe(no_mangle)]
unsafe extern "Rust" fn __getrandom_v03_custom(dest: *mut u8, len: usize) -> Result<(), getrandom::Error> {
    // SAFETY: getrandom hands `len` writable bytes, which may hold no value yet.
    let dest = unsafe {
        core::ptr::write_bytes(dest, 0, len);
        core::slice::from_raw_parts_mut(dest, len)
    };
    Mine.fill(dest).map_err(|_| getrandom::Error::UNEXPECTED)
}
```

The flag is the program's to set: a library that sets it sets it for no one else. What stays the operating system's, through the standard library: the keys of hash tables, the async runtime's scheduling, and the jitter of retries — none of them protects a secret. cygnus's own suite builds a program with the hook set, and checks that it connects, admits and carries a message with the transport's draws going through it.

🧭 Nothing here is a default: an application that does not name this crate never compiles it, and `cygnus-core` never depends on it.

## ⚖️ License

📄 Free software, under the **Mozilla Public License 2.0**. Copyright © 2026 vonmusl.
