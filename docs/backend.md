# Backend

**The application's cryptography: every primitive an endpoint uses but the identity's Ed25519, written, chosen and built by the application, with no default from cygnus.**

---

## 💡 About

🧩 cygnus implements no cryptography but the identity's Ed25519 (constitution, Principle III). Everything else an endpoint runs on comes from a **backend** the application hands to `Endpoint::bind`: a value of a type implementing the `Backend` trait of `crates/cygnus-core/src/backend/` (spec 004, FR-037). `cygnus-core` ships none, picks none and builds none: an application that trusts AWS-LC builds AWS-LC — writing its backend, or taking `cygnus-aws-lc`'s —; one that trusts other code builds that, and AWS-LC never enters its build.

🧰 A backend gives:

| Piece | Trait | What it is |
|---|---|---|
| Key exchanges | `KeyExchange` | TLS 1.3 groups, in the order the backend prefers: a number, a fresh share, and the secret from the peer's share; a key encapsulation answers the dialing end's share at once (`respond`) |
| Cipher suites | `CipherSuite` | TLS 1.3 suites, in its order: a number, a key length, the hash, HMAC and HKDF of the key schedule (`KeySchedule`), a keyed AEAD (`Aead`) and a keyed header protection (`HeaderProtection`) |
| Web PKI checks | `WebPki` | the signature algorithms a relay's certificate is checked with under the Web PKI — none by default, and then no relay is checked so |
| A generator | `Random` | every random value TLS draws ([random.md](random.md)) |

The interfaces speak cygnus's types alone — bytes, numbers, cygnus's errors —, never the TLS library's, so what an application writes outlives the transport underneath. They hold no lock, file, socket or clock, and the module builds with no standard library: a backend for a microcontroller is written against the same traits.

🧷 What the protocol fixes, a backend must give: `TLS_AES_128_GCM_SHA256` (0x1301), which protects QUIC's Initial packets (RFC 9001 §5.2), and the hash and key length RFC 8446 gives each suite it names; QUIC's 16-byte tags rule out `TLS_AES_128_CCM_8_SHA256`. `backend::check` refuses, before an endpoint builds anything, a backend that gives no key exchange or no suite, more than 16 of either or 64 Web PKI checks, a number twice, a suite QUIC cannot carry, or no AES-128-GCM — saying which (`transport::Error::Backend`). A relay declared under the Web PKI with a backend that gives no Web PKI check is refused too (`transport::Error::Unverifiable`).

♾️ A backend lives for the program — a `static`, or a value the application leaks once —, since the TLS library holds what it gives for as long as a connection lives: `bind` takes `&'static B`. Each object is made the TLS library's once and recognized by its own pointer ([tls.md](tls.md)), so two endpoints of one process may run on two backends side by side, each on its own objects alone (FR-041).

🪪 The identity's Ed25519 is the one exception: it is `cygnus-core`'s own (ed25519-dalek, which builds with no standard library), never a backend's. It proves a node's key in the handshake and checks every chain, list and record; a backend never signs or checks a node's key.

🧪 The tests run on a backend of their own, `crates/cygnus-core/tests/backend/mod.rs`: AWS-LC through aws-lc-rs — X25519MLKEM768 then X25519, ChaCha20-Poly1305 then AES-256-GCM then AES-128-GCM, AWS-LC's Web PKI checks and generator. It is a development dependency alone, on the maintainer's word: no crate that depends on `cygnus-core` builds it, and `tests/contracts/cargo-deps.sh` refuses AWS-LC and ring, and every feature that turns one on, in any manifest's own dependencies but `cygnus-aws-lc`'s, where ring stays refused (spec 004, SC-004). It stays apart from `cygnus-aws-lc` on purpose: a unit test of `cygnus-core` cannot depend on a crate that depends on `cygnus-core`, and the tests need what the crate leaves out — SECP256R1 and ML-KEM-768 alone, to show what an end refuses, and wrappers that count what a handshake agreed.

🦢 `crates/cygnus-sntrup761` is a piece an application may put in its backend: sntrup761 and X25519 at once, the hybrid OpenSSH's `sntrup761x25519` also uses, as a `KeyExchange` under the private-use number the application chooses (`GROUP`, `0xFE31`, the one cygnus has used), drawing from the generator it is given (FR-042). It is the one construction this repository writes; `cygnus-core` never depends on it.

🧱 `crates/cygnus-aws-lc` is a backend an application may take whole (FR-043): AWS-LC with what the constitution recommends and nothing else — X25519MLKEM768 and X25519, ChaCha20-Poly1305, AES-256-GCM and AES-128-GCM —, AWS-LC's Web PKI checks and its generator. `AwsLc::recommended()` is its one profile, in that order, taken only by name; `AwsLc::new` takes the application's own lists from those, in its order, and refuses them with `backend::check`'s own verdict. Every piece is public too — `Exchange::get`, `Suite::get`, `web_pki()`, `Generator` —, so an application that wants the hybrid of `cygnus-sntrup761` beside AWS-LC's suites writes a backend of its own type from both. The key exchanges are rustls's over AWS-LC, X25519MLKEM768's combination among them, and everything else is AWS-LC's: the crate writes no primitive and no construction. Each object is a `static`, made once; the Web PKI table and the profile on first use. Its tests hold the suites to RFC 9001's Appendix A and the key schedules to RFC 5869's known answers — and, for SHA-384, which RFC 5869 has none of, to OpenSSL's HKDF —, and two handshakes show what is agreed, told by the pieces themselves.
