# Research: The application's cryptography

Feature 026, on `feature/026-crypto-backends`. Each item: the decision, why, and what was weighed. The
sources read are iroh 1.7.0, noq-proto 1.7.0 and rustls 0.23.46 as released on crates.io.

## R1 — A build with no backend of its own

- **Decision**: `iroh` with no `tls-*` feature and `rustls` with `std` alone; `sntrup761`,
  `curve25519-dalek` and `getrandom` leave `cygnus-core`'s manifest.
- **Findings**: with those features off, `cargo tree -e normal -p cygnus-core --target all` holds
  neither `aws-lc-rs`, `aws-lc-sys` nor `ring`. What stays of a cryptographic kind is the transport's
  own (AD-06) and the identity's:
  - `noq-proto` brings `aes-gcm`, for the integrity tag of a Retry packet (RFC 9001 §5.8), whose key
    QUIC fixes;
  - `iroh` and `iroh-relay` bring `blake3`, for stateless-reset keys, and `rand` with `chacha20`, for
    connection IDs and path challenges;
  - `ed25519-dalek` brings `curve25519-dalek` and `sha2` — the identity's Ed25519, which iroh also uses
    to sign the handshake with the node's key.
- iroh 1.7.0's `build.rs` names the case (`with_crypto_provider`): only `presets::Minimal`,
  `presets::N0` and `tls::default_provider` go, and `Builder::crypto_provider` becomes mandatory —
  which cygnus gives (feature 025, research R5).

## R2 — The interface: cygnus's own traits, `bind` generic, the backend `'static`

- **Decision**: `backend::Backend` is a trait the application implements; `bind<B: Backend>` and
  `bind_with<B: Backend, S: Store>` take `backend: &'static B`. `Endpoint` gains no type parameter.
- **Why `&'static`**: the TLS library holds every group, suite, generator and signature check as a
  `&'static dyn` object. A backend that lives for the program — a `static`, or one the application
  leaks once — lets each adapter be made once per object and kept (`KEPT`, keyed by the object's
  address), bounded by the objects the program has; nothing is made per endpoint or per connection.
  An `Arc` would make one adapter per instance and keep every instance alive.
- **Why `bind` and not `Endpoint`**: once the provider is built, every call goes through the TLS
  library's own dynamic tables, as it does today; a type parameter on `Endpoint` would reach every
  signature of the crate and every application's, and dispatch nothing. The generic resolves the
  backend's lists and its check at build time (Principle XVI).
- **Why lists of `&'static dyn KeyExchange` and `&'static dyn CipherSuite`**: a backend offers several
  of each, of different types, in its order; the TLS library takes them as dynamic objects anyway.
- **Weighed**: a rustls `CryptoProvider` handed in (the maintainer's Q1: no type of the TLS library in
  the interface — cygnus's own client, later, keeps the same interface); `Arc<dyn Backend>` (an
  adapter per instance, kept forever).

## R3 — The suite: one keyed AEAD for packets, records and tokens

- **Decision**: a `CipherSuite` names its TLS number, its key length and its key schedule, and makes
  two keyed objects: an `Aead` from a key — seal and open in place under a 12-byte nonce, with
  associated data and a 16-byte tag — and a `HeaderProtection` from a key — the 5-byte mask of a
  16-byte sample (RFC 9001 §5.4). The adapter builds from them the TLS library's QUIC packet key, its
  header protection key, and its record encrypter and decrypter.
- **Why keyed objects**: today's `CustomCipherSuite` takes the key with every packet, so a backend
  must expand an AES key per packet; every packet of every connection now goes through the backend,
  so the key is expanded once, when the TLS library sets it.
- **Why records too**: a relay is reached over TLS on TCP, with TLS records; and the transport seals
  its address-validation tokens with the first suite's record encrypter (`RustlsTokenKey`, iroh
  `tls/misc.rs`). Today's adapter refuses records, which served only the application's own suites;
  now that every suite is the backend's, records are sealed with the same `Aead`, the nonce and the
  associated data built as RFC 8446 §5.2–§5.3 say, by the adapter.
- **The key schedule**: `KeySchedule` names its hash (SHA-256 or SHA-384, the two of TLS 1.3) and gives
  a running hash that forks, the HMAC of a key over parts, and HKDF's extract and expand. Like the TLS
  library's own, these never fail: a length the schedule asks is always within HKDF's bound, which
  the adapter checks before it asks.

## R4 — The Initial packets

- **Decision**: a backend's suites MUST include `TLS_AES_128_GCM_SHA256` (0x1301) with a SHA-256 key
  schedule and a 16-byte key; `backend::check` refuses one that does not, naming it.
- **Why**: noq builds the Initial keys from the provider's suite of that number
  (`initial_suite_from_provider`, noq-proto `crypto/rustls.rs`), and iroh builds no endpoint without it.
  It sits in the list the TLS library offers and agrees, so a session may agree it; whether it may is
  the backend's choice — a backend that keeps it to the Initial packets wraps its own (the
  maintainer's Q3). AD-05 says so.

## R5 — Tokens and Retry

- **Decision**: unchanged — the endpoint sends no address-validation token (`ValidationTokenConfig`,
  `sent(0)`) and never asks for a Retry.
- **Findings**: iroh makes its token key at build time from the first suite of the provider, and
  unwraps: a provider with no TLS 1.3 suite would panic inside iroh. `backend::check` refuses a
  backend with no suite before iroh is asked (FR-037), so it cannot.

## R6 — The Web PKI

- **Decision**: the backend gives the Web PKI's signature checks — each named by its TLS signature
  scheme and its X.509 algorithm identifiers, and checking a signature over a message with a public
  key —; cygnus builds the TLS library's verifier from them, the roots and the path building staying
  the transport's own (iroh's embedded roots, rustls-webpki's path). A backend may give none.
- **Why**: the path is protocol, the signatures are cryptography (RFC 5280 §6). With no check given, a
  relay that only the Web PKI could vouch for — one named by URL with no key — is refused at `bind`,
  naming it, before any packet is sent (FR-040); a relay declared or announced by its key is checked
  by that key with the identity's Ed25519, as today (FR-034).
- **Weighed**: a whole verifier from the backend (more for every backend to write, the path building
  a backend would copy from the same library).

## R7 — The TLS library's other pieces

- **Signature checks between peers**: Ed25519 alone, the identity's (`tls/mod.rs`, `ED25519_ONLY`), as
  today.
- **Key provider**: the TLS library asks for one; iroh signs with its own resolver, so cygnus gives one
  that loads no key.
- **Generator**: the TLS library's random values come from an adapter over the backend's `Random`.

## R8 — The tests' backend

- **Decision**: one file, `crates/cygnus-core/tests/backend/mod.rs` — a folder's `mod.rs`, so that cargo
  does not build it as a test binary of its own —, implements `Backend` over AWS-LC:
  - key exchanges: X25519MLKEM768 then X25519, adapted from `rustls`'s AWS-LC groups (`aws_lc_rs`
    feature, development only), which hold the hybrid's construction;
  - suites: ChaCha20-Poly1305, AES-256-GCM, AES-128-GCM, over `aws-lc-rs`'s AEAD, QUIC header
    protection, digest, HMAC and HKDF;
  - the Web PKI's signature checks: those of `rustls`'s AWS-LC provider;
  - the generator: AWS-LC's, the same that draws the groups' key shares.
- **How it reaches the tests**: an integration test declares `mod backend;`; a unit test module in
  `src/` includes the same file (`include!`) under `use crate as cygnus_core;`. A crate of its own
  would not serve the unit tests: compiled against the library without `cfg(test)`, it would give
  them a second `cygnus-core`, whose traits are not theirs. `cygnus-sntrup761`'s handshake test includes
  the file from `cygnus-core`'s tests.
- **Why AWS-LC**: the maintainer's word (constitution III): the tests use AWS-LC with X25519MLKEM768.

## R9 — `cygnus-sntrup761`

- **Decision**: a workspace crate, `crates/cygnus-sntrup761`, MPL-2.0, `publish = false` until the
  maintainer says otherwise. `tls/kx.rs` moves into it unchanged in its construction; its public type,
  `Sntrup761X25519`, is built with `new(group, random)` — the TLS group number the backend chooses
  (`GROUP`, 0xFE31, offered as the private-use number cygnus has used) and a `&'static dyn Random` — and
  implements `KeyExchange`. Its tests: the known answers and refusals moved from `tls/kx/tests.rs`,
  and a handshake between two endpoints whose only group it is.
- **Why the generator, not the backend**: a key exchange needs only to draw; taking `Random` lets a
  backend hand it its own generator, and the crate needs nothing else of a backend.

## R10 — The configuration

- **Decision**: the table `[endpoint.crypto]` and the options `peers` and `group` leave; every table
  already refuses an unknown key, so an older file that still names them is refused, naming
  `endpoint.crypto`.

## R11 — SC-004 checked on every run

- **Decision**: `tests/contracts/cargo-deps.sh` refuses, outside the development dependencies of every
  manifest, a backend crate (`aws-lc-rs`, `aws-lc-sys`, `ring`) and a feature that turns one on
  (`aws_lc_rs`, `aws-lc-rs`, `ring`, `tls-aws-lc-rs`, `tls-ring`, `tls-ring-ml-kem`) — the rule that
  already holds the relay server to the tests, widened. `cygnus-core`'s closed list loses `sntrup761`,
  `curve25519-dalek` and `getrandom`; its development list gains `rustls` and `aws-lc-rs`;
  `cygnus-sntrup761` gets closed lists of its own, its pin `sntrup761@=0.4.0` moving with it.
- **Why the manifest, not the lock**: the lock does not tell a development edge from another; the
  manifests do, and R1's `cargo tree` shows the default graph that follows from them.

## R12 — The version

- **Decision**: `cygnus-core` 0.2.0. `bind`'s and `bind_with`'s signatures, `Options`, the `tls`
  module's public types and `random::OsRandom` change or go: a breaking change, a minor release before
  1.0. It is published only on the maintainer's word.
