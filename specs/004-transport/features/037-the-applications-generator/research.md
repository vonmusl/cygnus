# Research: Every random byte from the application's generator

**Plan**: [plan.md](plan.md) | **Specification**: [spec.md](../../spec.md)

## R1 — Where the generator enters the key exchange

- **Decision**: `KeyExchange::start(&self, random: &dyn Random)` and
  `respond(&self, peer: &[u8], random: &dyn Random)`; the default `respond` starts with that generator.
  The TLS adapter `tls::adapt::Group` holds the exchange and the endpoint's generator, both
  `&'static`, and `tls::Kept` keeps one adapter per pair, recognized by both pointers.
- **Rationale**: rustls's `SupportedKxGroup::start` takes no generator, so the adapter must hold it;
  the endpoint's backend is `&'static B` with `B: Random`, so the generator is `&'static dyn Random`
  for free. Keyed by the pair, two endpoints that share an exchange but not a generator never share an
  adapter (FR-041).
- **Alternatives considered**: each backend wiring its own generator into its exchanges (Q43 (b)) —
  the guarantee then rests on every backend's care; a generic parameter — `dyn KeyExchange` needs an
  object-safe method.

## R2 — `cygnus-sntrup761` and `cygnus-aws-lc` under the new interface

- **Decision**: `Sntrup761X25519::new(group)`, drawing from the generator each call is handed.
  `cygnus-aws-lc`'s X25519 becomes its own exchange over aws-lc-rs's agreement:
  `PrivateKey::from_private_key(&X25519, drawn)`, `compute_public_key`, `agree`; its X25519MLKEM768
  stays the TLS library's AWS-LC group, which ignores the generator handed (AD-12).
- **Rationale**: aws-lc-rs 1.19 builds an X25519 key from given bytes; it builds ML-KEM keys only from
  AWS-LC's generator (`kem::DecapsulationKey::generate`, `EncapsulationKey::encapsulate`), and AWS-LC's
  deterministic functions (`EVP_PKEY_keygen_deterministic`, `EVP_PKEY_encapsulate_deterministic`) are in
  an experimental header aws-lc-rs does not wrap (Q49).
- **Alternatives considered**: writing the hybrid in `cygnus-aws-lc` with X25519 from the generator —
  half the secrets still AWS-LC's, for a construction of its own (Q49 (b)).

## R3 — ML-KEM-768 in `cygnus-rustcrypto`

- **Decision**: RustCrypto's `ml-kem` 0.3.7, without its default features, with `hazmat`:
  `DecapsulationKey::<MlKem768>::from_seed(d ‖ z)` from 64 drawn bytes, its encapsulation key's bytes
  as the share; `EncapsulationKey::new(bytes)` — which fails a key that FIPS 203's modulus check
  refuses — then `encapsulate_deterministic(m)` from 32 drawn bytes; `decapsulate(ciphertext)`.
- **Rationale**: the maintainer's choice of RustCrypto for a program with no standard library
  (2026-12-31); the release the transport already locks, so a program carries one copy; both calls take
  their randomness as arguments, so no random-number crate is needed. Its page says it was never
  independently audited (AD-10).
- **Alternatives considered**: libcrux's `libcrux-ml-kem` 0.0.13 — formally verified in its portable
  code (its NEON code, which it picks on aarch64, is not), 31 more locked packages; the maintainer chose
  RustCrypto. Checked: on aarch64 libcrux turns its NEON code on by itself (`build.rs`), so calling its
  `portable` module would have been needed for the verified code.

## R4 — X25519 and the hybrid's layout

- **Decision**: curve25519-dalek's Montgomery form — `mul_base_clamped(k)`, `mul_clamped(k)` —, as
  `cygnus-sntrup761` uses it, with no x25519-dalek on top; the private key 32 drawn
  bytes, wiped when dropped; an all-zero secret refused. X25519MLKEM768 (0x11EC): the dialing end's
  share is ML-KEM-768's encapsulation key (1 184 bytes) then X25519's public key (32); the accepting
  end's the ciphertext (1 088) then its X25519 key (32); the secret ML-KEM's (32) then X25519's (32).
  X25519 alone is 0x001D.
- **Rationale**: TLS-MLKEM puts ML-KEM first for this group (unlike the two NIST-curve hybrids); RFC
  8446 §7.4.2 aborts on an all-zero X25519 secret. A share of any other length is refused before
  anything is computed.

## R5 — The suites

- **Decision**: ChaCha20-Poly1305 (0x1303, SHA-256, 32-byte key), AES-256-GCM (0x1302, SHA-384, 32),
  AES-128-GCM (0x1301, SHA-256, 16), with `cygnus-aws-lc`'s limits — AES-GCM 2^23 sealed and 2^52
  failed, ChaCha20-Poly1305 no limit on sealing (no key seals the 2^62 packets QUIC can number) and
  2^36 failed (RFC 9001 §6.6). The AEADs through `AeadInOut`'s detached
  calls, in place; header protection with ChaCha20 at the block the sample's first four bytes name and
  the nonce its other twelve, and with AES's block cipher over the sample; the key schedules with
  `sha2`, `hmac`'s `Hmac` and `hkdf`'s `Hkdf` (`extract`, `from_prk`, `expand_multi_info`).
- **Rationale**: the constitution's picks (FR-043), RFC 9001 §5.4.3–5.4.4.

## R6 — The backend's shape

- **Decision**: `RustCrypto<R: Random + Sync + 'static>`, holding the application's generator and its
  lists; `RustCrypto::recommended(random)` — X25519MLKEM768 then X25519, ChaCha20-Poly1305 then
  AES-256-GCM then AES-128-GCM —, `RustCrypto::new(random, exchanges, suites)` refused through
  `cygnus_core::backend::check`; `Exchange::get`, `Suite::get` for a backend of the application's own;
  `web_pki` left at its default: none. The application leaks or keeps it `'static` once, as with
  `cygnus-aws-lc`.
- **Rationale**: `Backend: Random`, so the backend is the generator; generic, so the generator's calls
  are static (Principle XVI). No Web PKI check (Q48): a relay is declared by its key, or the application
  adds checks of its own, which draw no random byte.

## R7 — The transport's own draws, and the hook

- **Decision**: what reaches the operating system in `cygnus-core`'s own build, read in the lock and in
  the sources: `getrandom` 0.4.3 — called by `rand` 0.10 (iroh, iroh-base, iroh-relay, iroh-dns, noq-proto,
  portmapper; its thread generator reseeds from it), by `tokio-websockets` (masking keys) and by
  `crypto-common`; no `getrandom` 0.2, no `ring`, no AWS-LC. With `--cfg getrandom_backend="custom"`,
  `getrandom` calls `__getrandom_v03_custom(dest, len)`, which the program defines once
  (`#[unsafe(no_mangle)] unsafe extern "Rust" fn …`). Left out, from the operating system through the
  standard library: the hash tables' keys (`RandomState`, which `foldhash` and `fastrand` seed from),
  tokio's scheduling, and the retries' jitter (`backon` through `fastrand`) — none protects a secret.
- **Rationale**: the one hook the transport's random-number library offers; nothing in iroh 1.7 takes a
  generator. A library that sets the flag sets it for no one downstream, so it is the application's to
  set; cygnus shows the ten lines.
- **Alternatives considered**: `getrandom_backend="extern_impl"` — nightly only; a macro in a cygnus crate
  that writes the function — `unsafe` in a crate's own code, for ten lines an application writes once.
- **What it cannot give**: "every drawn value repeats from run to run with a seeded generator" — the
  transport's tasks draw in an order the scheduler decides, and the standard library's keys come from
  the operating system; the same holds for any multi-threaded stack.

## R8 — The hook's test and its cost

- **Decision**: `crates/cygnus-rustcrypto/tests/generator.rs`, compiled only under
  `cfg(getrandom_backend = "custom")` (declared in the crate's `check-cfg`), with its own
  `__getrandom_v03_custom` over a test generator — ChaCha20's key stream under a fixed key, behind a
  lock, counting its bytes — which the backend draws from too; two endpoints connect, admit and carry a
  message; the hook's count and the backend's are both above zero. `tests/native.sh` runs it after the
  suites, with `RUSTFLAGS='--cfg getrandom_backend="custom"'` and `CARGO_TARGET_DIR=/target/hook`.
- **Rationale**: the flag changes every crate's build, so a target of its own keeps the main one fresh;
  built once, then reused (Q50).

## R9 — Vectors

- **Decision**: ML-KEM-768 from OpenSSL 3.5.10 — `openssl genpkey -algorithm ML-KEM-768 -pkeyopt
  hexseed:<d‖z>` and `openssl pkeyutl -encap -pkeyopt hexikme:<m>` —, written into the tests as the
  seeds, the SHA-256 of the key and the ciphertext, and the secret; X25519 from RFC 7748 §6.1; the suites
  from RFC 9001 Appendix A.1–A.3 (AES-128-GCM, the Initial packets) and A.5 (ChaCha20-Poly1305), and every
  suite against AWS-LC's — sealing, opening and masking the same bytes —;
  HKDF-SHA-256 from RFC 5869 Appendix A, HKDF-SHA-384 from `openssl kdf`, as `cygnus-aws-lc`'s tests take
  them.
- **Rationale**: an independent implementation for every primitive the crate computes, so a fault of
  RustCrypto's shows as a mismatch (AD-10's safeguard).
