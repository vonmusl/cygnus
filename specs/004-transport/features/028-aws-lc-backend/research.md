# Research: A backend on AWS-LC

**Feature**: `feature/028-aws-lc-backend` · **Plan**: [plan.md](plan.md)

Each decision answers a question of the plan's questionnaire, or one the specification leaves to the
design, with why and what else was weighed.

---

## R1 — A crate of its own, implementing cygnus-core's interfaces

- **Decision** (maintainer, 2026-12-26): `cygnus-aws-lc`, a crate of the workspace, published, depending
  on `cygnus-core`; `cygnus-core` never depends on it. It implements `cygnus-core`'s backend interfaces —
  `Backend`, `KeyExchange`, `CipherSuite`, `KeySchedule`, `Aead`, `HeaderProtection`, `WebPki`, `Random`
  — as any application's backend does; the application hands it to `bind` like any other.
- **Why**: one published backend for every crate built on cygnus — egregora's and merkv's tests,
  `cygnus-vpn` and `cygnus-relay` — instead of a copy in each; and the guarantee stays checkable at a
  crate's boundary: `cygnus-core` holds no cryptography (constitution 13.1.0, Principle III).
- **Alternatives**: optional features of `cygnus-core` — declined: the boundary becomes a `cfg` line,
  and a feature any crate of a build turns on is on for all of it, past the application's reach.

## R2 — What it offers: the constitution's picks, nothing else

- **Decision** (maintainer): the key exchanges X25519MLKEM768 and X25519; the suites ChaCha20-Poly1305
  (`0x1303`), AES-256-GCM (`0x1302`) and AES-128-GCM (`0x1301`), each with RFC 9001 §6.6's limits; every
  signature check of AWS-LC the Web PKI uses — a relay's certificate is whatever its authority signed;
  AWS-LC's generator.
- **Why**: what Principle III recommends — a post-quantum exchange beside a classical half, Bernstein's
  primitives where the choice is free, a 256-bit cipher — and the AES-128-GCM QUIC's Initial packets
  need. An application that wants another primitive writes it, through the same interfaces.

## R3 — The profile, and lists of the application's own

- **Decision** (maintainer): `AwsLc::recommended()` — one for the process — gives X25519MLKEM768 then
  X25519, and ChaCha20-Poly1305, AES-256-GCM, then AES-128-GCM; `AwsLc::new(exchanges, suites)` takes
  the application's lists of `Exchange` and `Suite`, in its order, and refuses, naming why, a list that
  is empty, a value named twice, or suites without AES-128-GCM — with `cygnus-core`'s own
  `backend::Refused`, from `backend::check`, the judgement an endpoint makes of any backend: one rule,
  written once. Each piece is also public on its own —
  `Exchange::get`, `Suite::get`, `web_pki()`, the generator `Generator` — so an application composes a
  backend of its own type from them and others (the sntrup761 hybrid, say).
- **Why**: nothing is chosen unless the application names it; and the same pieces serve an application
  whose backend is partly its own.
- **Lifetime**: the endpoint takes `&'static B`; the profile is a static, and an application keeps what
  `new` gives it for the process (a `static` or a leaked box).

## R4 — Its pieces come from AWS-LC and rustls's AWS-LC group, written by none of cygnus

- **Decision**: X25519MLKEM768 and X25519 are rustls's own groups over AWS-LC (`rustls::crypto::
  aws_lc_rs::kx_group`), given `cygnus-core`'s interface; the suites, their key schedules and the Web PKI's
  checks are AWS-LC's primitives (`aws_lc_rs::{aead, quic, digest, hmac, hkdf}`), and the checks' table is
  rustls's over AWS-LC.
- **Why**: the hybrid's combination — the order of the shares, the secret's — is a construction;
  Principle III lets the repository write one, the sntrup761 hybrid, and this crate writes none. rustls's
  is interoperated and tested across the TLS world.
- **Code**: what `cygnus-core`'s tests' backend already does (`crates/cygnus-core/tests/backend/mod.rs`),
  without its counting and without the groups only its refusal tests need.

## R5 — cygnus-core's own tests keep their backend

- **Decision**: `cygnus-core`'s tests keep their own backend file.
- **Why**: a unit test of `cygnus-core` cannot depend on a crate that depends on `cygnus-core` — it would
  build a second `cygnus-core` whose types are not the tested one's —, and the tests need what the crate
  does not offer on purpose: SECP256R1 and ML-KEM-768 alone, to show what is refused, and wrappers that
  count what a handshake agreed.

## R6 — Dependencies

- **Decision**: `cygnus-core` (path and version 0.2, no default feature), `aws-lc-rs` 1.19 (no default
  feature; `aws-lc-sys`, `prebuilt-nasm`), `rustls` 0.23 (no default feature; `std`, `aws_lc_rs`),
  `zeroize` 1.9; for the tests, `tokio`. All already in the lock as `cygnus-core`'s development
  dependencies: the lock gains the one new crate, 442 → 443.
- **Contracts**: `cargo-deps.sh` gives the crate closed lists of its own, and lets AWS-LC and the
  features that turn it on into its manifest alone; `wrapped-libraries.sh` lets it name `aws_lc_rs` and
  `rustls`, and nothing else.
- **Not now** (maintainer): AWS-LC's FIPS build, which needs CMake and Go in the build image.

## R7 — How it is proven

- **Decision**: unit tests: the profile's order; each list refused as the requirement says, and
  `cygnus_core::backend::check` passing the profile and every accepted list; the key schedules against
  RFC 5869's HKDF vectors (SHA-256) and OpenSSL 3's HKDF on the same inputs (SHA-384; RFC 5869 gives
  none), and the suites against RFC 9001 Appendix A — the Initial secrets and keys, both masks, the
  server's Initial sealed, the ChaCha20-Poly1305 short packet —, so that each suite's number, key, hash
  and header protection are the right ones together. A handshake test (`tests/handshake.rs`): two endpoints on the profile connect,
  agreeing X25519MLKEM768 and ChaCha20-Poly1305 — told by counting wrappers around the crate's own
  pieces, in the test —; an endpoint on lists of its own (X25519 and AES-256-GCM) connects to one on the
  profile and agrees those (004 User Story 7, scenario 5).
