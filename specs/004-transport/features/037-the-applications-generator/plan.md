# Implementation Plan: Every random byte from the application's generator

**Branch**: `feature/037-the-applications-generator` | **Specification**: [004-transport](../../spec.md)

**Input**: the five `[pending]` requirements of `specs/004-transport` the maintainer opened on
2026-12-31 — FR-032 (`cygnus-core`), FR-042 (`cygnus-sntrup761`), FR-043 (`cygnus-aws-lc`), FR-045
and FR-046 (`cygnus-rustcrypto`) —, with User Story 7's scenarios 6 and 7, its new edge case, SC-008,
SC-009, AD-06 narrowed and AD-10 to AD-12.

## Summary

An application must be able to draw every random byte of its program from its own generator. Three
things stand in the way today, and this feature removes what cygnus can remove on the transport as
released:

1. **The interface.** A key exchange draws from a generator it holds, or from its library's.
   `cygnus-core` now hands the endpoint's generator — the backend's — to every exchange it starts and
   every share it answers (`KeyExchange::start(random)`, `respond(peer, random)`), so that no exchange
   keeps one of its own. `cygnus-sntrup761` and `cygnus-aws-lc` follow; `cygnus-aws-lc`'s X25519 takes
   its private key from it, and its X25519MLKEM768 stays AWS-LC's (AD-12).
2. **A backend that can.** `cygnus-rustcrypto`, in Rust alone and RustCrypto's alone: ML-KEM-768 from a
   drawn seed and an encapsulation from drawn bytes, X25519 from a drawn key, ChaCha20-Poly1305 and
   AES-GCM, SHA-2 with HMAC and HKDF; the same picks and profile as `cygnus-aws-lc`; no generator
   shipped — it is built with the application's —; no Web PKI check; no standard library.
3. **The transport's own draws.** iroh and its QUIC stack draw from `getrandom` 0.4, directly or through
   `rand` 0.10, whose generators it seeds. `getrandom`'s custom backend, set when the program is built,
   sends every such draw to a function the program defines: `cygnus-rustcrypto`'s page shows the
   function, and a test builds a program that sets it, connects, admits and exchanges messages with the
   transport's draws counted.

## Questionnaire of design decisions

All answered by the maintainer on 2026-12-31.

| # | Question | Answer | From |
|---|---|---|---|
| Q42 | The backend | A new crate in Rust alone, every secret from the generator handed; cygnus-aws-lc stays | FR-045 |
| Q43 | Who hands the generator | `cygnus-core`, to every exchange; `cygnus-core` 0.4.0 | FR-032 |
| Q44 | The transport's own draws | `getrandom`'s hook, shown and tested; AD-06 narrowed | FR-046 |
| Q45 | AES-128-GCM for the Initial packets alone | No gate: the 2026-12-26 decision stands | AD-05 |
| Q46 | A stable wire | Frozen bytes and vectors for cygnus's own layers, in a later feature | — |
| Q47 | The crate's name | `cygnus-rustcrypto` | FR-045 |
| Q48 | Web PKI checks in it | None: relays declared by their key; an application adds its own checks | FR-045 |
| Q49 | `cygnus-aws-lc`'s hybrid | AWS-LC's group, its secrets from AWS-LC's generator, written (AD-12) | FR-043 |
| Q50 | The hook's test | A stage of its own in the full suite, built once in a target of its own | FR-046 |
| Q51 | The release | Right after this feature, on the maintainer's go | — |
| — | ML-KEM's implementation | RustCrypto's `ml-kem`, not libcrux: RustCrypto is cygnus's choice for a program with no standard library, one family of implementations (the maintainer, 2026-12-31) | FR-045, AD-10 |

## Technical Context

**Crates affected**: `cygnus-core` (`backend`: the two signatures; `tls`: the group adapter holds the
endpoint's generator, kept per exchange and generator; `random`: its page); `cygnus-sntrup761` (the
generator leaves its constructor); `cygnus-aws-lc` (X25519 of its own over AWS-LC's agreement, the
hybrid kept); `cygnus-rustcrypto` (new); `tests/native.sh` (the hook's stage); the contracts.

**New dependencies**: `cygnus-rustcrypto`'s own — `ml-kem` 0.3.7, `curve25519-dalek` 5, `aes-gcm` 0.11
(AES's block through it), `chacha20` 0.10 and `sha2` 0.11, which the transport or the identity already
locks; `chacha20poly1305` 0.11 (with `poly1305` 0.9), `hmac` 0.13 and `hkdf` 0.13, new. The lock goes from
444 packages to 449. Its tests take
`tokio`, `getrandom` 0.4 (to name the hook's error type) and `cygnus-aws-lc` (the hybrid agreed with
AWS-LC's). `cygnus-core`'s own build is unchanged.

**Interface**: `KeyExchange::start(&self, random: &dyn Random)` and `respond(&self, peer, random)` —
breaking, `cygnus-core` 0.4.0 at the release. `Sntrup761X25519::new(group)` — breaking,
`cygnus-sntrup761` 0.3.0. `cygnus-aws-lc` 0.3.0 follows `cygnus-core`. `cygnus-rustcrypto` 0.1.0:
`RustCrypto<R>` (`recommended(random)`, `new(random, exchanges, suites)`), `Exchange`, `Suite`.

**Tests**: `cygnus-core` — a key exchange of the tests is handed the endpoint's generator, the very
object, on both ends of a handshake; a failing generator fails the handshake. `cygnus-rustcrypto` —
ML-KEM-768 key pairs and encapsulations against OpenSSL 3.5's for the same seeds and bytes, X25519
against RFC 7748 §6.1, the hybrid's layout and its refusals, the suites against RFC 9001 Appendix A and
AWS-LC's, HKDF against RFC 5869 and OpenSSL; the same bytes give the same shares; handshakes on the
profile, on lists of its own, and against `cygnus-aws-lc` from either end; the hook's test.

**Constraints**: no generator in any backend crate but `cygnus-aws-lc`'s AWS-LC one; no `unsafe` in any
crate's own code (the hook's function lives in a test, as it would in an application); no standard
library in `cygnus-rustcrypto`; the disk of the reference board (the hook's target is about 2 GB).

## Standards Consulted

`CYGNUS_STANDARDS_DIR` is not set on this machine: no clause below was checked against its text; the
vectors were taken from the RFCs on rfc-editor.org and from OpenSSL 3.5.10.

| ID | Clauses | Text checked | What it decides in this plan |
|---|---|---|---|
| `FIPS-203` | §7.1–7.3 | no — clause not verified | ML-KEM-768's key pair from d‖z, its encapsulation from m, the check of an encapsulation key |
| `TLS-MLKEM` | §3, §4 | no — clause not verified | 0x11EC: the client's share ML-KEM-768's key then X25519's, the server's the ciphertext then X25519's, the secret ML-KEM's then X25519's |
| `RFC-7748` | §5, §6.1 | no — clause not verified | X25519 and its vectors; the all-zero secret refused |
| `RFC-8446` | §7.4.2, §B.4 | no — clause not verified | An all-zero X25519 secret aborts; each suite's hash and key length |
| `RFC-9001` | §5.3, §5.4, §6.6, Appendix A | no — clause not verified | The suites' packet protection, header masks and limits, and their vectors |
| `RFC-8439` | §2.8 | no — clause not verified | ChaCha20-Poly1305, held to RFC 9001 A.5's vector and to AWS-LC's |
| `RFC-5869` | Appendix A | no — clause not verified | HKDF's vectors |
| `LIT-GETRANDOM` | custom backend | no — clause not verified | The hook's name, signature and how a program sets it |

## Philosophy and Goals

This feature serves **G7** (security without compromise) through **T8**: one ephemeral secret drawn
from a generator the application does not trust is enough to expose a session, so every secret comes
from the one it chose; **G2/G3** (the owner decides) through **T3**: where randomness comes from is the
owner's decision, not a library's; and **G5** (any device) through **T7**: the backend builds with no
standard library, down to a microcontroller.

## Constitution Check

*Before Phase 0, and again after research: both pass.*

| Principle or rule | Verdict |
|---|---|
| III The cryptography is the application's | pass — `cygnus-core` still implements none; it hands the backend's generator on (13.4.0); `cygnus-rustcrypto` ships no generator |
| IV Audited first | pass with deviations — ML-KEM, SHA-2, HMAC, HKDF and X25519 without a public audit enter by the maintainer's decision (Q42, 2026-12-31), written as AD-10; the hybrid's layout as AD-11 |
| IX Wrapped | pass — `cygnus-rustcrypto` names only what it wraps (`wrapped-libraries.sh`) |
| X Explicit errors | pass — a failing generator, a share of the wrong length, a key that fails FIPS 203's check, an all-zero secret: each a `CryptoError` naming it |
| XI Distrust of packages | pass — six packages enter the lock, each named in the closed list with its reason; no random-number crate is a dependency |
| XV Ready for a microcontroller | pass — `cygnus-rustcrypto` is `no_std` with `alloc` |
| XVI Zero-cost | pass — the backend is a static generic over the application's generator; the adapter holds two references |
| Hard rule 1 | pass — no cryptography in `cygnus-core` |
| Hard rule 2 | pass — the unaudited implementations enter by the maintainer's decision |
| Hard rule 17 | pass — this closes `cygnus-core`'s, `cygnus-sntrup761`'s, `cygnus-aws-lc`'s and `cygnus-rustcrypto`'s rows |

## Open Specification Deviations

The five rows this feature opened and closes. `cygnus-relay`'s 7 and `cygnus-vpn`'s 36 belong to other
crates and wait (the maintainer, 2026-12-30: `cygnus-vpn` after egregora and merkv).

## Project Structure

```text
crates/cygnus-core/src/backend/mod.rs       # start(random), respond(peer, random)
crates/cygnus-core/src/backend/tests.rs     # the tests' exchange follows
crates/cygnus-core/src/tls/adapt.rs         # Group { exchange, random }
crates/cygnus-core/src/tls/mod.rs           # groups kept per (exchange, generator)
crates/cygnus-core/src/tls/tests.rs         # the exchange is handed the endpoint's generator
crates/cygnus-core/src/random/mod.rs        # its page: handed to every exchange; the hook
crates/cygnus-core/tests/backend/mod.rs     # the tests' backend follows
crates/cygnus-sntrup761/src/lib.rs          # new(group); draws from the generator handed
crates/cygnus-aws-lc/src/lib.rs             # X25519 from the generator handed; the hybrid AWS-LC's
crates/cygnus-rustcrypto/                   # the new backend: src/lib.rs, src/exchange.rs,
                                            # src/suite.rs, src/tests.rs, tests/handshake.rs,
                                            # tests/generator.rs, README.md
tests/native.sh                             # the hook's stage, a target of its own
tests/contracts/cargo-deps.sh               # cygnus-rustcrypto's lists; ceiling 449
tests/contracts/wrapped-libraries.sh        # what cygnus-rustcrypto wraps
docs/backend.md, docs/organization.md, README.md
```

## Complexity Tracking

| What | Why |
|---|---|
| A second target directory for one test (about 2 GB) | The hook is a compiler flag that changes every crate; the alternative, a hook nobody tests, leaves FR-046 unproven (the maintainer, Q50) |
| `unsafe` in one test file | The hook is an `extern` function the program defines with `#[unsafe(no_mangle)]`; it lives in the test, as it lives in an application, never in a crate's own code |
