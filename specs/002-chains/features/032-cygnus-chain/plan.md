# Implementation Plan: A maker of chains, cygnus-chain

**Branch**: `feature/032-cygnus-chain` | **Specification**: [002-chains](../../spec.md), with [003-membership](../../../003-membership/spec.md)

**Input**: the `[pending]` requirements this feature adds — `specs/002-chains` FR-014 and FR-015 and
`specs/003-membership` FR-016, all of the crate `cygnus-chain` —, with User Story 4 and SC-005 of both
domains.

## Summary

cygnus's chain format is its own, so its maker lives beside it, in a crate `cygnus-core` never depends
on: `cygnus-chain` makes Ed25519 key pairs from the random bytes of the application's backend, reads
and writes them as PKCS #8 in PEM as openssl does, signs links and revocation lists in the bytes specs
002 and 003 fix, and refuses before it signs whatever `cygnus-core` would refuse; what it gives,
`cygnus-core` has validated first. The bytes are those `scripts/chain.sh` makes with openssl for the
same keys, identifiers and claims: the tests make every link, list and key of the repository's test
set again and compare.

## Questionnaire of design decisions

| # | Question | Answer | From |
|---|---|---|---|
| Q28 | Where do signing and making chains live? | **A crate of the workspace of its own**, since the format is cygnus's own; `cygnus-core` still makes no key and signs no link (maintainer, 2026-12-29) | constitution 13.2.0 |
| Q31 | What does it make? | **All of it**: key pairs from the backend's generator, links, revocation lists; byte for byte what `chain.sh` makes, and validated by `cygnus-core` (maintainer) | [R1](research.md) |
| Q32 | When? | After the lighter connections, with a constitution MINOR; released beside `cygnus-core` 0.3.0 on the maintainer's go (maintainer) | — |

## Technical Context

**Crates affected**: `cygnus-chain` (new, `crates/cygnus-chain/`, version 0.1.0 of its own, to be
published); `cygnus-core` unchanged.

**New dependencies**: none in the lock but the crate itself (443 → 444). `cygnus-chain` takes
`cygnus-core` (its types, its randomness interface, its validator), `ed25519-dalek` (the identity's
implementation, Principle III), `zeroize` and `thiserror`, all already locked at the versions
`cygnus-core` takes. No dev-dependency: the tests read the throwaway set `scripts/chain.sh` writes, and
run openssl, both already in the build image.

**Wire and disk formats**: none new — a link (spec 002), a revocation list (spec 003), a private key as
PKCS #8 in PEM, exactly as openssl writes one (48 bytes of DER).

**Cryptography**: Ed25519 signatures with ed25519-dalek, deterministic (RFC 8032); every random byte —
a seed, an identifier — from the application's backend through `cygnus_core::random::Random`.

**Tests**: `crates/cygnus-chain/src/tests.rs` — every link and list of the test set made again, byte
for byte; every key read and written again; a root, an anchor and a member made and validated; each
refusal of the tables before anything is signed; a key read back by `cygnus-core` and by openssl.

**Constraints**: no clock, no file, no I/O in the crate (Principles I, XV): bytes and text in, bytes
and text out, the application keeps them.

## Standards Consulted

`CYGNUS_STANDARDS_DIR` is not set on this machine: no clause below was checked against its text.

| ID | Clauses | Text checked | What it decides in this plan |
|---|---|---|---|
| `RFC-8949` | §4.2.1 | no — clause not verified | Shortest heads, definite lengths, map keys in the order of their encoded bytes |
| `RFC-9052` | §4.2, §4.4 | no — clause not verified | COSE_Sign1 and the signature structure |
| `RFC-8032` | §5.1.5, §5.1.6 | no — clause not verified | A key from its 32-byte seed; deterministic signatures |
| `RFC-5958` | §2 | no — clause not verified | OneAsymmetricKey, version 0, no attribute, no public key: openssl's form |
| `RFC-8410` | §7 | no — clause not verified | Ed25519's identifier 1.3.101.112, the private key an OCTET STRING in the OCTET STRING |
| `RFC-7468` | §10 | no — clause not verified | `PRIVATE KEY` lines, base64 in lines of 64 |

## Philosophy and Goals

This feature serves **G3** (the owner decides who belongs) through **T2** and **T3**: an owner who runs
its network's authority makes its chains in its own program, with its own backend's randomness, and
keeps them where it chooses; and **G5** through **T7**: the format cygnus defines comes with its maker,
so no application writes it again.

## Constitution Check

*Before Phase 0, and again after the questionnaire's answers: both pass.*

| Principle or rule | Verdict |
|---|---|
| I Transfer only | pass — `cygnus-core` makes no key and signs no link; `cygnus-chain` keeps and writes nothing |
| III The cryptography is the application's | pass — Ed25519 is the identity's ed25519-dalek; every random byte is the backend's |
| V Independent authorities | pass — the maker shares no code with the validator, refuses what it would refuse, and is proven byte for byte against `chain.sh` |
| IX An opaque library | pass — ed25519-dalek named in `cygnus-chain` alone; its interface speaks `cygnus-core`'s types |
| X Explicit errors | pass — each refusal a typed error naming what was refused |
| XI Distrust of packages | pass — no package enters the lock |
| XV Ready for a microcontroller | pass — no I/O, no clock; `std` only through `cygnus-core` |
| XVI Zero-cost | pass — the randomness generic (`R: Random + ?Sized`), no allocation beyond the bytes made |
| Hard rule 3 | pass — no key pair made and no link signed by `cygnus-core` |

## Project Structure

```text
crates/cygnus-chain/
├── Cargo.toml          # cygnus-core, ed25519-dalek, zeroize, thiserror; version 0.1.0
├── LICENSE             # → ../../LICENSE
├── README.md
└── src/
    ├── lib.rs          # the crate's page, its interface, Error
    ├── cbor.rs         # the deterministic CBOR writer
    ├── key.rs          # KeyPair: generate, seed, PKCS #8 in PEM
    ├── link.rs         # Statement, Issuing, issue
    ├── list.rs         # Revocations, revoke
    └── tests.rs
Cargo.toml              # the member
tests/contracts/cargo-deps.sh, wrapped-libraries.sh   # its closed list; ed25519-dalek its own
docs/chain.md, docs/access.md, docs/organization.md, README.md   # the maker beside the script
```

## Complexity Tracking

None.
