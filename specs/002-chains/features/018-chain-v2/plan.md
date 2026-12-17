# Implementation Plan: Chain v2

**Branch**: `feature/018-chain-v2` | **Specification**: [002-chains](../../spec.md), with [005-configuration](../../../005-configuration/spec.md) and [003-membership](../../../003-membership/spec.md)

**Input**: the open deviations 002 FR-002, FR-007, FR-010, FR-011, FR-012, FR-013 and 005 FR-004
(design review D24, D25), and the maintainer's decisions of 2026-12-16, below

## Summary

A chain's links become COSE_Sign1 messages over CBOR Web Token claims: the subject's key in a
confirmation claim, the issuer's key, an identifier, the roles and groups the subject holds, and, for
an issuer, the depth below it and what it may grant. cygnus reads them with a strict, deterministic
CBOR reader of its own, verifies every signature strictly over COSE's signature structure, and
validates a chain against an authority by the rules of the specification: only a key holding the role
`issuer` signs below it, within the depth its own link grants, and no link grants more than its
issuer holds. A validated path gives the keys from the leaf to the authority, the identifier of every
link on it, and the roles and groups the leaf holds. A chain is read from its CBOR bytes or from its
text armour, which is how a configuration names it. Links state no time: they do not expire, and
`cygnus-core` reads no clock. The repository's tooling writes the links in POSIX `sh`, and openssl
signs them.

## Philosophy and Goals

- **G3 — The owner decides who is in**, through **T3**: a chain states, under the owner's root, which
  roles and groups a key holds and who may issue below it; a member cannot mint members, by
  construction.
- **G7 — Secure and private by default**, through **T8**: delegation bounded by the chain itself, one
  form for every link, every signature verified strictly before any policy sees a chain.
- **G5 — A foundation, not a product**, through **T4** and **T7**: links in public standards, made by
  any tool that signs the same bytes; `cygnus-core` validates, and leaves to the admission policy what
  the roles and groups are for.

## Design Questionnaire

Asked of the maintainer, and answered (2026-12-16).

| # | Question | Answer |
|---|---|---|
| Q1 | A link on an open connection's path passes its end of validity: end the connection then, or only refuse new ones? | Neither: **expiry is dropped entirely**. A useful time of validity would have to outlast every connection and every renewal — a year or more —, which protects little; revocation ends trust. Links carry no time claim; US4 and FR-014 leave 002; constitution 8.0.0, Principle V: trust ends by revocation, never by age |
| Q2 | Where the time comes from: a `Clock` the application hands in, or the host's clock, unreadable before a floor | Moot with Q1: **`cygnus-core` reads no clock**. Kept for whenever a clock is needed: the floor would be the later of the build's time and a date written in `build.rs`, so a build on a host whose clock has not synchronised still gets a sound floor |
| Q3 | The private claims are named `lx-*`, after cygnus's former name | **`cy-*`**, in 002 and 003 |
| — | The maintainer asked whether wincode could replace CBOR (no_std, speed) | **COSE/CWT with cygnus's own strict decoder**. wincode writes bincode's layout: no standard behind it, no guarantee of one encoding, `unsafe` placement writes, pre-1.0; and a link is read once per connection, where the Ed25519 check outweighs any decoding. no_std across cygnus, egregora and merkv is a future study; the reader may use `alloc` and `std` |

Settled by the principles, without a question:

- **The reader is cygnus's own** (Principle XI): a strict reader of the CBOR subset a link uses —
  definite lengths, shortest heads, map keys in their deterministic order, no duplicate, no other major
  type —, about as long as the glue a crate would need, and a crate such as `coset` neither refuses
  every other encoding nor every unknown claim. base64 for the armour is cygnus's own too. No
  dependency enters.
- **Ed25519 stays ed25519-dalek, verified strictly** (`verify_strict`), as today.
- **What a link may grant downward is bounded like what it holds**: a link's own `cy-grants` must lie
  within its issuer's, or a sub-issuer could grant what it was never let grant — the constitution's
  "nothing a key grants exceeds what it holds" (Principle V). FR-013's text says so explicitly.
- **The empty chain** — a node whose own key is an authority — is the empty CBOR array; the armour
  and the configuration hold one to four links, and the configuration names none for an authority.
- **The fuzzer of SC-004 is a seeded mutation fuzzer in the native suite**, over the test set's chains:
  `cargo-fuzz` needs a nightly Rust and libFuzzer, outside the one pinned build image.
- **The admission message carries the chain's bytes**, after its kind and a two-byte length; the
  network joins it in the access-rules work (004 FR-004).

## Technical Context

**Crates affected**: `cygnus-core` — `chain/` (rewritten: `mod.rs`; new `cbor.rs`, `armour.rs`;
`tests.rs`), `transport/admit.rs` and `error.rs` (the admission message's framing, its errors),
`config/toml.rs` and its tests (the chain as its armour), `identity/` (what only the 128-byte links
used), every test that reads the test set's chains.

**New dependencies**: none.

**Wire**: links and chains change form; the admission message carries a v2 chain. A node of this
branch and one of `master` refuse each other's chains as garbled.

**Cryptography**: none added. Ed25519, strictly, over the COSE signature structure.

**Tooling**: `scripts/chain.sh` writes CBOR in POSIX `sh` — hexadecimal built by functions, turned to
bytes by `printf` — and signs with openssl; roles, groups, depth and grants are options of `issue` and
`sign`; the chain file is its armour.

**Tests**: every rule of validation broken by a chain of the test set, refused with its reason
(SC-001, SC-003); four links validated in under 2 ms (SC-002); a seeded mutation fuzzer (SC-004); the
armour and the bytes read to the same chain; the configuration's armour.

## Standards Consulted

`CYGNUS_STANDARDS_DIR` is not set on this host: every citation carries `(clause not verified)`.

| ID | Clauses | Text checked | What it decides in this plan |
|---|---|---|---|
| RFC-9052 | §4.2 COSE_Sign1, §4.4 signature structure | no — clause not verified | the envelope and the bytes signed |
| RFC-9053 | §2.2 EdDSA, §7.2 OKP keys | no — clause not verified | algorithm `-8`; the subject's key `{1: 1, -1: 6, -2: key}` |
| RFC-8392 | §3.1.7 `cti` | no — clause not verified | the link's identifier, claim `7` |
| RFC-8747 | §3.1 `cnf`, `COSE_Key` | no — clause not verified | the subject's key, claim `8` |
| RFC-8949 | §4.2.1 core deterministic encoding | no — clause not verified | one form: shortest heads, definite lengths, keys in bytewise order |
| RFC-9596 | §2 the `typ` header | no — clause not verified | `cygnus-link-v2` in the protected header, key `16` |
| RFC-4648 | §4 base64 | no — clause not verified | the armour's alphabet and padding |
| RFC-7468 | §2, §3 | no — clause not verified | the armour's lines, as PEM's |
| RFC-8032 | §5.1.7 | no — clause not verified | strict verification |
| RFC-5280 | §4.2.1.9, §4.2.1.10, §6.1 | no — clause not verified | the failures the rules answer: issuer constraints, attenuation |

## Constitution Check

| Principle / rule | Verdict |
|---|---|
| I Transfer only | pass — cygnus validates; it makes no key and signs no link |
| V Independent authorities | pass — issuer role, depth and attenuation in the chain; trust ends by revocation (8.0.0) |
| IX Opaque library | pass — the CBOR reader and ed25519-dalek stay inside `chain/` and `identity/` |
| X Explicit errors | pass — each refusal names the link, its place and the rule |
| XI Distrust of packages | pass — no dependency added |
| XII The standards | pass — every byte from COSE, CWT, CBOR's deterministic encoding |
| XIII Event-driven | pass — no timer: nothing expires |

## Open Specification Deviations

| Specification | Requirement | What the code does today | Does this plan fix it? |
|---|---|---|---|
| `002-chains` | FR-002, FR-007, FR-010, FR-011, FR-012, FR-013 | 128-byte links over `cygnus-chain-v1` | yes |
| `005-configuration` | FR-004 | The chain as links in hexadecimal | yes |
| all others | as each row says | as each row says | no |

## Standards Deviations Found

None.

## Impact on the Living Specification

| Specification | Requirement | Change |
|---|---|---|
| `.specify/memory/constitution.md` | Principle V | 8.0.0: a link states no time; trust ends by revocation, never by age (Q1) |
| `specs/002-chains/spec.md` | US4, FR-014, the time claims, FR-013, rule 7, SC-001, assumptions | expiry removed (Q1); `lx-*` → `cy-*` (Q3) |
| `specs/002-chains/spec.md` | FR-011, FR-013, the bytes of a link | a chain of up to four links, none for an authority; what a link lets its subject grant lies within its issuer's grants; RFC-4648 and RFC-7468 for the armour |
| `specs/002-chains/spec.md` | FR-002, FR-007, FR-010, FR-011, FR-012, FR-013 | `[implemented]` |
| `specs/005-configuration/spec.md` | FR-004 | `[implemented]` |
| `specs/003-membership/spec.md` | the bytes of a revocation list | `lx-*` → `cy-*` (Q3) |
| `specs/007-lookup/spec.md` | edge cases | a record ends when its chain is revoked, not when it expires |
| `specs/standards.md` | `RFC-8392`; `RFC-4648` | no time claims; base64 added |
| `AGENTS.md`, `README.md` | the crate's line; "You decide who's in" | no expiry |

## Project Structure

```text
crates/cygnus-core/src/chain/mod.rs        # Link, Chain, ValidatedPath, Role, Roles, LinkId, Error; validation
crates/cygnus-core/src/chain/cbor.rs       # the strict reader, and the writer of the signature structure
crates/cygnus-core/src/chain/armour.rs     # base64 and the armour's lines
crates/cygnus-core/src/chain/tests.rs      # every rule broken, the fuzzer, SC-002
crates/cygnus-core/src/transport/admit.rs, error.rs   # the admission message's framing
crates/cygnus-core/src/config/toml.rs, tests.rs       # the chain as its armour
crates/cygnus-core/src/identity/           # what only the 128-byte links used
scripts/chain.sh                           # CBOR in sh, openssl signing, the test set
docs/chain.md docs/config.md README.md AGENTS.md
```

## Complexity Tracking

> Not needed: no violation to justify.
