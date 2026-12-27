# Implementation Plan: A backend on AWS-LC

**Branch**: `feature/028-aws-lc-backend` | **Specification**: [spec.md](../../spec.md)

**Input**: the one `[pending]` requirement this feature adds to `specs/004-transport` — FR-043,
`cygnus-aws-lc` —, with User Story 7's scenario 5.

## Summary

A crate of its own, `cygnus-aws-lc`, puts AWS-LC behind `cygnus-core`'s backend interfaces with what
the constitution recommends and nothing else: X25519MLKEM768 and X25519, ChaCha20-Poly1305 and
AES-256-GCM, and the AES-128-GCM of QUIC's Initial packets. An application takes its one profile by
name, lists its own from those, or composes a backend of its own type from the crate's pieces.
`cygnus-core` never depends on it, and no build that does not ask for it compiles it. It is what
`cygnus-core`'s tests' backend already is, made public: egregora's and merkv's tests and cygnus's own
applications take it from crates.io instead of copying it.

## Questionnaire of design decisions

| # | Question | Answer | From |
|---|---|---|---|
| 1 | Features of `cygnus-core`, or crates of their own? | **Crates**: `cygnus-sntrup761` stays, `cygnus-aws-lc` is new; both implement `cygnus-core`'s traits, which stay the only coupling (maintainer, 2026-12-26) | [R1](research.md) |
| 2 | Which key exchanges and suites? | **The constitution's picks only** (maintainer) | [R2](research.md) |
| 3 | A named profile, or lists only? | **One named profile**, called explicitly; lists of the application's own from the same pieces (maintainer) | [R3](research.md) |
| 4 | AWS-LC's FIPS build? | **Not now** (maintainer) | [R6](research.md) |
| 5 | Who writes X25519MLKEM768's combination? | rustls, over AWS-LC; the crate writes none | [R4](research.md) |
| 6 | Do `cygnus-core`'s tests switch to the crate? | No: they cannot depend on it, and need more than it offers | [R5](research.md) |

## Technical Context

**Crates affected**: `cygnus-aws-lc` (new, `crates/cygnus-aws-lc`); the workspace's manifest and lock.
`cygnus-core` is untouched.

**New dependencies**: none new to the lock — `aws-lc-rs` and `rustls` with AWS-LC, today
`cygnus-core`'s development dependencies, and `zeroize`, one of its own, become this crate's own
([R6](research.md)).

**Wire and disk formats**: none; the TLS groups and suites are the standard ones.

**Cryptography**: AWS-LC (a FIPS 140-3 validated module; ML-KEM from mlkem-native, formally verified),
through aws-lc-rs, and rustls's X25519MLKEM768 over it — audited and interoperated; no Accepted
Deviation.

**Hosts and networks**: two endpoints on loopback in the build image, no route out.

**Tests**: the crate's unit tests (`src/tests.rs`) and its handshake test (`tests/handshake.rs`); the
contracts `cargo-deps.sh` and `wrapped-libraries.sh`, proven on their fixtures first.

**Performance goals**: none new; the suites are those `cygnus-core`'s tests already run on.

**Constraints**: no primitive and no construction of the crate's own; nothing chosen unless the
application names it.

## Standards Consulted

`CYGNUS_STANDARDS_DIR` is not set on this machine: no clause below was checked against its text.

| ID | Clauses | Text checked | What it decides in this plan |
|---|---|---|---|
| `LIT-AWS-LC` | its documentation | no — clause not verified | The primitives and the generator |
| `RFC-8446` | §4.2.7, §B.4 | no — clause not verified | The group and suite numbers |
| `RFC-9001` | §5.3, §5.4, §6.6, Appendix A | no — clause not verified | The suites' header protection, their limits, the Initial's known answer |
| `RFC-5869` | Appendix A | no — clause not verified | The key schedules' known answers |

## Philosophy and Goals

This feature serves **G5** (a foundation anyone builds on) through **T7** (simple and layered): one
backend, written once behind `cygnus-core`'s interfaces, serves every crate and application on cygnus;
and **G7** (security without compromise) through **T8**: what the constitution recommends is offered
ready, from an audited library, and nothing weaker.

## Constitution Check

*Before Phase 0, and again after Phase 1: both pass.*

| Principle or rule | Verdict |
|---|---|
| III The cryptography is the application's; rule 1 | pass — `cygnus-core` unchanged; the crate is one an application names, never a default (13.1.0) |
| IV Audited implementations | pass — AWS-LC and rustls's group; no unaudited code |
| IX Opaque library | pass — the crate speaks `cygnus-core`'s types; it names `aws_lc_rs` and `rustls`, nothing else |
| XI Distrust of packages | pass — no package new to the lock; closed lists for the crate |
| XIII Explicit errors | pass — a refused list names why |
| XV Microcontroller | pass — the crate is one choice among backends; AWS-LC is C, and an application on a device without it writes another |
| XVI Zero cost | pass — every object made once and kept for the process; no dispatch the interface does not already have |
| Rules 9–13 (code shape) | pass by review |
| Rules 22, 23 (builds) | pass — the build image unchanged |

## Open Specification Deviations

*GATE: passes — `cygnus-aws-lc`'s one row is this feature's; `cygnus-core` has none.*

| Specification | Requirement | What the code does today | Does this plan fix it? |
|---|---|---|---|
| `specs/004-transport/spec.md` | FR-043 | No such crate | yes |

## Standards Deviations Found

None.

## Impact on the Living Specification

| Specification | Requirement | Change |
|---|---|---|
| `specs/004-transport/spec.md` | FR-043 | `[pending]` → `[implemented]`; its row leaves `specs/deviations.md` |

## Project Structure

### Documents of this feature

```text
specs/004-transport/
├── spec.md
├── plan.md              # This file
├── research.md          # Phase 0
├── data-model.md        # Phase 1
├── quickstart.md        # Phase 1
├── contracts/
│   └── api.md           # The crate's public interface
├── tasks.md             # Phase 2 (/speckit-tasks)
└── features/028-aws-lc-backend/   # where the six above move when the work closes
```

### Source code

```text
Cargo.toml                                    # the new member
crates/cygnus-aws-lc/Cargo.toml               # new
crates/cygnus-aws-lc/README.md                # new: its page on crates.io
crates/cygnus-aws-lc/LICENSE                  # new: a link to the repository's
crates/cygnus-aws-lc/src/lib.rs               # new: the backend
crates/cygnus-aws-lc/src/tests.rs             # new
crates/cygnus-aws-lc/tests/handshake.rs       # new
tests/contracts/cargo-deps.sh                 # its closed lists; AWS-LC let into its manifest alone
tests/contracts/wrapped-libraries.sh          # it names aws_lc_rs and rustls alone: one entry of its list
tests/fixtures/cargo-deps/aws-lc/             # new, proven first: AWS-LC let in, ring and the rest refused
docs/backend.md, docs/organization.md, README.md, AGENTS.md
```

**Structure decision**: one crate, one file of code, as `cygnus-sntrup761` is.

## Complexity Tracking

No violation to justify.
