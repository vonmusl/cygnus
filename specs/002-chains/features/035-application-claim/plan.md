# Implementation Plan: The application's claim in a link

**Branch**: `feature/035-application-claim` | **Specification**: [002-chains](../../spec.md)

**Input**: the two `[pending]` requirements of `specs/002-chains` the maintainer opened on 2026-12-30 —
FR-016 (`cygnus-core`) and FR-017 (`cygnus-chain`) —, with User Story 4's scenario 5 and its edge case.

## Summary

A link may carry a claim of the application's own, `cy-app`: a byte string signed with the link,
which `cygnus-core` carries and never reads, and gives back with the validated chain, one per link on
the path, leaf first — `cygnus-vpn`'s grants of addresses and routes first among them (spec 014,
FR-042). `cygnus-core` keeps the claim as a range of the link's own bytes and the validated path keeps
the chain it came from, so carrying it copies nothing. `cygnus-chain` writes the claim it is given, and
`scripts/chain.sh` the same bytes, so the two makers stay proven against each other.

## Questionnaire of design decisions

Closing a deviation: the requirements are the maintainer's (Q39, 2026-12-30). Nothing below changes
what they ask; the choices of how are in [research.md](research.md).

| # | Question | Answer | From |
|---|---|---|---|
| Q39 | Where do grants travel? | **Inside the links**, as an application claim `cygnus-core` carries and never reads (maintainer, 2026-12-30) | 002 FR-016, FR-017; 014 FR-042 |

## Technical Context

**Crates affected**: `cygnus-core` (`chain` module: the claim read, the path's claims given);
`cygnus-chain` (`Statement` gains the claim; the writer writes it); `scripts/chain.sh` (`--app`).

**New dependencies**: none; the lock stays at 444.

**Wire and disk formats**: a link gains one optional claim, `cy-app`, a byte string. A link without it
keeps its bytes: every chain already made still validates, and every link of the test set is made again
byte for byte.

**Interface**: `Link::app_claim`, `ValidatedPath::app_claims` (additions to `cygnus-core`);
`Statement::app` (a field added to `cygnus-chain`'s `Statement`, which takes `cygnus-chain` to 0.2.0
at its next release — research R4).

**Tests**: `crates/cygnus-core/src/chain/tests.rs` — the test set's chain whose two links carry claims
gives them back, leaf first, unchanged; a claim that is not a byte string refuses its link.
`crates/cygnus-chain/src/tests.rs` — every link of the test set made again, the new ones with their
claims; a network made with claims gives them back through `cygnus-core`; a claim too large for the link
is refused before anything is signed.

**Constraints**: no copy of a claim in `cygnus-core` (Principle XVI); no reading of it (Principle I —
what the claim says is the application's).

## Standards Consulted

`CYGNUS_STANDARDS_DIR` is not set on this machine: no clause below was checked against its text.

| ID | Clauses | Text checked | What it decides in this plan |
|---|---|---|---|
| `RFC-8392` | §4 | no — clause not verified | A CWT's claims are a map; a claim's name may be text |
| `RFC-8949` | §4.2.1 | no — clause not verified | The claim's place among the others: map keys in the order of their encoded bytes |

## Philosophy and Goals

This feature serves **G5** (a foundation others build on) through **T7**: the transport carries what an
application signs into its members' chains, and decides nothing about it; and **G3** (the owner decides)
through **T3**: what a network grants its members travels with the chain its owner signs, so it is
taken only under the owner's signature.

## Constitution Check

*Before Phase 0, and again after research: both pass.*

| Principle or rule | Verdict |
|---|---|
| I Transfer only | pass — `cygnus-core` reads nothing of the claim; it gives it back |
| V Independent authorities | pass — the claim is signed with the link, within the link's bound; both makers write the same bytes |
| VII The key is the name | pass — `cygnus-core` reads no address in a claim (13.3.0) |
| X Explicit errors | pass — a claim that is not a byte string refuses its link with `Error::Claim`, naming `cy-app` |
| XI Distrust of packages | pass — no package enters the lock |
| XV Ready for a microcontroller | pass — no allocation, no I/O added |
| XVI Zero-cost | pass — the claim is a range of bytes the link already holds; the path holds its chain by reference count |
| Hard rule 3 | pass — `cygnus-core` makes no key and signs no link |
| Hard rule 17 | pass — this closes `cygnus-core`'s and `cygnus-chain`'s only rows |

## Project Structure

```text
crates/cygnus-core/src/chain/mod.rs      # cy-app read as a range of the link's bytes; Link::app_claim;
                                         # ValidatedPath keeps its chain, app_claims
crates/cygnus-core/src/chain/tests.rs    # claims given back; a claim that is not bytes refused
crates/cygnus-chain/src/link.rs          # Statement::app, written as cy-app
crates/cygnus-chain/src/lib.rs           # the crate's page: the claim
crates/cygnus-chain/src/tests.rs         # remade with claims; a network with claims; too large refused
scripts/chain.sh                         # --app <hex>; the test set: a grant-anchor and its member
                                         # with claims, and app-not-bytes
docs/chain.md                            # the claim
```

## Complexity Tracking

None.
