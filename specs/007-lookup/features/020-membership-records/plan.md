# Implementation Plan: Membership records

**Branch**: `feature/020-membership-records` | **Specification**: [007-lookup](../../spec.md), with [003-membership](../../../003-membership/spec.md), [004-transport](../../../004-transport/spec.md) and [005-configuration](../../../005-configuration/spec.md)

**Input**: the open deviations 007 FR-001, FR-002, FR-009 to FR-020, 003 FR-011, 004 FR-025 and, in
part, 005 FR-001 (design review D05, D06, D10, D21); the ordering the maintainer decided in the
access-rules work; and the maintainer's decisions of 2026-12-17, below

## Summary

Every member signs a **record** about itself — its network, its key, its locators and its chain —, a
COSE_Sign1 message of its own type, ordered by an **ordering interface** the application chooses:
timeless by default, by a clock when asked. The node signs a new record only when its locators change,
and signs past its own key's record when the replication brings back a newer one. `cygnus-core` keeps
the **members' table**: every record a replication brings, judged — its network, its chain to the root,
its signature, the revocations and the `control` rules, with no path asked —, bounded at 4 096, and
ended only by an event. A lookup by address, by subnet or by key reads the table alone. A dial with no
locators takes the table's and those the configuration names. The endpoint serves the **members'
protocol** — admitted connections under a name of their own — to the replication the application
plugs in, and offers it the node's own record and every revocation list the revocations took.

## Philosophy and Goals

- **G1 — Every machine its own address and its own reach**, through **T1**: an address alone finds
  its member's whole key and where it is, with no message sent.
- **G3 — Networks their owners run**, through **T2** and **T3**: only records the owner's chain and
  rules vouch for are kept, and a revocation drops a record at once.
- **G5 — A foundation, not a product**, through **T4** and **T7**: replication is the application's;
  `cygnus-core` judges and keeps, and the ordering is an interface, timeless or by a clock.
- **G7 — Secure and private by default**, through **T8**: the members' protocol is off unless the
  instance turns it on, and its name may be one the owner chooses.

## Design Questionnaire

Asked of the maintainer, and answered (2026-12-17).

| # | Question | Answer |
|---|---|---|
| Q1 | A record has no path: a `control` rule with `via` or `underlay` would fail closed on it, and such members would never be in the table | **A record is judged without the rule's qualifiers**; the connections of the members' protocol are still asked them (003 FR-011, 007 FR-016) |
| Q2 | Spec 005's "peers it names": does a dial with no locators use them? | **Yes**: a dial with no locators takes the table's and those the configuration names for the key (004 FR-025 amended) |
| — | The maintainer's direction (2026-12-17) | Once every feature of `cygnus-core` is in — after the relays work —, the work pauses so that the maintainer publishes `cygnus-core` on crates.io, and cygnus, egregora and merkv go on from there |

Settled by the principles, the specifications and the maintainer's earlier answers, without a question:

- **The ordering** is the interface the maintainer asked for in the access-rules work (its Q5): a
  trait, a timeless implementation by default and a time-based one, the time-based one's floor a date
  fixed in the source (research R2).
- **The record is a COSE_Sign1 message** of the type `cygnus-record-v1`, as links and lists are; spec
  007's table *The record* is rewritten as its claims, and the order replaces the sequence in
  microseconds (research R1).
- **A node signs past its own key's record** when the replication brings back a newer one — a node
  that lost its epoch takes its place back in one round (research R3; 007 FR-011 says so now).
- **The members' protocol's name may be given**, `cygnus-members` by default, as the application's may
  be (research R9; 007 FR-002 says so now).
- **Home relays and distances** wait for the relays work, which gives them values; the claims are
  specified now and written then (research R4).

## Technical Context

**Crates affected**: `cygnus-core`:
- `order/` (new): the order, the ordering interface, the timeless and time-based orderings, the system
  clock at the edge.
- `record/` (new): the record, read, verified and signed.
- `members/` (new): the pure table and the live handle.
- `cose/`: the deterministic writer and `sign`.
- `identity/`: signing, outside the tests.
- `admission/`: `Path::Record`.
- `access/`: no qualifier on a record; `judge_list`, `offered`; `Order` moved out.
- `transport/`: the members' protocol, the signing on address changes, the dial by key alone.
- `config/`: members, its name, found.

**New dependencies**: none. iroh's address watcher comes through `iroh::Watcher`, which iroh
re-exports.

**Wire and disk formats**: new: the record (`cygnus-record-v1`). The members' protocol's ALPN,
`cygnus-members/1` by default. The admission message is unchanged.

**Cryptography**: none added. Ed25519 signing (RFC 8032 §5.1.6) with ed25519-dalek, which already holds
the identity key and verifies every link and list.

**Hosts and networks**: everything runs in the test container on loopback; a locator change is driven
in a test by binding on a second address where the host has one, and the signing on an address event
is tested through the same function the watcher calls.

**Tests**: native — the record (written and read back, every malformed form), the orderings, the
table (records in any order and twice over, the bound, every refusal, the lookups, the subscription),
the members' protocol, and eight members on loopback joined by a replication made for the test.

**Performance goals**: SC-001 (a record taken or refused in under 1 ms), SC-002 (a lookup in under
1 ms), SC-003 (a dial by key alone in under 1 s on loopback).

**Constraints**: the order, the record and the table are pure, on `core` and `alloc`; only the members'
handle, the system clock and the transport use `std`.

## Standards Consulted

`CYGNUS_STANDARDS_DIR` is not set on this host: every citation carries `(clause not verified)`.

| ID | Clauses | Text checked | What it decides in this plan |
|---|---|---|---|
| RFC-9052 | §4.2, §4.4 | no — clause not verified | the record's envelope and the bytes its signature covers |
| RFC-9596 | §2 | no — clause not verified | `cygnus-record-v1` in the protected header |
| RFC-8949 | §4.2.1 | no — clause not verified | the record's one encoding, as the node writes it and checks it |
| RFC-8032 | §5.1.6, §5.1.7 | no — clause not verified | signing a record; verifying it strictly |
| RFC-7301 | §3.2 | no — clause not verified | the members' protocol named in the handshake, refused with no version in common |
| NIST-800-53 | SC-5, SI-10, SI-11 | no — clause not verified | the bounds, the checks before any signature, the errors |

## Constitution Check

| Principle / rule | Verdict |
|---|---|
| I Transfer only | pass — cygnus persists nothing: the epoch is the application's to keep; the table lives in memory |
| II Fail closed | pass — a record that fails any check is refused and changes nothing; the members' protocol is off by default |
| V Independent authorities | pass — a record is signed under a type of its own; its chain must reach the network's root |
| VI Every wire encrypted | pass — records and lists travel on admitted connections; the members' name may be the owner's own |
| VII Addresses carry keys | pass — a lookup gives back the key whose address it is |
| IX Opaque library | pass — no iroh type in a public signature; `Watcher` stays inside `transport/` |
| X Explicit errors | pass — every refusal names its operation, the key or address, and the bound |
| XI Distrust of packages | pass — no dependency added |
| XIII Event-driven | pass — a record is signed on an address event, kept until an event ends it; no timer, no ageing |
| XIV Deny by default | pass — a record is kept only when the `control` rules allow its key |
| XV Ready for a microcontroller | pass — order, record and table on `core` and `alloc`, every size bounded; the clock a trait |
| XVI Zero-cost abstractions | pass — `Timed` is generic over its clock; the ordering is dynamic once per record signed, never per packet |
| Hard rules 4, 5, 6, 7 | pass — size before decoding, decoding before signatures; one function changes the members' state |

## Open Specification Deviations

| Specification | Requirement | What the code does today | Does this plan fix it? |
|---|---|---|---|
| `007-lookup` | FR-001, FR-002, FR-009, FR-010, FR-012 to FR-020 | No record, no table, no members' protocol | yes |
| `007-lookup` | FR-011 | No record is signed | in part: everything but the home relays and distances, which the relays work gives values; its row stays for them |
| `003-membership` | FR-011 | Qualifiers asked of every candidate | yes, back to field validation |
| `004-transport` | FR-025 | The dial takes the locators it is given alone | yes |
| `005-configuration` | FR-001 | No members' protocol, ways of being found or relays | in part: the members' protocol and the ways of being found; its row stays for the relays |
| `013-relays` | as each row says | as each row says | no |

## Standards Deviations Found

None.

## Impact on the Living Specification

| Specification | Requirement | Change |
|---|---|---|
| `specs/007-lookup/spec.md` | FR-002 | the members' protocol's name given by the instance, `cygnus-members` by default |
| `specs/007-lookup/spec.md` | FR-011, the table *The record* | a COSE_Sign1 message of the type `cygnus-record-v1`; an order in place of a sequence; signing past the own key's record brought back newer |
| `specs/007-lookup/spec.md` | FR-016 | no qualifier asked of a record (Q1); an empty chain for the root itself |
| `specs/007-lookup/spec.md` | FR-020 (new) | the ordering interface, timeless by default, time-based offered |
| `specs/007-lookup/spec.md` | Normative references, Key Entities, Assumptions, edge cases | RFC 9052, 9596, 8949; Ordering; the epoch the application keeps |
| `specs/003-membership/spec.md` | FR-011 | no qualifier asked of a record (Q1): `[pending]`, then `[field validation]` |
| `specs/004-transport/spec.md` | FR-025 | the named peers in a dial with no locators (Q2): `[pending]`, then `[implemented]` |
| `specs/standards.md` | `RFC-9052`, `RFC-8949`, `RFC-9596` | govern the record too |
| `specs/deviations.md` | the rows above | out, but 007 FR-011's and 005 FR-001's, which keep the relays alone |

## Project Structure

### Documents of this feature

```text
specs/007-lookup/
├── spec.md
├── plan.md  research.md  data-model.md  quickstart.md  contracts/api.md  tasks.md
└── features/020-membership-records/   # where they move in the PR that closes the work
```

### Source code

```text
crates/cygnus-core/src/order/mod.rs, clock.rs, tests.rs     # Order, Ordering, Timeless, Timed, SystemClock
crates/cygnus-core/src/record/mod.rs, tests.rs              # Record: read, verify, sign
crates/cygnus-core/src/members/mod.rs, table.rs, tests.rs   # Members (live), Table (pure)
crates/cygnus-core/src/cose/mod.rs, cbor.rs                 # the writer, sign
crates/cygnus-core/src/identity/key.rs                      # sign, outside the tests
crates/cygnus-core/src/admission/mod.rs                     # Path::Record
crates/cygnus-core/src/access/mod.rs, rules.rs, revocation.rs, tests.rs
crates/cygnus-core/src/transport/admit.rs, endpoint.rs, mod.rs, error.rs, tests.rs
crates/cygnus-core/src/config/mod.rs, toml.rs, tests.rs
crates/cygnus-core/src/lib.rs
docs/lookup.md docs/transport.md docs/config.md docs/access.md docs/admission.md docs/organization.md README.md
```

**Structure decision**: the order is its own module, since lists and records share it and merkv and
egregora mirror it. The record is its own format module, as `chain/` is. The table is split into its
pure part and its live handle, as `access/` is split into `rules.rs` and `mod.rs`.

## Complexity Tracking

> Not needed: no violation to justify.
