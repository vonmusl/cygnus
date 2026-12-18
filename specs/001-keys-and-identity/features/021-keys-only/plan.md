# Implementation Plan: Keys only

**Branch**: `feature/021-keys-only` | **Specification**: [001-keys-and-identity](spec.md), with [002-chains](../002-chains/spec.md), [004-transport](../004-transport/spec.md), [005-configuration](../005-configuration/spec.md), [007-lookup](../007-lookup/spec.md) and [014-vpn](../014-vpn/spec.md)

**Input**: the maintainer's decisions of 2026-12-17 — constitution 10.0.0 —, and the deviations they
opened: 001 FR-009, FR-014; 002 FR-001; 004 FR-007, FR-009; 005 FR-001 (the prefix); 007 FR-009,
FR-013 (the address), FR-021; 014 FR-028 to FR-035

## Summary

To `cygnus-core` a node is its Ed25519 key — 32 bytes —, and nothing else. The identifier, the IPv6
address, the /64 subnet, the UUID, the partial key and the prefix octet leave `cygnus-core` for a new
crate, `cygnus-vpn`, whose first module, `address`, is the derivation moved over with its tests and
Yggdrasil's vectors. Every peer, member, event and error of `cygnus-core` names nodes by their keys;
the prefix leaves the options, and a key whose first 128 bits are zero is no longer refused by
`cygnus-core`. The members' table becomes generic over a **store** — `cygnus-core`'s own in memory by
default, or the application's, chosen when it is built —, looked up by key alone, bounded and judged
by `cygnus-core` whatever the store, and judged again when the node starts.

## Philosophy and Goals

- **G5 — A foundation, not a product**, through **T4** and **T7**: a key is the one name every
  application on `cygnus-core` shares, and each names its nodes its own way above it; the table lives
  where the application already keeps the records.
- **G1 — Every machine, one address away**, through **T6**: the address is the VPN's, and keeps
  Yggdrasil's derivation, bit for bit, in `cygnus-vpn`.
- **G4 — Found with no server to ask**, through **T5**: a member is found by its key in a table that
  may be a replicated store's own collection, with one copy of each record.
- **G7 — Secure and private by default**, through **T8**: whatever the store, nothing enters it that
  `cygnus-core` did not judge, it never passes the bound, and what it held before the node started is
  judged again.

## Design Questionnaire

Answered by the maintainer on 2026-12-17.

| # | Question | Answer |
|---|---|---|
| Q1 | How is the store plugged in? | A generic, `S: Store`, defaulting to `cygnus-core`'s in-memory store (Principle XVI, static first) |
| Q2 | What must every store provide? | Keeping, dropping and reading a record by key, counting and going through them; the lookup by address went with the address (Q5) |
| Q3 | Records a store holds at start? | Judged again — network, chain, signature, revocations, rules —; each refused one taken out, the application told |
| Q4 | The constitution? | Amended; with Q5 and Q6, 10.0.0 |
| Q5 | Where does the address code go? | A new crate, `cygnus-vpn`, holding the `address` module, moved over unchanged with its tests |
| Q6 | One branch or two? | One: keys only and the store, this branch |
| — | How is a key carried? | As its 32 bytes, wherever it can be (the maintainer): `PublicKey` is a transparent newtype over `[u8; 32]`; hex only where a person reads or writes a key |

## Technical Context

**Crates affected**:
- `cygnus-core`:
  - `identity/`: keys alone — `PublicKey` transparent over `[u8; 32]`, `as_bytes`, conversions; no
    `NodeId`, `Prefix`, `Subnet` or `PartialKey`; no refusal of a key with 128 leading zero bits.
  - `chain/`, `access/`, `lists/`, `tls/`, `transport/`, `members/`: every `NodeId` becomes the key.
  - `members/`: `Store` (new trait), `MemoryStore` (the table, by key alone), `Members<S>`, the
    judgement at start; no lookup by address.
  - `record/`: public, for a store to give back the records it keeps.
  - `transport/`: `Endpoint<S>`, `bind_with`; `Peer` without identifier, address or subnet.
  - `config/`: no prefix.
- `cygnus-vpn` (new): a library for now, its module `address` — the derivation, its text forms, the
  prefix and their errors —, over `cygnus-core`'s `PublicKey`. The binary `cygnus` comes with the
  vpn-config work.

**Language**: Rust 2024, as pinned. **Dependencies**: none added to the lock; `cygnus-vpn` names
`cygnus-core` (the workspace's own, by path and version) and `thiserror`.

**Testing**: the native suite in the container, every crate of the workspace; the address tests move
with the code; the store tests run the table's tests over a store made for the test.

**Performance**: a lookup by key on the default store stays a map's read (SC-002 of 007). Judging at
start costs a record's checks per record held — at most 4 096 records, measured on the Pi, run off the
executor.

**Constraints**: the store is generic, so no lookup goes through a vtable; `address`, `record` and the
store are pure (`core` and `alloc`).

## Standards Consulted

| ID | Clause | Used for |
|---|---|---|
| `RFC-8032` | §5.1.5 | A public key as 32 bytes |
| `LIT-YGGDRASIL-ADDRESS` | `AddrForKey`, `SubnetForKey`, `GetKey` | The derivation, unchanged, in `cygnus-vpn` |
| `NIST-800-53` | SC-5, SI-10, SI-11 | The bound whatever the store; the judgement at start; the errors |

## Constitution Check

| Principle / rule | Verdict |
|---|---|
| I Transfer only | pass — `cygnus-core` still writes nothing; where a store keeps its records is the application's; `cygnus-core` judges and bounds it |
| II Fail closed | pass — a record held before the start is judged again before it counts; a refused one is taken out |
| VII The key is the name | pass — the address leaves `cygnus-core` whole; every name `cygnus-core` gives is a key |
| IX Opaque library | pass — the store's interface names `cygnus-core`'s own types only |
| X Explicit errors | pass — every error names the key itself |
| XI Distrust of packages | pass — no package added; `cygnus-vpn`'s path dependency on `cygnus-core` is the workspace's own crate, written into the contract on purpose |
| XIII Event-driven | pass — the judgement at start is the start's event; nothing polls the store |
| XV Ready for a microcontroller | pass — `address`, `record` and the store on `core` and `alloc`; a store tuned for a small device can be plugged in |
| XVI Zero-cost abstractions | pass — the store is a generic; a key is its 32 bytes |
| Hard rule 7 | pass — the members' state, the store with it, changes through one function |

## Open Specification Deviations

| Specification | Requirement | What the code does today | Does this plan fix it? |
|---|---|---|---|
| `001-keys-and-identity` | FR-009, FR-014 | Derives and names nodes by an identifier | yes |
| `002-chains` | FR-001 | Refuses a key with 128 leading zero bits | yes |
| `004-transport` | FR-007, FR-009 | Names peers by identifier; gives address and subnet | yes |
| `005-configuration` | FR-001 | Holds the prefix; no relays | in part: the prefix leaves; the row stays for the relays |
| `007-lookup` | FR-009, FR-021 | Looks up by address; the table is fixed | yes |
| `007-lookup` | FR-013 | Address in the subscription; no relays | in part: the address leaves; the row stays for the relays |
| `007-lookup` | FR-010, FR-011 | No relays | no: the relays work |
| `013-relays` | every row | — | no: the relays work |
| `014-vpn` | FR-028 to FR-035 | `cygnus-core` does it | yes: moved to `cygnus-vpn` |
| `014-vpn` | FR-001 to FR-027, FR-036, FR-037 | `cygnus-vpn` is not built | no: the vpn work |

## Standards Deviations Found

None.

## Impact on the Living Specification

Made in the specification commit, with the rows: 001 (FR-005 to FR-008 and FR-010 to FR-013 moved to
014, FR-009 narrowed, FR-014 new), 002 FR-001, 004 FR-007 and FR-009, 005 FR-001, 007 (FR-009, FR-013,
FR-021 new, User Story 1), 014 (FR-028 to FR-037, User Stories 6 to 9, SC-008 to SC-011, AD-01). At the
end of this work, the rows this plan fixes leave, and 005 FR-001's and 007 FR-013's narrow to the
relays.

Added while the work ran, on the maintainer's word (2026-12-18): constitution 10.1.0 — `cygnus-relay` a
crate of its own, and Principle VIII's "Stock iroh on the wire" —, with spec 013 split between
`cygnus-core` and `cygnus-relay`, FR-007's chain kept off the relay protocol, and FR-015 and SC-005
new, with one row. Built otherwise as planned; two errors of the transport were trimmed, since keys in
place of identifiers took its error past Clippy's `result_large_err`: `LeafNotProven` no longer repeats
the proven key its connection already names, and `Garbled::Chain` boxes the chain's error.

## Project Structure

### Documents of this feature

```text
specs/001-keys-and-identity/
├── spec.md
├── plan.md  research.md  data-model.md  quickstart.md  contracts/api.md  tasks.md
└── features/021-keys-only/   # where they move in the PR that closes the work
```

### Source code

```text
Cargo.toml                                                  # the workspace gains crates/cygnus-vpn
crates/cygnus-vpn/Cargo.toml, src/lib.rs                    # new
crates/cygnus-vpn/src/address/mod.rs, tests.rs              # moved from cygnus-core's identity/
crates/cygnus-core/src/identity/mod.rs, key.rs              # keys alone
crates/cygnus-core/src/members/mod.rs, store.rs, tests.rs   # Store, MemoryStore, Members<S>
crates/cygnus-core/src/record/mod.rs                        # public
crates/cygnus-core/src/transport/mod.rs, endpoint.rs, error.rs, admit.rs, tests.rs
crates/cygnus-core/src/chain/, access/, lists/, tls/, config/  # keys in place of identifiers
crates/cygnus-core/tests/silence.rs
tests/contracts/cargo-deps.sh                               # cygnus-vpn's closed list
docs/identity.md docs/address.md (new) docs/lookup.md docs/transport.md docs/config.md docs/organization.md README.md
```

**Structure decision**: `members/table.rs` becomes `members/store.rs`: the trait and the default store
in one pure file, as `access/rules.rs` holds the rules. The address is one module of `cygnus-vpn`,
`address`, as it was one module of `cygnus-core`.

## Complexity Tracking

> Not needed: no violation to justify.
