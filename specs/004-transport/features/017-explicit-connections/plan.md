# Implementation Plan: Explicit Connections

**Branch**: `feature/017-explicit-connections` | **Specification**: [004-transport](../../spec.md), with [005-configuration](../../../005-configuration/spec.md), [007-lookup](../../../007-lookup/spec.md) and [014-vpn](../../../014-vpn/spec.md)

**Input**: the open deviations 004 FR-025, FR-027, FR-035 and FR-036, and the parts of 005 FR-001 and
FR-003 they bring (design review D02, D07; the maintainer's decisions of 2026-12-15, no public table,
and of 2026-12-16, below)

## Summary

An endpoint given only its credentials contacts no one. The Mainline table leaves `cygnus-core`
altogether — its feature, its module, its two crates and its options —, so a node publishes nowhere
outside its network and looks no one up anywhere: a peer dialed by its key alone is reached at the
locators the dial gives, or at those its network's table holds once membership records exist
(`specs/007-lookup`, FR-010), and the dial fails at once, naming the key, when neither has any. The
router's port mapping is off by default. `cygnus-core` announces nothing on the local network and
listens there for nothing: finding peers on the local network is the application's, and
`cygnus-vpn`'s way is egregora's sealed beacon, off by default. The lookup among linked nodes of
feature 007, which spec 007 no longer asks for — it forbids `cygnus-core` links of its own —, is
deleted, with `blake3`. A container test starts an endpoint with nothing but its credentials and sees
no packet leave.

## Philosophy and Goals

- **G7 — Secure and private by default**, through **T8**: no default contacts a table, a router, the
  local network or anyone else; every contact the configuration did not ask for would tell someone
  that the node exists, where, and when.
- **G2 — Straight to the other end**, through **T2** and **T5**: no public table and no third party's
  server between two members; peers are found by what the network's own members hold.
- **G5 — A foundation, not a product**, through **T4** and **T7**: `cygnus-core` keeps the mechanism —
  the dial takes locators —, and leaves how they are found, on the local network or elsewhere, to the
  application above it.

## Design Questionnaire

Asked of the maintainer, and answered (2026-12-16).

| # | Question | Answer |
|---|---|---|
| Q1 | Local discovery (FR-036): n0's multicast DNS crate, a DNS-SD of cygnus's own, or none in `cygnus-core`, egregora's sealed beacon feeding the dial? | None in `cygnus-core`: **egregora's sealed beacon**, but **disabled by default in `cygnus-vpn`**. 004 FR-036 is rewritten — the endpoint announces nothing and listens for nothing on the local network —, and 014's local-network profile names the beacon, off by default |
| Q2 | The multicast DNS service name | Withdrawn with multicast DNS |
| Q3 | The lookup among linked nodes (feature `lookup`): turn it off by default now and delete it with membership records, or delete it now? | **Delete it now** |

Settled by the principles, without a question:

- **The Mainline table leaves the code, not only the defaults**: the specification forbids any public
  table (FR-025, hard rule 24), so its feature, `transport/table.rs`, `iroh-mainline-address-lookup`,
  `n0-mainline` and `config::Table` go; a feature no requirement allows is attack surface for nothing
  (Principle XI).
- **The port mapping stays compiled in, off by default** (D02: "the features may stay compiled in").
- **A dial with no locator fails before it takes a place or sends a packet**, with an error naming the
  key (Principle X); the transport's own lookups are left empty, so nothing ever waits on one.
- **FR-035 is proved on the network namespace's own counters**: in the test container, which has no
  route out, the kernel counts every packet a process sends — to loopback, to a multicast group, or
  refused for want of a route —, so counters that do not move prove that nothing was sent at all.

## Technical Context

**Crates affected**: `cygnus-core` — `transport/` (`table.rs` and `found.rs` removed; `endpoint.rs`
loses the table, the lookup's links and their tasks, and fails a dial with no locator at once;
`error.rs` gains `Error::NoLocator`), `config/` (`Table`, `Lookup`, `LookupPeer` and their TOML
sections leave; `port_mapping` defaults to off), `lookup/` (removed), `admission/` (`Purpose::Lookup`
leaves), `identity/` and `tls/` (what only the lookup used), `lib.rs`. Workspace: the `blake3`
profile.

**New dependencies**: none. Leaving: `iroh-mainline-address-lookup`, `n0-mainline`, `blake3` — the
features `table` and `lookup` with them. The lock's ceiling falls to what is measured.

**Wire**: the ALPN `cygnus-lookup/1` is no longer spoken; nothing else changes between two nodes.

**Cryptography**: none added. BLAKE3 leaves `cygnus-core`'s own code (it stays in the lock through
iroh).

**Tests**: an endpoint with only its credentials sends nothing for longer than the transport's own
periodic timers (its own test binary, so no other test sends meanwhile); a dial with no locator fails
at once with `Error::NoLocator` naming the key; the defaults: port mapping off, no table option, no
lookup option; a configuration naming the removed sections is refused as unknown.

## Standards Consulted

`CYGNUS_STANDARDS_DIR` is not set on this host: every citation carries `(clause not verified)`.

| ID | Clauses | Text checked | What it decides in this plan |
|---|---|---|---|
| NIST-800-53 | CM-7 | no — clause not verified | least functionality: nothing contacted that the configuration does not name |
| RFC-6887 | §1 | no — clause not verified | the port mapping, off until turned on |
| LIT-IROH | the 1.5.0 release's builder and periodic reports | yes — its sources, read | `presets::Empty`, no address lookup, `PortmapperConfig::Disabled`, what runs on a timer |

## Constitution Check

| Principle / rule | Verdict |
|---|---|
| VIII P2P First — nothing unwritten connects, no public table | pass — the table leaves; every contact off by default; proved by the container test |
| XI Distrust of packages | pass — three crates fewer; none added |
| IX Opaque library | pass — no transport type reaches the application; the removed API took none |
| X Explicit errors | pass — `Error::NoLocator { key }` |
| Hard rule 24 | pass |

## Open Specification Deviations

| Specification | Requirement | What the code does today | Does this plan fix it? |
|---|---|---|---|
| `004-transport` | FR-025 | The Mainline table, on by default | yes |
| `004-transport` | FR-027 | The port mapping on by default | yes |
| `004-transport` | FR-035 | The table, the port mapping and the lookup on by default; nothing watches what leaves | yes |
| `004-transport` | FR-036 | The port mapping's discovery reaches the local network by default | yes |
| `005-configuration` | FR-001, FR-003 | The table and the lookup's options; the port mapping on | partly — the rest closes in the chain-v2, access-rules, membership-records and relays work |
| `007-lookup` | FR-001 to FR-019 | The lookup among linked nodes | no — its code leaves; the requirements close in the membership-records work |
| all others | as each row says | as each row says | no |

## Standards Deviations Found

None.

## Impact on the Living Specification

| Specification | Requirement | Change |
|---|---|---|
| `specs/004-transport/spec.md` | summary, scope, FR-001, FR-025, FR-036, assumptions | no local-network discovery in `cygnus-core` (maintainer, Q1); FR-001's wording points at FR-025; stays `[implemented]` |
| `specs/004-transport/spec.md` | FR-025, FR-027, FR-035, FR-036 | `[implemented]` |
| `specs/005-configuration/spec.md` | FR-001, FR-003 | no local network among the ways of being found; stay `[pending]` |
| `specs/014-vpn/spec.md` | User Story 5, FR-024, the grammar | egregora's sealed beacon, off by default, instead of multicast DNS (`discovery beacon`); stay `[pending]` |
| `specs/standards.md` | `RFC-6762` | removed: nothing cites it |
| everywhere | egregor | egregora, the overlay's name since 2026-12-16 |

## Project Structure

```text
Cargo.toml                                              # the blake3 profile leaves
crates/cygnus-core/Cargo.toml                           # features table and lookup, three crates leave
crates/cygnus-core/src/lib.rs                           # no lookup module
crates/cygnus-core/src/lookup/                          # removed
crates/cygnus-core/src/transport/table.rs, found.rs     # removed
crates/cygnus-core/src/transport/endpoint.rs, mod.rs, error.rs, tests.rs
crates/cygnus-core/src/admission/mod.rs                 # Purpose::Lookup leaves
crates/cygnus-core/src/identity/mod.rs, key.rs; tls/mod.rs   # what only the lookup used
crates/cygnus-core/src/config/mod.rs, toml.rs, tests.rs # Table, Lookup leave; port mapping off
crates/cygnus-core/tests/silence.rs                     # FR-035, FR-036: nothing leaves
tests/contracts/cargo-deps.sh, wrapped-libraries.sh     # the closed list, the ceiling, the wrapping rules
docs/transport.md docs/config.md docs/lookup.md docs/organization.md README.md
```

## Complexity Tracking

> Not needed: no violation to justify.
