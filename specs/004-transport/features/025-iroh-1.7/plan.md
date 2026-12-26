# Implementation Plan: The transport's latest release

**Branch**: `refactor/025-iroh-1.7` | **Specification**: [004-transport](../../spec.md), with [013-relays](../../../013-relays/spec.md)

**Input**: the maintainer's decision to build on the transport's latest release, iroh 1.7.0, even where
it still lacks a setting cygnus would use; the transport stays as released (004 AD-05, constitution
Principle XI: no patch, no fork)

## Summary

`cygnus-core` moves from iroh 1.5.0 to 1.7.0, with iroh-relay, and noq under them, to the same
release. The requirements do not change, and nothing a node does on the wire between two nodes of
the default profile changes: cygnus hands iroh its own provider, so iroh 1.7's new default key
exchange is not the one cygnus uses, and every setting cygnus turns to the strictest is still there.
The releases bring fixes cygnus gains from — the relay protocol binds its handshake to the relay's
URL, the endpoint gives up its home relay when that relay leaves its map, relay queues no longer
stall each other —, and they leave open what 004 AD-05 already records: an accepting end still issues
tickets and accepts early data, and the Initial packets' AES-128-GCM still comes from the suite list.

## Philosophy and Goals

- **G5 — A foundation, not a product**, through **T4** and **T7**: whoever builds on `cygnus-core`
  from the public registry gets the transport's current release, the one its own team maintains.
- **G7 — Secure and private by default**, through **T8**: the releases' fixes are taken, and what they
  still leave open stays written, bounded and tested.

## Design Questionnaire

None: a refactor against the specification the domain already has. The maintainer decided the
release (2026-12-26). What would change behaviour — making the cryptographic backend a feature an
application may leave out — is a feature of its own, planned after this one.

## Technical Context

**Dependencies**: `iroh` and the test-only `iroh-relay` from 1.5.0 to 1.7.0. The lock goes from 434
packages to 441, and `cygnus-core`'s own build (`cargo tree -e normal,build`, default features) from
251 crates to 250: noq's AES-GCM moves to its newer RustCrypto family (aes-gcm 0.11, with cpubits),
two crates leave (opaque-debug, sorted-index-buffer), and what comes in otherwise is the tests' alone,
under iroh-relay's server (ml-kem, sha3 and theirs, for ring's post-quantum group, and
tokio-rustls-acme 0.11 with tempfile).

**What the releases change, read in their sources** (research R1–R5):

| Release | Change | What it means for cygnus |
|---|---|---|
| 1.6.0 | relay protocol v3, the handshake bound to the relay's URL | cygnus's stock relays and the transport's agree the newest version both speak; nothing cygnus configures |
| 1.6.0 | a home relay given up when it leaves the relay map | 013 AD-01: the case it records changes; see R3 |
| 1.6.0 | relay queues: drop a datagram when one relay's queue is full, rather than stall every relay | none to configure |
| 1.6.0 | NAT traversal starts before `after_handshake` runs | already what 004 FR-025 and the silence test take as given: a dial probes the peer's paths before admission |
| 1.7.0 | post-quantum key exchange by default, a feature `tls-ring-ml-kem` | none: cygnus's provider names its own groups; `tls-aws-lc-rs` now also turns on rustls's `prefer-post-quantum`, which orders only the backend's default provider, which cygnus takes the signature schemes and key provider of and never the groups |
| 1.7.0 | `handshake_completed()` fails if a 0-RTT handshake never completed | none: cygnus never sends early data and waits for the handshake before it admits |
| 1.7.0 | noq 1.7.0 | none to configure |

**Unchanged in 1.7.0** (004 AD-05): the client's TLS keeps tickets up to `max_tls_tickets`, which
cygnus sets to 0; the server's sets `max_early_data_size` to `u32::MAX` and issues tickets, with no
setting in `ServerConfigBuilder`; the Initial packets' suite is the provider's
`TLS13_AES_128_GCM_SHA256`, or the endpoint fails to build.

**Testing**: the whole suite, as the contracts run it: unit tests, the silence test, the simulated
networks, the spec-format twins, clippy, the contracts and the lint, in the container with no network.

## Standards Consulted

`CYGNUS_STANDARDS_DIR` is not set on this host: every citation carries `(clause not verified)`.

| ID | Clauses | Text checked | What it decides in this plan |
|---|---|---|---|
| LIT-IROH | the 1.6.0 and 1.7.0 releases | yes — their sources and release notes, read | what changes for cygnus, and what stays open |

## Constitution Check

| Principle / rule | Verdict |
|---|---|
| III The strongest by default | pass — cygnus's provider decides the groups and suites, as before |
| VI Every wire encrypted and authenticated | pass — a node keeps no ticket; the accepting end's tickets stay AD-05 |
| XI Distrust of packages | pass — every dependency from crates.io as released; the transport's floors raised to the releases reviewed |
| IX Opaque library | pass — no public signature changes |

## Open Specification Deviations

| Specification | Requirement | What the code does today | Does this plan fix it? |
|---|---|---|---|
| 013-relays | FR-001 (AD-01) | a withdrawn home relay that was the last candidate stays connected until its connection breaks | no — R3 says what 1.6 changes; AD-01's text follows what the release does, and the deviation stays the maintainer's |
| 004-transport | FR-002, FR-006 (AD-05) | as AD-05 says | no — 1.7.0 offers no new setting |

## Standards Deviations Found

None new.

## Impact on the Living Specification

| Specification | Requirement | Change |
|---|---|---|
| `specs/013-relays/spec.md` | AD-01 | what the system does, as the 1.7.0 release does it (R3) |
| `specs/standards.md` | LIT-IROH | the release, 1.7.0 |

## Project Structure

```text
crates/cygnus-core/Cargo.toml      # iroh and iroh-relay 1.7.0
Cargo.lock                         # 441 packages
tests/contracts/cargo-deps.sh      # the ceiling 441; the floors iroh, iroh-relay, noq, noq-proto 1.7.0
specs/standards.md                 # LIT-IROH 1.7.0
specs/013-relays/spec.md           # AD-01
docs/                              # wherever a release is named
```

## Complexity Tracking

> Not needed: no violation to justify.
