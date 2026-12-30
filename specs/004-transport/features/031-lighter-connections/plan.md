# Implementation Plan: Lighter connections

**Branch**: `feature/031-lighter-connections` | **Specification**: [spec.md](../../spec.md)

**Input**: the `[pending]` requirement this feature adds to `specs/004-transport` — FR-044,
`cygnus-core` —, with User Story 6's scenario 3, SC-007, and the accepted deviations AD-08 and AD-09.

## Summary

An application measured what a connection costs: 237 KiB both ends, idle with four streams open, and
542 KiB at small windows when the peer reads nothing — against 81 and 167 KiB on another QUIC stack.
Most of it is the transport's own state, which stock iroh offers no setting for (AD-08); what is
cygnus's own goes now: a send no longer copies its messages whole, each connection is watched once
instead of twice, and the peer's chain is held once, however many places keep it. A memory test, after
the application's method, measures a connection idle and full, and holds the full one to its windows
(SC-007). The heartbeat the application asked to set waits for cygnus's own client (AD-09).

## Questionnaire of design decisions

| # | Question | Answer | From |
|---|---|---|---|
| Q29 | What of the feedback lands on stock iroh? | **cygnus's own share now** — the copy in a send, one watch per connection, the chain held once —; the idle budget, the endpoint's sizing and the heartbeat as requirements of the own client, held by accepted deviations (maintainer, 2026-12-30) | [R1](research.md) |
| Q30 | A memory test? | **Yes**, after the application's method: every allocation counted, both ends in one process, four streams per connection, idle and full one way at 32/8, run alone (maintainer) | [R5](research.md) |
| Q33 | The own client's heartbeat? | **15 s by default** — RFC 8085's floor —, set by the application, never less (maintainer) | AD-09 |

## Technical Context

**Crates affected**: `cygnus-core` (`src/transport/`); the workspace's lock is unchanged.

**New dependencies**: none.

**Wire and disk formats**: none changed: a message is still its 4-byte length then its bytes.

**Cryptography**: none touched.

**Hosts and networks**: endpoints on loopback in the build image, no route out.

**Tests**: `crates/cygnus-core/tests/memory.rs` (new) — a counting allocator, one accepting endpoint
and 16 dialing ones, four streams per connection, windows 32/8; each connection's heap idle, then full
one way with 64 KiB messages; ignored, run alone. The stream tests of `transport/tests.rs` hold the
send's framing: messages of every size, one call of many, a message far over a write's gather.

**Performance goals**: SC-007 — a connection full one way at 32/8 holds no more than idle plus three
times its connection window, both ends together. Measured on the reference board, 16 connections:
idle with four streams 234.6 KiB a connection; full one way 551.4 KiB before this feature — the copy
of four 64 KiB messages —, and about 303 KiB after it, idle plus 69 KiB ([R6](research.md)).

**Constraints**: stock iroh 1.7, no patch; the send's interface unchanged (`&[&[u8]]`).

## Standards Consulted

Each clause marked checked was read in its full text, fetched from rfc-editor.org for this plan.

| ID | Clauses | Text checked | What it decides in this plan |
|---|---|---|---|
| `RFC-9000` | §4, §10.1, §14 | yes | Flow control bounds what a receiver holds; idle timers restart on every packet; every path carries 1 200-byte datagrams |
| `RFC-9001` | §4.9.1, §4.9.2 | yes | The Initial and Handshake keys are discarded once the handshake moves on (AD-08's goal) |
| `RFC-8085` | §3.5 | yes | Keep-alives no more often than every 15 s, with jitter (AD-09) |
| `RFC-9308` | §3.2, §5 | yes | 30 s suits the public Internet with a NAT; what waits is best written together (AD-09; R2) |
| `RFC-4787` | §4.3 | yes | A NAT's UDP mapping lasts two minutes at least (AD-09) |

## Philosophy and Goals

This feature serves **G5** (a foundation, not a product) through **T6** and **T7**: a building block a
small board can hold a thousand of; and the constitution's Principle XV — every bound fit for a small
device —, which the measurement showed cygnus's own share already meets, and the transport's does not.

## Constitution Check

*Before Phase 0, and again after the questionnaire's answers: both pass.*

| Principle or rule | Verdict |
|---|---|
| I Transfer only | pass — nothing kept but what a connection needs |
| IX An opaque library | pass — no signature changes; `Peer` keeps its accessors |
| XI Distrust of packages | pass — no dependency added; the memory test counts with its own allocator |
| XIII Event-driven | pass — one watch per connection waits on the transport's events and its close |
| XV Ready for a microcontroller | pass — a send's copy bounded to one gather, not a message |
| XVI Zero-cost | pass — one allocation of at most 1 KiB per send instead of one of every message; a chain's clones share its links |

## Project Structure

```text
crates/cygnus-core/
├── src/transport/
│   ├── stream.rs     # Sender::send gathers lengths and small messages, writes large ones in place
│   ├── endpoint.rs   # Shared::opened, Shared::linked: one watch per connection
│   ├── mod.rs        # watch: the path's moves and the close, in one task
│   └── tests.rs      # the send's framing at every size
├── src/chain/mod.rs  # a chain's links shared by its clones
├── src/lists/mod.rs  # Blacklist::new points to Blacklist::default for empty lists
└── tests/memory.rs   # SC-007 (new)
docs/transport.md     # what a connection holds; the heartbeat as released; how memory is measured
```

## Complexity Tracking

| What | Why it is needed | Simpler way rejected |
|---|---|---|
| The repository's first `unsafe`, in `tests/memory.rs` alone: a `GlobalAlloc` that delegates every call to the system's allocator and counts the bytes | Counting every allocation is the measurement SC-007 asks for, and the method the feedback's figures were taken with | A counting allocator from crates.io: a dependency, and its own `unsafe`, for twenty lines |
