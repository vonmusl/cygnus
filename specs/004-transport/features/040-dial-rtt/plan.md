# Implementation Plan: A dial from the round trip it knows

**Branch**: `feature/040-dial-rtt` | **Specification**: [004-transport](../../spec.md)

**Input**: the two `[pending]` requirements the maintainer opened on 2027-01-01, both `cygnus-core`'s —
spec 004 FR-048 and FR-049, with User Story 9, SC-011, SC-012 and AD-13.

## Summary

1. **A dial from a round trip** (FR-048). `Endpoint::dial_with(key, locators, Dial)` and
   `Endpoint::dial_members_with(key, locators, Dial)`: `Dial { rtt }` hands the round trip the
   application measured on a previous connection over the same network; the dial's loss recovery starts
   from it, taken within 1 ms and 333 ms, instead of the transport's 333 ms. `Connection::rtt` already
   tells the smoothed round trip of the path in use, to hand back.
2. **Unreachables end nothing** (FR-049). The transport reads no report that a datagram could not be
   delivered; a test proves a peer gone with no close ends only by silence, while the kernel answers
   with "port unreachable". The hint to the application is AD-13's, until cygnus's own client.

## Questionnaire of design decisions

All answered by the maintainer on 2027-01-01, each as recommended.

| # | Question | Answer | From |
|---|---|---|---|
| Q59 | How a dial takes the round trip | A `Dial` structure, non-exhaustive, with a default, taken by `dial_with` and `dial_members_with`; `dial` and `dial_members` unchanged | FR-048 |
| Q60 | Bounds of the round trip | Taken within 1 ms and 333 ms, no error; the documentation says: the same network only | FR-048 |
| Q61 | The report of a datagram not delivered | Specified, held by an accepted deviation until cygnus's own client | FR-049, AD-13 |

## Technical Context

**Crates affected**: `cygnus-core` — `transport` (`Dial`, `dial_with`, `dial_members_with`, the
transport configuration built per dial). No other crate changes.

**New dependencies**: none; the lock stays at 449.

**Interface** (additive):
- `transport::Dial { rtt: Option<Duration> }`, non-exhaustive, `Default`; `Dial::with_rtt(rtt)`;
  `Dial::initial_rtt()`; `Dial::SHORTEST` (1 ms) and `Dial::LONGEST` (333 ms);
- `Endpoint::dial_with(&self, key, locators, dial: Dial) -> Result<Connection, Error>` (async);
- `Endpoint::dial_members_with(&self, key, locators, dial: Dial) -> Result<Connection, Error>` (async).

**Tests**: `transport/tests.rs` — the bounds (US9 scenario 3); a dial from a round trip on both
protocols, the connection telling its round trip (scenario 1); the first 50 ms lost, from 10 ms and
from none (scenario 2, SC-011, timed, run alone); a peer gone with no close, the kernel answering
"port unreachable", ending by silence (scenario 4, SC-012).

**Constraints**: no iroh type in a public signature (Principle IX); stock iroh, no patch.

## Standards Consulted

- [RFC-9002] §6.2.2 — the previous connection's smoothed round trip for a connection over the same
  network; 333 ms otherwise. §6.1.2 — the timer granularity, 1 ms. §6.2.1 — the probe timeout.
- [RFC-8085] §5.2 — ICMP errors checked against what was sent; transient ones abort nothing.
- [RFC-792] p. 4, [RFC-4443] §3.1 — the destination unreachable, over IPv4 and IPv6.
- [LIT-IROH] iroh 1.7.0: `ConnectOptions::with_transport_config`, `QuicTransportConfigBuilder::initial_rtt`;
  noq-proto 1.7.0's estimator and hole punching's pacing (research R2).

## Philosophy and Goals

This feature serves **G5** (any device) through **T7**: a group on one local network reopens
connections quickly, a lost packet costing a few round trips instead of a second; and **G7** (security
without compromise) through **T8**: a report anyone on the path can forge ends no connection.

## Constitution Check

*Before Phase 0, and again after research: both pass.*

| Principle or rule | Verdict |
|---|---|
| IX Wrapped | pass — `Dial` names nothing of iroh's; the configuration is built inside `transport` |
| X Explicit errors | pass — nothing new fails; a round trip outside the bounds is taken at the nearest, documented |
| XI Distrust of packages | pass — no package added |
| XV Ready for a microcontroller | pass — `Dial` on `core` alone |
| XVI Zero-cost | pass — a dial without a round trip shares the endpoint's configuration; only one with a round trip builds its own |
| Hard rule 17 | pass — this closes the two rows it opened |

## Open Specification Deviations

The two rows this feature opened and closes. `cygnus-relay`'s 7 and `cygnus-vpn`'s 36 belong to other
crates and wait.

## Project Structure

```text
crates/cygnus-core/src/transport/mod.rs       # Dial
crates/cygnus-core/src/transport/endpoint.rs  # dial_with, dial_members_with; transport(options) per dial
crates/cygnus-core/src/transport/tests.rs     # US9
docs/transport.md
```

## Complexity Tracking

| What | Why |
|---|---|
| The transport configuration built again for a dial | iroh takes a dial's configuration whole, and offers no way back from a built one (research R1) |
