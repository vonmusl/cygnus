# Implementation Plan: Introductions

**Branch**: `feature/042-introductions` | **Specification**: [013-relays](spec.md)

**Input**: the eleven `[pending]` requirements the maintainer opened on 2027-01-01, all `cygnus-core`'s —
spec 013 FR-020 to FR-025 with User Story 7 and SC-008, spec 003 FR-018 to FR-020, spec 004 FR-052, spec
005 FR-007.

## Summary

A member of a network no relay serves is reached from outside through an **introducer**, a member of two
networks. An asker admitted at the introducer's outer endpoint asks it for the members of its inner
network, then for an introduction to one of them at a relay the asker declares. The introducer dials
that member on the inner endpoint and tells it whom to expect and where. The member goes home at that
relay, if its own configuration lists it for introductions, and answers once it is there. The
introducer then gives the asker the member's network, and the asker dials the member at the relay,
naming that network. The connection is the two ends' own: it starts through the relay, and the transport
punches a direct path when it can. The introducer carries nothing of it.

While a member takes introductions, it admits through a relay, and from outside its network, only the
keys introduced to it. An introduction holds until every connection it let in has ended, until no dial
comes within the wait, or until the member's policy revokes the introducer. When the member holds none,
it leaves the relay.

## Questionnaire of design decisions

All answered by the maintainer on 2027-01-01, each as recommended.

| # | Question | Answer | From |
|---|---|---|---|
| Q72 | The flow: the asker always starts, on demand; the member takes a public relay only for the introduction, and the asker dials it there | Yes | FR-020 to FR-024 |
| Q73 | Where the introduction lives | In `cygnus-core`: a small protocol between asker, introducer and member, judged under a rule direction of its own, deny by default | FR-020, FR-021; 003 FR-018 |
| Q74 | What the member admits while it is exposed | Only the keys introduced to it, enforced by `cygnus-core`, before its policy reads them | FR-023 |
| Q75 | Which relay the member takes | The one the asker names, only if it is on the member's own list for introductions | FR-022; 005 FR-007 |
| Q76 | When the member leaves the relay | When the introduced connection ends, or when no dial comes within the wait | FR-022 |
| Q77 | Leave once the connection has gone direct, as libp2p's DCUtR does | No: the relay stays until the connection ends, as the transport's backup path | FR-022, edge cases |
| Q78 | Whether an introduction outlives its introducer's admission | No: the member's policy revoking the introducer ends its introductions and closes the connections they let in | FR-022, US7 scenario 7 |
| Q69 (kept) | A dial names the network it asks for | Yes | 004 FR-052; 003 FR-019 |
| Q62 (kept) | Cygnus's own bytes in the stable profile | The introduction protocol and its close code join `cygnus-stable-v1` before its first release | FR-025 |

## Technical Context

**Crates affected**: `cygnus-core` alone — a new pure module `introduce` (the protocol's messages), a
new live module `transport/introductions.rs` (the asker, the introducer, the member), and changes to
`config`, `admission`, `access`, `relay::known`, `transport` (`admit`, `endpoint`, `relays`, `error`,
`mod`) and the stable profile's vectors.

**New dependencies**: none; the lock stays at 449.

**Interface** (additive, except the variants added to public enums, which cygnus-core 0.5.0 carries
anyway):
- `config::Introductions { speaks, alpn, relays, wait, held }`, `Options::introductions`; TOML
  `[introductions]` and `[[introductions.relays]]`;
- `transport::Dial::network` and `Dial::in_network(root)` (FR-052);
- `Endpoint::dial_introducer(key, locators) -> Introducing`; `Introducing::members()`,
  `Introducing::introduce(member, &relay) -> Introduction`;
  `Endpoint::dial_introduced(&Introduction, Dial) -> Connection` (FR-024);
- `Endpoint::introduce(Arc<Endpoint<T>>) -> Introducer`, which answers askers while it is kept
  (FR-021);
- `introduce::{Message, Why}`, the protocol's bytes (FR-020, FR-025);
- `admission::Purpose::Introduce`, `Candidate::introduced()` (003 FR-020);
- `access::Direction::Introduce`, the rule word `introduce` (003 FR-018);
- `transport::Refusal::NotIntroduced` (code 2^32 + 8), `Error::NotIntroduced`, `Error::Introduction`,
  `Error::NotDeclared`.

**Tests**: `introduce/tests.rs` (messages, bounds, the vectors); `transport/introduced.rs` (each
scenario of User Story 7 against iroh's own relay server on loopback, SC-008 timed); `access/tests.rs`
(the direction, a dial into a declared root); `config/tests.rs` (options and TOML); `relay/tests.rs`
(the introduced relay in what the node knows).

**Constraints**: stock iroh 1.7, no patch; no iroh type in a public signature (Principle IX); the
protocol's messages on `core` and `alloc` (Principle XV).

## Standards Consulted

- [LIT-IROH] iroh 1.7.0 — `Endpoint::insert_relay`, `remove_relay` and `watch_addr`; a home relay given
  up stays connected until a minute passes with nothing sent through it (AD-01); hole punching runs
  inside a connection that started on a relay path (research R1).
- [RFC-7301] §3.1 — the protocol named in the ALPN.
- [NIST-800-53] AC-3 — access enforcement: the direction `introduce`, introduced keys alone through a
  relay.
- Read for inspiration, none of them cited as governing (research R8): RFC 8599 (push notification
  with SIP), libp2p Circuit Relay v2 and DCUtR, Syncthing's introducer and relay protocol v1, Nebula's
  lighthouse, punchy and relays, RFC 8445 (ICE), RFC 8656 (TURN).

## Philosophy and Goals

This feature serves **G1** (reach your own computers from anywhere) through **T1** and **T5**: a machine
behind a NAT, on a network no relay serves, is reached from outside with no member carrying its traffic.
It also serves **G7** (security without compromise) through **T8**: the machine is exposed only while an
introduction holds, only to the keys introduced, and only at a relay its owner listed.

## Constitution Check

*Before Phase 0, and again after research: both pass.*

| Principle or rule | Verdict |
|---|---|
| I Transfer only | pass — the introducer dials and answers; it carries nothing of the connection it introduces |
| VIII Nothing unwritten connects | pass — a member goes to a relay only on an introduction, only among the relays its configuration lists; with no `introduce` rule, no introduction is asked or made |
| IX Wrapped, stable wire | pass — no iroh type in a public signature; the protocol's bytes join `cygnus-stable-v1` with vectors |
| X Explicit errors | pass — each refusal says why, in a code both ends read |
| XIII Events, not polling | pass — the member leaves the relay on the connection's end, the wait's end or a verdict; the only timer is the wait, where no event exists |
| XIV Deny by default | pass — a new direction, with no rule nothing passes; revocation of the introducer ends what it introduced |
| XV Ready for a microcontroller | pass — the messages on `core` and `alloc`, every size bounded |
| XVI Zero-cost | pass — the introducer's inner endpoint is reached through one trait object, asked per request |

## Open Specification Deviations

The eleven rows this feature opened and closes. `cygnus-relay`'s 7 and `cygnus-vpn`'s 36 belong to
other crates and wait.

## Project Structure

```text
crates/cygnus-core/src/introduce/mod.rs          # the messages and why an introduction is refused
crates/cygnus-core/src/introduce/tests.rs
crates/cygnus-core/vectors/stable-v1/introduce.hex
crates/cygnus-core/src/transport/introductions.rs # the asker, the introducer, the member
crates/cygnus-core/src/transport/introduced.rs    # US7 against iroh's relay server
crates/cygnus-core/src/transport/{admit,endpoint,relays,error,mod}.rs
crates/cygnus-core/src/relay/known.rs             # the relay of the introductions
crates/cygnus-core/src/access/{mod,rules}.rs      # the direction introduce; a dial into a declared root
crates/cygnus-core/src/admission/mod.rs           # Purpose::Introduce, Candidate::introduced
crates/cygnus-core/src/config/{mod,toml}.rs       # Introductions
docs/transport.md, docs/wire.md, docs/access.md, docs/config.md, docs/organization.md
```

## Complexity Tracking

| What | Why |
|---|---|
| A task that moves the node's relay, fed by a channel | The relay map and the node's record change on the endpoint's generic table, while admission, which starts and ends introductions, is not generic (research R4) |
| A hold of the policy per introduction | The introducer's connection ends once it is answered; a revocation that comes later must still reach the introductions it made (Q78, research R6) |
