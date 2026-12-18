# Implementation Plan: Relays, the peer's side

**Branch**: `feature/022-relays` | **Specification**: [013-relays](spec.md), with [003-membership](../003-membership/spec.md), [004-transport](../004-transport/spec.md), [005-configuration](../005-configuration/spec.md) and [007-lookup](../007-lookup/spec.md)

**Input**: the deviations of `cygnus-core` that remain after the keys-only work, and the maintainer's
decisions of 2026-12-18: 013 FR-001, FR-002, FR-003, FR-011 to FR-015 (FR-015 for its peer's part);
003 FR-015; 004 FR-034; 005 FR-001 (the relays); 007 FR-010, FR-011, FR-013 (the relays)

## Summary

A node reaches a peer through a relay when no direct path is known, and can be found at a relay
when it cannot be reached directly. A node keeps two lists of relays:
- **Home relays**: up to four candidates, declared first, then those its network announces. iroh keeps
  the node connected at one of them, the nearest. The node's record names that relay, and is signed
  again whenever the node moves.
- **Dial relays**: the relays it may go through to reach others.

A relay is either declared by its URL and the Ed25519 key it proves, or declared by its URL alone and
checked under the Web PKI, or announced by the network: a member whose chain grants it the role
`relay`, whose record says where it serves, and which a `relay` rule allows. Any other relay is
refused by the TLS check itself.

Every connection publishes whether its path is direct or relayed, and through which relay. The wire
stays iroh's: a stock iroh relay carries cygnus's traffic as it carries anyone's, and the tests prove
it against one. With this branch, `cygnus-core` has no open deviation, and it is ready for crates.io.

## Philosophy and Goals

- **G2 — Through any NAT, any firewall**, through **T2** and **T5**: a peer that cannot be reached
  directly is reached through a relay at once, and moves to a direct path when one opens.
- **G3 — The owner's own infrastructure**, through **T3**: no relay unless named. The network's own
  relay is named once, as a member, and every node it allows can use it.
- **G5 — A foundation, not a product**, through **T7**: any application on `cygnus-core` speaks to any
  stock iroh relay, unchanged.
- **G7 — Secure and private by default**, through **T8**:
  - a relay is checked by its key, or by the Web PKI;
  - an undeclared relay fails its TLS check;
  - a record names one relay, and no distances.

## Design Questionnaire

Answered by the maintainer on 2026-12-18.

| # | Question | Answer |
|---|---|---|
| Q1 | Several home relays at once (spec 013 as written), or iroh's one? | One, the iroh way: up to four candidates; iroh keeps the node at the nearest and moves it when it is lost; the record names it. FR-004, FR-005 and `cy-distances` are dropped. cygnus's own implementation of iroh's protocol, once iroh is dropped, must allow several at once, at the application's choice (constitution 10.2.0, Principle XV) |
| Q2 | How is FR-015 proved? | Against iroh's stock relay server, a test-only dependency (`iroh-relay`, feature `server`). The lock grows from 382 to 429 packages, all test-only, and `ring` is compiled into the tests |
| Q3 | How may a node use a relay its network announces? | As a dial relay and as a home candidate, once a `relay` rule allows it. Its URL comes from its record (`cy-serves`), its key is the one that signs that record. It is inserted into iroh's relay map when its record is taken, and removed when the record is dropped |
| — | The relay daemon's configuration (asked with the keys-only PR) | `cygnus-relay`'s own files (013 FR-016); `cygnus-vpn` names only the relays its nodes use (014 FR-013) |
| — | A revocation list that names its own path (asked with the keys-only PR) | Refused whole: a root or its own issuers cannot revoke themselves (003 FR-015). As written, the signer itself and the links of its chain are refused too: a list revoking its own signer already counted for nothing |

## Technical Context

**Crates affected**: `cygnus-core` alone.
- `relay/` (new): the peer's side of relays.
  - `mod.rs` holds:
    - `RelayUrl`: an `https` URL of at most 256 bytes;
    - `Relay`: a URL and how it is checked, `Check::Key` or `Check::WebPki`;
    - `Relays`: the home and dial lists, bounded;
    - `RelayInfo`: what the application is shown;
    - the module's `Error`.
  - `known.rs` (pure) holds the known relays: those declared, and those announced and allowed. It
    answers which relays are home candidates, which are dial relays, and how a host is checked.
  - The rustls server-certificate check over the known relays lives in `tls/relay.rs`, since rustls
    is named in `tls/` alone (Principle IX, the wrapped-libraries contract). `relay/` reads its URLs
    itself, strictly, so that iroh stays in `transport/`.
  - `registry.rs` holds the process-wide set of (key, relay) pairs, so that two endpoints with the
    same key never share a relay (FR-012).
- `record/`: `cy-relays` (at most 4: a relay's key, or its URL for a relay checked under the Web
  PKI) and `cy-serves` (a URL), read strictly and written deterministically.
- `members/`: the node's place, meaning its locators, its home relay and the URL it serves. A new
  record is signed when any of them changes. `Member` shows its relays and what it serves.
- `transport/`:
  - The builder gets iroh's relay map with the home candidates, and the verifier over the known relays.
  - The address watch adds the home relay.
  - A task follows the members' changes and takes announced relays in and out.
  - A dial by key gets the peer's relays that are also dial relays.
  - Each connection publishes its path.
  - `Endpoint::home` and the `Home` event tell where the node is.
- `access/`:
  - `revocation.rs`: a list that names its own path is refused (003 FR-015).
  - the role `relay` and a rule of the direction `relay` decide announced relays, asked of the
    policy for `Purpose::Relay` (`admission/`) and kept watched while the relay is taken.
- `config/`: `Options::relays`, `Options::serves`, the TOML form of both, and validation.

**Language**: Rust 2024, as pinned.

**Dependencies**: none added to `cygnus-core`'s own. `iroh-relay` 1.5.0 with `server` and
`tls-aws-lc-rs` is a dev-dependency, test-only (Q2). It forces `tls-ring` on, and its test server uses
`ring` while the peers keep aws-lc-rs.

**Testing**: the native suite in the container, with no network. Relays are iroh's stock server run in
the test, on loopback, each with a self-signed certificate over an Ed25519 key. `scripts/chain.sh`
makes the keys and certificates with `openssl`, as it makes every key the tests use.

**Performance**:
- A dial pays nothing for relays when a direct path is known.
- The certificate check of a pinned relay costs one Ed25519 verification per TLS handshake.
- Taking an announced relay costs a rule's judgement on its member's event.

**Constraints**:
- No iroh type crosses `cygnus-core`'s interface (Principle IX).
- `relay/known.rs` and `record/` stay pure (`core` and `alloc`).
- The relay map is changed only on events: a record taken or dropped, the access rules changed.

## Standards Consulted

| ID | Clause | Used for |
|---|---|---|
| `LIT-IROH` | relays, home relay, `RelayMode::Custom`, `insert_relay`, paths | The relays as released: one home relay, others on demand, paths per connection |
| `RFC-8446` | §4.4.2, §4.4.3 | A pinned relay's certificate: its key, and its signature over the handshake |
| `RFC-9308` | §2 | Networks that block UDP, which the relay's TLS over TCP answers |
| `NIST-800-53` | AC-2, SC-7, SI-11 | A list refused when it names its own path; only named relays; the errors |

## Constitution Check

| Principle / rule | Verdict |
|---|---|
| II Fail closed | pass — a relay neither declared nor announced and allowed fails its TLS check; an announced relay leaves when its member's record does |
| III The strongest by default | pass, amended in 10.2.0 — a pinned relay is checked by its key alone; the Web PKI otherwise; the peers' key exchanges and suites, as FR-034 says |
| VII The key is the name | pass — a relay is named by its key in the record; its URL only where it has no key |
| VIII P2P first | pass — a relay only when no direct path is known, left when one opens; iroh's wire unchanged; no relay by default |
| IX Opaque library | pass — `RelayUrl`, `Relay`, `RelayInfo` are `cygnus-core`'s; iroh's types stay inside `transport/`, rustls's inside `tls/` |
| XI Distrust of packages | pass — no package for `cygnus-core`; the stock relay server is test-only, on the maintainer's word (Q2), with a test ceiling of its own in the contract |
| XIII Event-driven | pass — the home relay from iroh's watcher, announced relays from the members' changes, paths from iroh's path stream; nothing polls |
| XV Ready for a microcontroller | pass — the known relays and the record are pure |
| XVI Zero-cost abstractions | pass — the verifier is the one `dyn` rustls asks for; nothing else is boxed |

## Open Specification Deviations

| Specification | Requirement | What the code does today | Does this plan fix it? |
|---|---|---|---|
| `003-membership` | FR-015 | Holds a list naming its own path; it silences lists, revokes no member | yes |
| `004-transport` | FR-034 | Every server checked under the Web PKI | yes |
| `005-configuration` | FR-001 | No relays in the structures | yes |
| `007-lookup` | FR-010, FR-011, FR-013 | No relay in records, dials or the subscription | yes |
| `013-relays` | FR-001 to FR-003, FR-011 to FR-014 | No relay is used | yes |
| `013-relays` | FR-015 | No relay is used | in part: the peer's side; the row stays for `cygnus-relay` |
| `013-relays` | FR-006 to FR-010, FR-016 | `cygnus-relay` is not built | no: `cygnus-relay`, after `cygnus-core` is published |
| `014-vpn` | FR-001 to FR-027, FR-036, FR-037 | `cygnus-vpn` is not built | no: the vpn work |

## Standards Deviations Found

None.

## Impact on the Living Specification

Made in this branch's documentation commits, before this plan:
- constitution 10.2.0: Principle XV's own implementation may hold several home relays; Principle III
  allows a relay checked by its key;
- spec 013:
  - one home relay;
  - FR-004 and FR-005 gone;
  - announced relays as home and dial candidates;
  - the bounds on dial relays and URLs;
  - the relay server's own configuration (FR-016);
- spec 014: no relay server's block;
- spec 007: `cy-serves`, no `cy-distances`, and SC-001 as measured;
- spec 003: FR-015;
- spec 004: FR-034 with the pinned relay;
- spec 005: FR-001 with what a node serves.

At the end of this work, every row of `cygnus-core` leaves. 013 FR-015's row is narrowed to
`cygnus-relay`.

## Project Structure

### Documents of this feature

```text
specs/013-relays/
├── spec.md
├── plan.md  research.md  data-model.md  quickstart.md  contracts/api.md  tasks.md
└── features/022-relays/   # where they move in the PR that closes the work
```

### Source code

```text
crates/cygnus-core/Cargo.toml                                 # dev-dependency iroh-relay (server)
crates/cygnus-core/src/relay/mod.rs, known.rs, registry.rs, tests.rs   # new
crates/cygnus-core/src/tls/relay.rs                           # new: the relays' certificate check
crates/cygnus-core/src/record/mod.rs, tests.rs                # cy-relays, cy-serves
crates/cygnus-core/src/members/mod.rs, tests.rs               # the place, the member's relays
crates/cygnus-core/src/transport/endpoint.rs, mod.rs, error.rs, tests.rs, relayed.rs (new tests)
crates/cygnus-core/src/access/revocation.rs, mod.rs, tests.rs # 003 FR-015
crates/cygnus-core/src/config/mod.rs, toml.rs, tests.rs       # relays, serves
crates/cygnus-core/tests/silence.rs                           # an empty relay map stays silent
scripts/chain.sh                                              # a relay's certificate
tests/contracts/cargo-deps.sh                                 # the test ceiling, iroh-relay test-only
docs/relays.md (new) docs/lookup.md docs/transport.md docs/config.md docs/access.md docs/organization.md README.md
```

**Structure decision**: `relay/` is a module of its own, as `access/` and `members/` are. The pure
part (`known.rs`, the URL) is kept apart from the process-wide registry, and the certificate check
sits in `tls/` with the rest of rustls, as `record/` is kept apart from `transport/`.

## Complexity Tracking

> Not needed: no violation to justify.
