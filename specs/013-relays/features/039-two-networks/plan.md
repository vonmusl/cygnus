# Implementation Plan: Two networks of one node

**Branch**: `feature/039-two-networks` | **Specification**: [013-relays](../../spec.md)

**Input**: the six `[pending]` requirements the maintainer opened on 2027-01-01, all `cygnus-core`'s —
spec 013 FR-017, FR-018 and FR-019 with User Stories 5 and 6, SC-006, SC-007 and AD-02; spec 007 FR-022
with User Story 7; spec 004 FR-047 with User Story 8 and SC-010; spec 005 FR-001 (the relays' options).

## Summary

A node may belong to two networks at once — one endpoint each, under one key, in one process — and
join the second and leave it while the first runs on. Four things make that work well, and this feature
adds them:

1. **The relays replaced while the endpoint runs** (FR-017). `Endpoint::set_relays(relays)` takes the
   declared home and dial relays whole, or refuses them whole; the relays left are left as an announced
   relay is (AD-01), and the record is signed anew. No connection to a peer closes.
2. **How far each relay is** (FR-018). `Endpoint::reports()`: a subscription to the transport's
   report, per home candidate — the round trip over UDP on IPv4, on IPv6, and over HTTPS, or none —,
   the latest report first, the first made as the endpoint binds.
3. **An endpoint that only measures** (FR-019). `Relays::measure`: the record names no relay; the
   transport as released still takes a home relay (AD-02).
4. **The table before the endpoint** (spec 007 FR-022). `Members::new` is public: a table built over a
   store, judging and keeping records with no endpoint, then bound with `Endpoint::bind_members`, its
   records judged once.

And a test proves what already holds (spec 004 FR-047): two endpoints of one key, one closed and bound
again twice, the other's four connections untouched.

## Questionnaire of design decisions

All answered by the maintainer on 2027-01-01, each as recommended.

| # | Question | Answer | From |
|---|---|---|---|
| Q52 | iroh's unstable features | Both may be used (`unstable-net-report` here, `unstable-custom-transports` later), iroh held to `>=1.7.0, <1.8.0` | FR-018 |
| Q53 | The relay daemon with cygnus's admission | After egregora and merkv, as the constitution orders | — |
| Q54 | Merging | Each pull request merged once the suite, the lints, the contracts and the leak check pass | — |
| Q55 | An endpoint that only measures | Specified, held by an accepted deviation until cygnus's own client | FR-019, AD-02 |
| Q56 | Judging without an endpoint | The table built first, bound later; no second judgement; bound again after a close | 007 FR-022 |
| Q57 | How reports reach the application | A subscription, the latest first; no event added | FR-018 |
| Q58 | Replacing the declared relays | Home and dial together, whole or not at all | FR-017 |

## Technical Context

**Crates affected**: `cygnus-core` — `relay` (`Relays::measure`, `Report`, `Reached`, `Known`
declared anew), `transport` (`set_relays`, `reports`, `bind_members`, the map kept by one lock, the
reporting task, two errors), `members` (`new` public, the use, the signature owed), `config` (the TOML
word). No other crate changes but the tests that build `Relays` whole.

**New dependencies**: none. iroh's `unstable-net-report` feature adds no package; the lock stays at 449.

**Interface** (all additive but one field):
- `Endpoint::set_relays(&self, relays: Relays) -> Result<(), Error>` (async);
- `Endpoint::reports(&self) -> Reports`, `Reports::next(&mut self) -> Option<Report>` (async);
- `Endpoint::bind_members(options, backend, members) -> Result<Endpoint<S>, Error>` (async);
- `Members::new(network, credentials, policy, ordering, store) -> Members<S>`, `Members::network()`;
- `relay::Report`, `relay::Reached`;
- `Error::OtherNetwork { table, asked }`, `Error::TableInUse { network }`;
- `Relays::measure: bool` — a new field of a structure an application may build whole: `cygnus-core`
  0.5.0 at the next release.

**Tests**: `transport/relayed.rs` — relays replaced (US5, SC-007), refused whole (US5 scenario 2),
reports within seconds with a relay down (US6, SC-006), an endpoint that only measures (US6 scenario
3); `transport/tests.rs` — two endpoints of one key (US8, SC-010); `members/tests.rs` and
`transport/tests.rs` — the table before the endpoint, no second judgement, in use, bound again, the own
record owed (US7); `config/tests.rs` — the TOML word.

**Constraints**: no iroh type in a public signature (Principle IX); stock iroh, no patch (the
maintainer, 2026-12-26); the report's timing is the transport's.

## Standards Consulted

- [LIT-IROH] iroh 1.7.0 as released: `Endpoint::net_report`, `Report`, `RelayLatencies`, `Probe`
  (feature `unstable-net-report`); `insert_relay`, `remove_relay`; the relay actor's home choice.
- [RFC-9000] §5.3 — a connection's life independent of another endpoint's (two endpoints of one key).

## Philosophy and Goals

This feature serves **G2/G3** (the owner decides) through **T3**: the owner changes its relays, and
chooses which nodes stand for a group, while the nodes run, with no restart; **G5** (any device)
through **T7**: judging a network's records before joining it spreads the cost away from the moment a
small device must start dialing; and **G7** (security without compromise) through **T8**: a table
carried before the node joins is judged as a member's table is — no record is stored or passed on
unchecked.

## Constitution Check

*Before Phase 0, and again after research: both pass.*

| Principle or rule | Verdict |
|---|---|
| VIII The owner's relays | pass — only declared and announced relays; replaced by the application alone |
| IX Wrapped | pass — `Report`, `Reached`, `Reports` name nothing of iroh's; the unstable feature stays inside `transport` |
| X Explicit errors | pass — a list refused names the relay and why; a table of another network, or in use, is refused typed |
| XI Distrust of packages | pass — no package added; the iroh range narrowed to the release whose unstable API is read |
| XIII Subscriptions | pass — the reports give the latest first, then each new one |
| XV Ready for a microcontroller | pass — `Report` and `Reached` on `core` and `alloc` |
| XVI Zero-cost | pass — one task per endpoint, not per relay or connection; the report turned once |
| Hard rule 7 | pass — the table's state changes through its one way; the use is checked under its lock |
| Hard rule 17 | pass — this closes the six rows it opened |

## Open Specification Deviations

The six rows this feature opened and closes. `cygnus-relay`'s 7 and `cygnus-vpn`'s 36 belong to other
crates and wait (the maintainer: `cygnus-relay` and `cygnus-vpn` after egregora and merkv).

## Project Structure

```text
crates/cygnus-core/Cargo.toml              # iroh >=1.7.0, <1.8.0, feature unstable-net-report
crates/cygnus-core/src/relay/mod.rs        # Relays::measure; Report, Reached
crates/cygnus-core/src/relay/known.rs      # measuring(); declared anew
crates/cygnus-core/src/relay/tests.rs      # Reached's helpers
crates/cygnus-core/src/transport/relays.rs # declare(); the map under one lock; report_of; the reporting task
crates/cygnus-core/src/transport/endpoint.rs  # bind_members, set_relays, reports; place_of while measuring
crates/cygnus-core/src/transport/mod.rs    # Reports
crates/cygnus-core/src/transport/error.rs  # OtherNetwork, TableInUse
crates/cygnus-core/src/transport/relayed.rs   # US5, US6
crates/cygnus-core/src/transport/tests.rs  # US7 through the endpoint, US8
crates/cygnus-core/src/members/mod.rs      # new public, network(); the use; the signature owed
crates/cygnus-core/src/members/tests.rs    # US7 on the table alone
crates/cygnus-core/src/config/toml.rs, config/tests.rs   # [relays] measure
docs/relays.md, docs/transport.md, docs/lookup.md, docs/config.md
```

## Complexity Tracking

| What | Why |
|---|---|
| An unstable feature of the transport | The report is public only there; the range is held to the release it was read in (Q52), and cygnus's types stand between it and the application |
| A numbered use of the table | A task of a closed endpoint could otherwise sign after the next endpoint signed (research R4) |
