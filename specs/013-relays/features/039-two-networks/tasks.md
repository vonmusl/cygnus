# Tasks: Two networks of one node

**Plan**: [plan.md](plan.md) | **Research**: [research.md](research.md) | **Specification**: [spec.md](../../spec.md)

Labels: `[R-US5]`, `[R-US6]` spec 013's User Stories 5 and 6; `[L-US7]` spec 007's User Story 7;
`[T-US8]` spec 004's User Story 8. `[P]` may run beside the tasks around it.

## Phase 1 — The relays' values (FR-018, FR-019, spec 005 FR-001)

- [x] T001 [R-US6] `crates/cygnus-core/Cargo.toml`: iroh `>=1.7.0, <1.8.0` with `unstable-net-report`, the reason beside it (R1, Q52)
- [x] T002 [R-US6] `crates/cygnus-core/src/relay/mod.rs`: `Relays::measure`; `Report { relays }` and `Reached { relay, ipv4, ipv6, https }` with `reached()` and `latency()`, on `core` and `alloc` (R6, R7)
- [x] T003 [R-US6] `crates/cygnus-core/src/relay/known.rs`: `measuring()`; `declared(relays)` — what the node knows with other declared relays and the same announced ones (R3)
- [x] T004 [P] [R-US6] `crates/cygnus-core/src/config/toml.rs`, `crates/cygnus-core/src/config/tests.rs`: `[relays] measure`, read and refused as the other words are (R7)
- [x] T005 [P] [R-US6] `crates/cygnus-core/src/relay/tests.rs`: `Reached`'s helpers; `Known` declared anew keeps the announced relays

## Phase 2 — The table before the endpoint (spec 007 FR-022)

- [x] T006 [L-US7] `crates/cygnus-core/src/members/mod.rs`: `Members::new` public with the bound at `MAX_MEMBERS`, `bounded` for the tests; `network()`; the credentials and the policy for the endpoint; the numbered use — taken, checked under the state's lock by every signing of the node's record, given back when dropped; the signature owed for an own record passed while unused (R4)
- [x] T007 [L-US7] `crates/cygnus-core/src/members/tests.rs`: a table with no endpoint takes a member's record and refuses a forged one; signs nothing of its own; an own record newer than its own, passed while unused, signed past at the next use, even at the same place; a second use refused while the first is held; the use given back

## Phase 3 — The endpoint (FR-017, FR-018, FR-019, spec 007 FR-022)

- [x] T008 [L-US7] `crates/cygnus-core/src/transport/error.rs`: `OtherNetwork { table, asked }`, `TableInUse { network }`
- [x] T009 [L-US7] `crates/cygnus-core/src/transport/endpoint.rs`: `bind_members(options, backend, members)` — the options and backend checked, the network the table's, the use taken and kept until the endpoint closes or is dropped; `bind_with` as `Members::new` off the runtime then `bind_members`; the module's page no longer says one endpoint per node (R4)
- [x] T010 [R-US5] `crates/cygnus-core/src/transport/relays.rs`: `Relaying::declare(relays)` — the registry holds the new, gives back what it took when one is refused, then gives back the old; iroh's map kept behind one asynchronous lock and brought to the home candidates now by every writer; the announcing task moved to it (R3)
- [x] T011 [R-US5] `crates/cygnus-core/src/transport/endpoint.rs`: `set_relays(relays)` — validated, checked against the backend's Web PKI, declared, the map brought along, the place signed; refused whole, `Closed` once the endpoint is closed (FR-017)
- [x] T012 [R-US6] `crates/cygnus-core/src/transport/relays.rs`, `crates/cygnus-core/src/transport/mod.rs`, `crates/cygnus-core/src/transport/endpoint.rs`: `report_of` — each home candidate, the report's round trips by probe, a candidate it leaves out unreached —; the reporting task, aborted at close; `Endpoint::reports()` and `Reports::next()` (R1, R6)
- [x] T013 [R-US6] `crates/cygnus-core/src/transport/endpoint.rs`: `place_of` names no relay while the node only measures (FR-019, R2)

## Phase 4 — The proofs

- [x] T014 [R-US5] `crates/cygnus-core/src/transport/relayed.rs`: a member at home at relay A, with a connection to a peer, given {B}: at home at B and its record naming B within 10 seconds, the connection carrying messages after (US5 scenario 1, SC-007); a list with a relay another endpoint of the key holds, or one under the Web PKI the backend cannot check, refused whole, the relays in use unchanged (US5 scenario 2)
- [x] T015 [R-US6] `crates/cygnus-core/src/transport/relayed.rs`: an endpoint that only measures, two home candidates, one down: its first report within 10 seconds gives the round trip to the one that runs and the other unreached; its record names no relay; a second subscription gives the same report at once (US6, SC-006)
- [x] T016 [L-US7] `crates/cygnus-core/src/transport/tests.rs`: a table built with no endpoint, a member's record in it; an endpoint bound with it holds the record with the policy asked nothing more, and signs the node's record; a second endpoint refused while the first is open; one of another network refused; the first closed, another bound with the table at once, the record signed past (US7)
- [x] T017 [T-US8] `crates/cygnus-core/src/transport/tests.rs`: two endpoints of one key — the local with no relay and connections to four peers, the global at a relay, closed and bound again twice —; the four connections carry messages after, the local published no event, lists no relay, and cannot dial by key a member only the global table holds (US8, SC-010)

## Phase 5 — Pages and convergence

- [x] T018 [P] `docs/relays.md`, `docs/transport.md`, `docs/lookup.md`, `docs/config.md`: relays replaced, reports, measuring, the table before the endpoint, two endpoints of one key
- [x] T019 `specs/013-relays/spec.md`, `specs/007-lookup/spec.md`, `specs/004-transport/spec.md`, `specs/005-configuration/spec.md`: the states, code and tests of the six requirements; `specs/deviations.md`: the six rows gone
- [x] T020 the full suite, the lints, the contracts; the plan moved to `specs/013-relays/features/039-two-networks/`
