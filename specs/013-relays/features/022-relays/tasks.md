# Tasks: Relays, the peer's side

**Plan**: [plan.md](plan.md) · **Branch**: `feature/022-relays`

Labels:
- `R`: relays (013, 004 FR-034, 005, 007);
- `L`: the list that names its own path (003 FR-015).

`[P]` marks a task that can run beside the tasks around it.

## Phase 1: Specification (the maintainer's decisions)

- [x] T001 014 FR-013: no relay server in `cygnus-vpn`. 013 FR-016: `cygnus-relay`'s own configuration.
  007 SC-001 as measured. 003 FR-015.
- [x] T002 Constitution 10.2.0. 013: one home relay; FR-004 and FR-005 removed; announced relays;
  bounds. 007: `cy-serves`, no `cy-distances`. 004 FR-034: the pinned relay. 005 FR-001: `serves`.

## Phase 2: The list that names its own path (L)

- [x] T003 [L] `access/revocation.rs`: `take` refuses a list naming its signer, an issuer of its chain,
  the root, or a link of its chain. New `access::Error::OwnPath`. The module's documentation gets the
  rule (003 FR-015).
- [x] T004 [L] `access/tests.rs`: one refused list for each of the four, and the scenario of US2 #4.
  Revoking another signer's issuer still silences that signer's list.

## Phase 3: Foundations (R)

- [x] T005 [R] `relay/mod.rs`: `RelayUrl` (parse, bounds), `Check`, `Relay`, `Relays`, `RelayInfo`,
  `relay::Error` (FR-014), and the limits.
- [x] T006 [R] `relay/known.rs` (pure): the declared and announced relays; home candidates, declared
  first, then by key, at most 4; dial relays; the checks per host; `info`.
- [x] T007 [R] `record/mod.rs`: `cy-relays` (keys or URLs, at most 4, none twice) and `cy-serves`, read
  strictly and written deterministically. `RelayRef`. `Fields` gains the relays and what it serves
  (007 FR-011).
- [x] T008 [R] `config/mod.rs`, `config/toml.rs`: `Options::relays` and `Options::serves`, their
  validation, and `[[relays.home]]`, `[[relays.dial]]`, `[endpoint] serves` (005 FR-001).
- [x] T009 [R] `tls/relay.rs`: the rustls `ServerCertVerifier` over the known relays. A pinned key
  checks the certificate's key, and its handshake signature through the provider's algorithms; Web PKI
  delegates to rustls's verifier; any other host is refused (FR-001, 004 FR-034).
- [x] T010 [R] `relay/registry.rs`: the process-wide set of (key, relay) pairs (FR-012).

## Phase 4: The endpoint (R)

- [x] T011 [R] `members/mod.rs`: the place (locators, home relay, serves), signed again when it
  changes. `Member::relays`, `Member::serves`; both in the subscription (007 FR-011, FR-013).
- [x] T012 [R] `transport/endpoint.rs`: the builder gets `RelayMode::Custom` with the home candidates
  and `ca_tls_config` with `tls::relay`. The registry is checked at bind. The address watch places
  the home relay. `Endpoint::home`, `Endpoint::relays`. `Event::Home` (FR-002).
- [x] T013 [R] `transport/`: a task follows the members' changes. An announced relay (role `relay`,
  `cy-serves`, judged by the policy as `Purpose::Relay`) is taken in and out of the known relays and
  iroh's map, and the node's record signed anew. `Event::Relay` (FR-001, Q3).
- [x] T014 [R] `transport/`: a dial by key gets the locators and the relays in common. A record with no
  locator and no relay in common fails at once with `relay::Error::Unreachable` (007 FR-010, FR-002).
- [x] T015 [R] `transport/`: each connection's route from iroh's path events. `Connection::route` and
  `Event::Path` at the opening and on every change of the selected path (FR-013, FR-003). Named
  `Route`, since `admission::Path` is the policy's.

## Phase 5: Tests

- [x] T016 [R] `crates/cygnus-core/Cargo.toml`: dev-dependency `iroh-relay` 1.5.0 (`server`,
  `tls-aws-lc-rs`). `tests/contracts/cargo-deps.sh`: a ceiling for test packages (429), and a check
  that `iroh-relay`'s server never enters `cygnus-core`'s own dependencies (Q2).
- [x] T017 [R] `scripts/chain.sh cert <key> <host>`: a self-signed certificate over the key. `testset`
  makes two relays' keys and certificates, and a member with the role `relay`.
- [x] T018 [P] [R] `relay/tests.rs`:
  - URLs refused;
  - the known relays (order, bound, withdrawal);
  - in `tls/tests.rs`, beside the verifier: the right key, another key, a host not known, the Web
    PKI asked only where declared. The real Web PKI against a self-signed certificate is in T020.
- [x] T019 [P] [R] `record/tests.rs` and `config/tests.rs`:
  - `cy-relays` and `cy-serves`, their bounds, a duplicate;
  - the TOML round trip with relays;
  - every refusal naming its path.
- [x] T020 [R] `transport/relayed.rs` (tests): two stock relays on loopback.
  - Two peers with no direct path meet through a pinned relay (FR-003, FR-015, SC-005).
  - A relay the dialer did not declare is refused (FR-001).
  - The move (US4, SC-003): a node with two home candidates loses its relay, moves to the other,
    signs again, and is reached there.
  - A relayed connection says its relay, a direct one its address, and the events tell each (FR-013).
    The move from one to the other is iroh's holepunching, which loopback cannot stage: iroh tries
    every path it knows at once, and on one host the direct one always opens first.
  - An announced relay is taken, then left on revocation (Q3).
  - Two endpoints with the same key and one relay: the second is refused, and the relay is free again
    once the first closes (FR-012).
  - The `rules` mark (FR-011).
- [x] T021 [R] `tests/silence.rs`: an endpoint with an empty relay map, and only a `relay` rule, sends
  nothing (004 FR-035).

## Phase 6: Documents and checks

- [x] T022 [P] `docs/relays.md` (new), `docs/lookup.md`, `docs/transport.md`, `docs/config.md`,
  `docs/access.md`, `docs/organization.md`, `README.md`, the crate's documentation.
- [x] T023 Mark `[implemented]` with **Code** and **Test**:
  - 003 FR-015;
  - 004 FR-034;
  - 005 FR-001;
  - 007 FR-010, FR-011 and FR-013;
  - 013 FR-001 to FR-003 and FR-011 to FR-014.

  Their rows leave `specs/deviations.md` in the same commit. 013 FR-015's row narrows to
  `cygnus-relay`.
- [x] T024 `sh tests/native.sh test`, `clippy`, `mise run lint`, `sh specs/status.sh`, contracts, the
  leak check.
- [x] T025 `/speckit-converge`. Then move the plan's documents to `features/022-relays/`.
- [x] T026 The PR. Then pause: tell the maintainer `cygnus-core` is ready for crates.io.

## Phase 7: Convergence

- [x] T027 [R] `transport/relays.rs`: each function after every function it calls (`consider` calls
  `refuse` and `leave`, written after it) — AGENTS.md, coding conventions.
- [x] T028 [R] Edge case 1, FR-002, FR-014: a dial by key whose locators do not answer within the
  opening time, to a peer whose record names relays none of which is among this node's dial relays,
  fails with `relay::Error::Unreachable`, naming the peer's relays and the node's dial relays —
  today only a record with no locator at all does. Test in `transport/relayed.rs`.
