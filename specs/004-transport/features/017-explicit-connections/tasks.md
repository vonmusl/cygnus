# Tasks: Explicit Connections

**Input**: [plan.md](plan.md), [research.md](research.md), [data-model.md](data-model.md),
[contracts/api.md](contracts/api.md), [spec.md](../../spec.md) — FR-025, FR-027, FR-035, FR-036; 005 FR-001,
FR-003

**Tests**: each task names the test that shows it; the native suites, clippy, ShellCheck and the
contracts run at the end.

## Phase 1: Specification (the maintainer's answers)

- [X] T001 Rewrite 004's summary, scope, FR-001's wording, FR-025, FR-036 and the assumptions: no
  local-network discovery in `cygnus-core`; the requirements checklist's multicast DNS line; FR-036's
  row (`specs/004-transport/spec.md`, `specs/004-transport/checklists/requirements.md`,
  `specs/deviations.md`)
- [X] T002 [P] 005 FR-001 and FR-003 without the local network (`specs/005-configuration/spec.md`)
- [X] T003 [P] 014 User Story 5, FR-024, the grammar's `discovery beacon` and its checklist line:
  egregora's sealed beacon, off by default (`specs/014-vpn/spec.md`,
  `specs/014-vpn/checklists/requirements.md`)
- [X] T004 [P] `RFC-6762` leaves the catalogue; 007 AD-01 (BLAKE3 for the filters) retires with the
  filters, with its reference and checklist line; egregor becomes egregora in every living document
  (`specs/standards.md`, `specs/007-lookup/`, `specs/014-vpn/`, `README.md`, `docs/lookup.md`,
  `.specify/memory/constitution.md`)

## Phase 2: What leaves

- [X] T005 Remove the public table: the feature `table`, `transport/table.rs`, the two crates,
  `config::Table` and `[table]` (`crates/cygnus-core/Cargo.toml`, `src/transport/`, `src/config/`)
- [X] T006 Remove the lookup among linked nodes: `src/lookup/`, `transport/found.rs`, the feature
  `lookup`, `config::Lookup`, `config::LookupPeer`, the lookup's ALPN, links and tasks in the endpoint,
  `admission::Purpose::Lookup`, what only the lookup used in `identity/` and `tls/`, `blake3` and its
  profile (`crates/cygnus-core/`, `Cargo.toml`)
- [X] T007 The dependency contract's closed list, wrapping rules and ceiling
  (`tests/contracts/cargo-deps.sh`, `tests/contracts/wrapped-libraries.sh`)

## Phase 3: Nothing unwritten connects

- [X] T008 The port mapping off by default (`crates/cygnus-core/src/config/mod.rs`); test
  `the_defaults_are_the_recommended_ones` (`crates/cygnus-core/src/config/tests.rs`)
- [X] T009 A dial with no locator fails at once with `Error::NoLocator { key }`, before taking a place
  (`crates/cygnus-core/src/transport/endpoint.rs`, `error.rs`); test
  `a_key_with_no_locator_fails_at_once` (`crates/cygnus-core/src/transport/tests.rs`)
- [X] T010 A TOML file naming `[endpoint.table]` or `[endpoint.lookup]` is refused as unknown; test
  `removed_sections_are_unknown` (`crates/cygnus-core/src/config/tests.rs`)
- [X] T011 An endpoint with only its credentials sends nothing for 30 s, on the namespace's counters;
  test `an_endpoint_with_only_its_credentials_sends_nothing` (`crates/cygnus-core/tests/silence.rs`)

## Phase 4: Documents and checks

- [X] T012 [P] `docs/transport.md`, `docs/config.md`, `docs/lookup.md` (specified, not built),
  `docs/organization.md`, `README.md`
- [X] T013 004 FR-025, FR-035, FR-036 `[implemented]`, and FR-027 back to `[field validation]` (a real
  router: CHK002), with their **Code** and **Test**; their rows leave `specs/deviations.md` in the same
  commit, and 007's pending requirements lose the paths of the code that left
  (`specs/004-transport/spec.md`, `specs/007-lookup/spec.md`)
- [X] T014 `mise run test`, `mise run clippy`, `mise run lint`, `mise run spec-status`; the lock's count
- [X] T015 `/speckit-converge`
- [X] T016 Move `plan.md`, `research.md`, `data-model.md`, `quickstart.md`, `contracts/` and
  `tasks.md` to `features/017-explicit-connections/`
