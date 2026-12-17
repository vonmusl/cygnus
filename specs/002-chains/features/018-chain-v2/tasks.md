# Tasks: Chain v2

**Input**: [plan.md](plan.md), [research.md](research.md), [data-model.md](data-model.md),
[contracts/api.md](contracts/api.md), [spec.md](../../spec.md) — FR-002, FR-007, FR-010 to FR-013; 005
FR-004

**Tests**: each task names the test that shows it; the native suites, clippy, ShellCheck and the
contracts run at the end.

## Phase 1: Specification (the maintainer's answers)

- [X] T001 Constitution 8.0.0: Principle V, a link states no time; trust ends by revocation
  (`.specify/memory/constitution.md`)
- [X] T002 002 without expiry — US4, FR-014 and its deviation row, the time claims, FR-013's and rule
  7's time —, `lx-*` → `cy-*`; FR-011 and FR-013 clarified (the empty chain, what a link lets its
  subject grant); RFC-4648 and RFC-7468 for the armour (`specs/002-chains/spec.md`,
  `specs/deviations.md`, `specs/standards.md`)
- [X] T003 [P] 003's revocation list `cy-*`; 007's edge case without expiry; `AGENTS.md`, `README.md`,
  `docs/chain.md` without expiry (`specs/003-membership/spec.md`, `specs/007-lookup/spec.md`)

## Phase 2: The reader

- [X] T004 The strict CBOR reader and the signature structure's writer, with their own tests: shortest
  heads, definite lengths, keys in order and once, UTF-8, no allocation sized by the input
  (`crates/cygnus-core/src/chain/cbor.rs`)
- [X] T005 [P] base64 and the armour's lines, with their own tests: any line length read, padding and
  trailing bits strict, at most 8 KiB (`crates/cygnus-core/src/chain/armour.rs`)

## Phase 3: Links and chains (US1, US2)

- [X] T006 `Link::from_bytes` reads a link whole in R2's order; `Role`, `Roles`, `Grants`, `LinkId`;
  `Chain::from_bytes`, `from_text`, `to_bytes`, `to_text`, `new`, `empty`; the errors
  (`crates/cygnus-core/src/chain/mod.rs`)
- [X] T007 `Chain::check` (FR-010) and `Chain::validate` (FR-002, FR-003, FR-007, FR-012, FR-013) by
  R3; `ValidatedPath` with link identifiers, roles and groups (`crates/cygnus-core/src/chain/mod.rs`)
- [X] T008 `scripts/chain.sh`: CBOR in `sh`, the options of `issue` and `sign`, the armour, `inspect`,
  and the test set — good chains with issuers, four links deep, and one broken chain per rule and per
  failure SC-001 names (`scripts/chain.sh`)

## Phase 4: Every rule broken (US3)

- [X] T009 Tests: every good chain validates with its path; another root refused; depth 1 at the
  anchor; armour and bytes one chain; a member's own link (`NotIssuer`), a grant beyond in role, group,
  grants and depth (`Beyond`), one level too deep (`TooDeep`), another algorithm, type, unknown claim,
  another encoding, a link above itself, links that do not follow on, five links, a forged signature,
  a moved link, a signature meant for anything else, a key of small order or naming no node, garbled
  armour (SC-001, SC-003); rule 5 stays the transport's `LeafNotProven` test and rule 7 the lists'
  blacklist tests, both on v2 chains (`crates/cygnus-core/src/chain/tests.rs`)
- [X] T010 [P] Four links validated ten times, the fastest under 2 ms (SC-002); the seeded mutation
  fuzzer, 100 000 inputs, no panic (SC-004) (`crates/cygnus-core/src/chain/tests.rs`)

## Phase 5: Where chains travel

- [X] T011 The admission message: kind, two-byte length, chain bytes; its errors; the transport's tests
  on v2 chains (`crates/cygnus-core/src/transport/admit.rs`, `error.rs`, `tests.rs`)
- [X] T012 [P] The configuration's chain as its armour, absent for an authority; test
  `the_toml_form_gives_the_same_configuration` and the chain's refusals (005 FR-004)
  (`crates/cygnus-core/src/config/toml.rs`, `crates/cygnus-core/src/config/tests.rs`)
- [X] T013 [P] The lists, TLS and identity tests read the test set's new chains; what only the 128-byte
  links used leaves (`crates/cygnus-core/src/lists/`, `tls/`, `identity/`)

## Phase 6: Documents and checks

- [X] T014 [P] `docs/chain.md` (the links, the reader, validation, the armour, the tooling),
  `docs/config.md`, `docs/transport.md` (the admission message), `README.md`
- [X] T015 002 FR-002, FR-007, FR-010, FR-011, FR-012, FR-013 and 005 FR-004 `[implemented]` with
  their **Code** and **Test**; their rows leave `specs/deviations.md` in the same commit
- [X] T016 `mise run test`, `mise run clippy`, `mise run lint`, `mise run spec-status`
- [X] T017 `/speckit-converge`
- [X] T018 Move `plan.md`, `research.md`, `data-model.md`, `quickstart.md`, `contracts/` and
  `tasks.md` to `features/018-chain-v2/`
