# Tasks: Keys only

**Plan**: [plan.md](plan.md) · **Branch**: `feature/021-keys-only`

Labels: `K` keys only (001, 002, 004, 005, 014), `S` the store (007). `[P]` runs beside the tasks
around it.

## Phase 1: Specification (the maintainer's decisions)

- [x] T001 Constitution 10.0.0: Principle VII, G1, G4, G5, Principle I; AGENTS.md and the README follow
- [x] T002 Specifications 001, 002, 003, 004, 005, 007, 014, the standards, the checklists, 17 rows

## Phase 2: Keys alone (K)

- [x] T003 `identity/key.rs`: `PublicKey` `#[repr(transparent)]`, `as_bytes`, `From` both ways with
  `[u8; 32]`; no refusal of a key with 128 leading zero bits (002 FR-001)
- [x] T004 `crates/cygnus-vpn`: manifest (`publish = false`, `cygnus-core` by path and version,
  `thiserror`), `lib.rs`, `address/mod.rs` and `address/tests.rs` moved from `cygnus-core`'s
  `identity/`, `NodeId::of` in place of `PublicKey::id`; the workspace's members; the
  `cargo-deps` contract's closed list for it (014 FR-028 to FR-035)
- [x] T005 `identity/mod.rs`: keys alone, `identity::Error` reading a key (001 FR-009, FR-014)
- [x] T006 Every `NodeId` of `chain/`, `access/`, `lists/`, `tls/`, `transport/`, `members/` becomes
  the `PublicKey`; `Peer::id`, `address`, `subnet`, `Endpoint::id`, `Credentials::id` leave (001
  FR-014, 004 FR-007, FR-009)
- [x] T007 `config/`: no prefix in `Options` or `[endpoint]` (005 FR-001)

## Phase 3: The store (S)

- [x] T008 `record/`: public; `Record::from_stored`; its reading accessors public
- [x] T009 `members/store.rs` in place of `table.rs`: `Store`, `MemoryStore` (007 FR-021)
- [x] T010 `members/mod.rs`: `Members<S>` over the store — the bound counted by `Members`, the own
  place kept; `Member` without address or subnet; `get` the one lookup; the judgement at start, the own
  record passed to the ordering, `refused_at_start` (007 FR-009, FR-013, FR-021)
- [x] T011 `transport/endpoint.rs`: `Endpoint<S>`, `bind_with`, the judgement at start on a blocking
  thread; `lib.rs` exports

## Phase 4: Tests

- [x] T012 `members/tests.rs`: the table's tests by key; the same over a store of bytes made for the
  test; a store holding four records at start; the node's own record at start; the judgement at start
  timed over 256 records
- [x] T013 [P] `transport/tests.rs`, `tests/silence.rs`, `config/tests.rs`, `chain/tests.rs`,
  `access/tests.rs`, `lists/tests.rs`, `tls/tests.rs`: keys in place of identifiers; a key with 128
  leading zero bits read like any (002 FR-001); every error names the key (001 SC-006)

## Phase 5: Documents and checks

- [x] T014 [P] `docs/identity.md`, `docs/address.md` (new), `docs/lookup.md`, `docs/transport.md`,
  `docs/config.md`, `docs/chain.md`, `docs/organization.md`, `README.md`, the crates' documentation
- [x] T015 001 FR-009, FR-014, 002 FR-001, 004 FR-007, FR-009, 007 FR-009, FR-021, 014 FR-028 to
  FR-035 `[implemented]`, with **Code** and **Test**; their rows leave `specs/deviations.md` in the same
  commit; 005 FR-001's and 007 FR-013's rows narrow to the relays
- [x] T016 `mise run test`, `mise run clippy`, `mise run lint`, `mise run spec-status`
- [x] T017 `/speckit-converge`
- [x] T018 Move `plan.md`, `research.md`, `data-model.md`, `quickstart.md`, `contracts/` and `tasks.md`
  to `features/021-keys-only/`
