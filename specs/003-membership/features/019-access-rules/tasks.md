# Tasks: Access rules

**Input**: [plan.md](plan.md), [research.md](research.md), [data-model.md](data-model.md),
[contracts/api.md](contracts/api.md), [spec.md](../../spec.md) — FR-002, FR-004, FR-007 to FR-014; 004 FR-004,
FR-009, FR-028; 005 FR-003

**Tests**: each task names the test that shows it; the native suites, clippy, ShellCheck and the
contracts run at the end.

## Phase 1: Specification (the maintainer's answers)

- [X] T001 Constitution 9.0.0: Principles II and V; Principles XV and XVI; G5; hard rule 26; `AGENTS.md`
  and `README.md` (`.specify/memory/constitution.md`)
- [X] T002 003's roles, lists by order and per signer, qualifiers, the network; FR-002 reopened with its
  row; 004 US5 scenario 2; RFC-4632 (`specs/003-membership/spec.md`, `specs/004-transport/spec.md`,
  `specs/deviations.md`, `specs/standards.md`)

## Phase 2: Shared pieces

- [X] T003 `cose/`: the strict CBOR reader moved from `chain/`, and the COSE_Sign1 envelope of a given
  type — headers, payload, signature, the signature structure —; `chain/` reads links through it, its
  errors unchanged; the crate root declares `extern crate alloc` and the pure modules use `core` and
  `alloc` paths under clippy's `std_instead_of_core` and `std_instead_of_alloc`
  (`crates/cygnus-core/src/cose/`, `crates/cygnus-core/src/chain/mod.rs`, `crates/cygnus-core/src/lib.rs`)
- [X] T004 `admission`: `GroupName` as text; `Side` moved in, `tls` re-exporting it; `Purpose::Members`;
  `Path`; the candidate's network, side and path; `Follow` and `Hold::following`; `admit` and
  `Regrouped` with `Option<GroupName>`; `Stack` forwarding moves (`crates/cygnus-core/src/admission/`)
- [X] T005 `lists`: link identifiers in the blacklist and refused on the path (FR-002), groups named by
  text (`crates/cygnus-core/src/lists/`)

## Phase 3: Rules (US1)

- [X] T006 `access/rules.rs`: `Direction`, `Selector`, `Via`, `Prefix`, `Rule` with their text forms and
  refusals; the pure judgement of a candidate's facts — the direction from use and side, the selectors
  with their roles (R3), the qualifiers on the path, the group (FR-007, FR-008, FR-009, FR-011, FR-013)
- [X] T007 `access/revocation.rs`: `Order`, `RevocationList::from_bytes` in R6's order, the held lists
  per signer, the revocations in force, the bounds (FR-004, FR-010)
- [X] T008 `access/mod.rs`: `Access` — its shared state, every change through one function, the watches
  of open connections judged again at once, moves followed; codes 1 and 2; `judge_relay`; the errors
  (FR-012, FR-014)

## Phase 4: Where admission runs

- [X] T009 The admission message with the network; `Garbled::Network`; the candidate built with the
  network, side and path; `Peer::network`, the group as `Option`; the path followed by iroh's path
  events, `futures-util` required and the `stream` feature gone (004 FR-004, FR-009, FR-028; FR-011)
  (`crates/cygnus-core/src/transport/`, `crates/cygnus-core/Cargo.toml`)
- [X] T010 [P] `Options::network`; `Config` with `access` and `whitelist`; TOML `[endpoint] network`,
  `[access]`, `[[access.rules]]`, `[blacklist] links`, `[[whitelist]]` optional (005 FR-003)
  (`crates/cygnus-core/src/config/`)
- [X] T011 [P] `scripts/chain.sh`: `revoke`, and in the test set keys of each role, two list keys under
  the root and one under an anchor, and lists good and broken (R11) (`scripts/chain.sh`)

## Phase 5: Tests (US1, US2, US3)

- [X] T012 `access/tests.rs`: every direction × selector × role, rules in every order (SC-003); the
  qualifiers and a moved path; revocation before rules; every refusal of a list, the order per signer,
  17 signers, a signer revoked, mutual revocation; openssl's list against ed25519-dalek's
- [X] T013 `transport/tests.rs`: US1's three rules; another network, code 1; a list closes connections,
  code 2 (US2); 64 connections closed in under a second on a list and on a change of rules (SC-001,
  SC-004); the network on `Peer`; the lists' tests on text groups (US3)
- [X] T014 [P] `config/tests.rs`: the TOML form of every new field; only key and chain admit no one

## Phase 6: Documents and checks

- [X] T015 [P] `docs/access.md` (new), `docs/admission.md`, `docs/membership.md`, `docs/transport.md`,
  `docs/config.md`, `docs/chain.md`, `docs/organization.md`, `README.md`; `checklists/field.md` CHK001,
  a real path that moves
- [X] T016 003 FR-002, FR-004, FR-007 to FR-010, FR-012 to FR-014, 004 FR-004, FR-009, FR-028 and 005
  FR-003 `[implemented]`, 003 FR-011 `[field validation]`, with their **Code** and **Test**; their rows
  leave `specs/deviations.md` in the same commit
- [X] T017 `mise run test`, `mise run clippy`, `mise run lint`, `mise run spec-status`
- [X] T018 `/speckit-converge`
- [X] T019 Move `plan.md`, `research.md`, `data-model.md`, `quickstart.md`, `contracts/` and `tasks.md`
  to `features/019-access-rules/`
