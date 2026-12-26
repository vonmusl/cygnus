---

description: "Template of a feature's task list"
---

# Tasks: [FEATURE NAME]

**Input**: the design documents in `specs/[NNN-domain]/`

**Prerequisites**: plan.md (required), spec.md (required for the user stories), research.md, data-model.md, contracts/

**Tests**: the native tests and the contracts in `tests/contracts/` are part of the delivery. A requirement ends as `no test` only when its task says why it cannot be tested without a real network.

**Organization**: tasks are grouped by user story, so that each story can be implemented and verified on its own.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: can run in parallel (different files, no dependency)
- **[Story]**: the user story the task belongs to (US1, US2, US3...)
- Every description carries the exact file path

## Path Conventions

- **Code**: `crates/<crate>/src/<module>/` — the module map is in `docs/organization.md`
- **Native tests**: in the module itself (`#[cfg(test)]`) or in `crates/<crate>/tests/<suite>.rs`; what needs a socket, the network or the file system runs in the test container
- **Contracts**: `tests/contracts/<contract>.sh`, run by `tests/run.sh`
- **Formats**: a new value that crosses a connection or goes to disk carries its version, and a change of format says how an older peer or file is treated
- **Documentation**: `docs/`

<!--
  ============================================================================
  IMPORTANT: the tasks below are EXAMPLES, only to show the shape.

  The /speckit-tasks command MUST replace them with the real tasks, from:
  - the user stories in spec.md (with their priorities P1, P2, P3...)
  - the requirements and decisions in plan.md
  - the entities in data-model.md
  - the interfaces in contracts/

  Tasks MUST be organized by story, so that each one can be implemented,
  verified and delivered on its own.

  DO NOT keep these examples in the generated tasks.md.
  ============================================================================
-->

## Phase 1: Setup

**Purpose**: what must exist before any code of the feature

- [ ] T001 [Setup specific to this feature, with the path]
- [ ] T002 [P] [Setup independent of the previous one, with the path]

---

## Phase 2: Foundation (blocks the stories)

**Purpose**: the infrastructure EVERY story depends on

**⚠️ CRITICAL**: no story starts before this phase ends

- [ ] T003 Declare the new type in `crates/[crate]/src/[module]/[file].rs` with its wire version
- [ ] T004 Check that every value that already existed keeps its bytes
- [ ] T005 [P] Declare the module's public API in `crates/[crate]/src/[module]/mod.rs`

**Checkpoint**: foundation ready — the stories can start

---

## Phase 3: User Story 1 - [Title] (Priority: P1) 🎯 MVP

**Goal**: [what this story delivers]

**Independent Test**: [how to verify it works on its own]

### Tests for User Story 1

> **Write these tests FIRST and make sure they FAIL before the implementation**

- [ ] T006 [P] [US1] Contract of [property] in `crates/[crate]/tests/[suite].rs` or in the module itself

### Implementation for User Story 1

- [ ] T007 [P] [US1] Implement [part] in `crates/[crate]/src/[module]/[file].rs`
- [ ] T008 [US1] Implement [public function] in `crates/[crate]/src/[module]/mod.rs` (depends on T007)

**Checkpoint**: User Story 1 works and can be verified on its own

---

## Phase 4: User Story 2 - [Title] (Priority: P2)

**Goal**: [what this story delivers]

**Independent Test**: [how to verify it works on its own]

### Tests for User Story 2

- [ ] T009 [P] [US2] Contract of [property] in `crates/[crate]/tests/[suite].rs`

### Implementation for User Story 2

- [ ] T010 [P] [US2] Implement [part] in `crates/[crate]/src/[module]/[file].rs`
- [ ] T011 [US2] Document [the mechanism] in `docs/[document].md`

**Checkpoint**: User Stories 1 and 2 work, each on its own

---

[More story phases as needed, in the same pattern]

---

## Phase N: Closing — the specification becomes the truth again

**Purpose**: no commit leaves the specification and the code disagreeing. This phase is not optional and not the last thing remembered: it is what ends the feature.

- [ ] TXXX Update the state of every requirement touched in `specs/[NNN-domain]/spec.md` (`[pending]` → `[implemented]` or `[field validation]`)
- [ ] TXXX Remove from `specs/deviations.md` the row of every requirement that stopped being `[pending]` — in the same commit that changes its state; the rows of the crates this work reaches into end gone
- [ ] TXXX Fill **Code** and **Test** of every requirement touched with the real paths
- [ ] TXXX Add to `specs/[NNN-domain]/checklists/field.md` what only a real network confirms
- [ ] TXXX [P] Correct in `docs/` what the feature made false
- [ ] TXXX Run `mise run test`, `mise run lint`, `mise run clippy` and `mise run spec-status`
- [ ] TXXX Run `/speckit-converge` until nothing is left to add
- [ ] TXXX Move plan.md, research.md, data-model.md, quickstart.md, contracts/ and this tasks.md to `specs/[NNN-domain]/features/[NNN-slug]/` (`git mv`) in the PR that closes the work

---

## Dependencies & Execution Order

### Between phases

- **Setup (Phase 1)**: no dependencies
- **Foundation (Phase 2)**: depends on Setup — BLOCKS every story
- **Stories (Phase 3 onwards)**: depend on Foundation; after it they follow in priority order (P1 → P2 → P3)
- **Closing (last phase)**: depends on every story in this delivery

### Within each story

- Tests are written and FAIL before the implementation
- The type and its wire version before the code that sends or stores it
- The library before the program that uses it
- The story ends before the next priority starts

### What can run in parallel

- The tasks marked [P] in the same phase
- The tests marked [P] in the same story

---

## Implementation Strategy

### MVP first (User Story 1 only)

1. Finish Phase 1: Setup
2. Finish Phase 2: Foundation
3. Finish Phase 3: User Story 1
4. **STOP and VERIFY**: test User Story 1 on its own

### Incremental delivery

1. Setup + Foundation → base ready
2. User Story 1 → verify on its own (MVP)
3. User Story 2 → verify on its own
4. Each story adds value without breaking the previous ones
5. Closing → the specification describes what the code does

---

## Notes

- [P] tasks = different files, no dependency
- The [Story] label ties the task to its user story, for traceability
- Make sure the test fails before implementing
- One commit per task or per logical group
- Avoid: vague tasks, two tasks on the same file in parallel, dependencies between stories that take away their independence
