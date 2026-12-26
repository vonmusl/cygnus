# Tasks: The transport's latest release

**Plan**: [plan.md](plan.md) · **Branch**: `refactor/025-iroh-1.7`

Labels:
- `D`: the dependencies and their contract;
- `R`: what the releases change, shown and written.

`[P]` marks a task that can run beside the tasks around it.

## Phase 1: The dependencies (D)

- [X] T001 [D] `crates/cygnus-core/Cargo.toml`: `iroh` and the test-only `iroh-relay` at 1.7.0, their
  features as before. `Cargo.lock` updated for those two alone (`cargo update -p iroh -p iroh-relay`),
  at 441 packages.
- [X] T002 [D] `tests/contracts/cargo-deps.sh`: the ceiling 441, with its reason (the release's seven
  more, in the tests and under noq's AES-GCM); the floors iroh, iroh-relay, noq and noq-proto at
  1.7.0, the releases reviewed.
- [X] T003 [D] The whole suite on the release, unchanged: unit tests, the silence test, the simulated
  networks, the spec-format twins, then clippy, the contracts and the lint.

## Phase 2: What the releases change (R)

- [X] T004 [R] `specs/004-transport/research.md`: what 1.6.0 and 1.7.0 change for cygnus, read in their
  sources (R1); what they leave as AD-05 records it (R2); the home relay that leaves the map (R3);
  the lock (R4); a build with no backend of the transport's own, for the feature that follows (R5).
- [X] T005 [R] R3 shown: in `crates/cygnus-core/src/transport/relayed.rs`, the test of an announced
  relay that is left also shows what the transport does then with its connection to it.
- [X] T006 [R] `specs/013-relays/spec.md`: AD-01's "what the system does" and its safeguard, as R3
  and T005 show the release doing it; FR-001 and the deviation stay as the maintainer has them.
- [X] T007 [R] [P] `specs/standards.md`: `LIT-IROH` at 1.7.0.
- [X] T008 [R] The leak check over the branch, and the PR body's draft.
