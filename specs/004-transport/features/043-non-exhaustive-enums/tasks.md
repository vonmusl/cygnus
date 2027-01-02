# Tasks: Room for kinds to come

**Plan**: [plan.md](plan.md) · **Branch**: `refactor/043-non-exhaustive-enums`

Labels:
- `E`: the enums;
- `W`: written where each type is described.

`[P]` marks a task that can run beside the tasks around it.

## Phase 1: The enums (E)

- [X] T001 [E] `crates/cygnus-core/src/transport/error.rs`: `Error` and `Refusal` marked
  `#[non_exhaustive]`, their rustdoc saying a later release may add a kind.
- [X] T002 [E] [P] `crates/cygnus-core/src/admission/mod.rs`: `Purpose`, the same.
- [X] T003 [E] [P] `crates/cygnus-core/src/access/rules.rs`: `Direction`, the same.
- [X] T004 [E] The whole suite, then clippy, the contracts and the lint.

## Phase 2: Written (W)

- [X] T005 [W] [P] `docs/transport.md`, `docs/admission.md`, `docs/access.md`: each type said to be
  non-exhaustive where it is described, as `Event` already is.
- [X] T006 [W] The leak check over the branch, the plan and tasks moved to
  `specs/004-transport/features/043-non-exhaustive-enums/`, and the PR body's draft.
