# Tasks: How a connection ended, whole

**Plan**: [plan.md](plan.md) · **Branch**: `feature/046-how-a-connection-ended`

Labels:
- `C`: the close codes and the ends (FR-014, FR-053);
- `E`: the errors of an opening;
- `N`: the enums open to kinds to come;
- `W`: written and closed.

`[P]` marks a task that can run beside the tasks around it.

## Phase 1: The close codes and the ends (C)

- [ ] T001 [C] `transport/error.rs`: `Refusal::code` and `Refusal::of_code` public (D7).
- [ ] T002 [C] `transport/mod.rs`: `Ended::Closed { code: u64, by_peer, refusal }`; `Closing` keeps the
  code of an own close; `ended` reports every close with a code as `Closed`, either side (D1).
- [ ] T003 [C] `transport/error.rs`, `admit.rs`: `RefusedBy { code }` (D3); `endpoint.rs`:
  `NotAdmitted { code, by_peer }` (D6).
- [ ] T004 [C] Tests in `transport/tests.rs`: the peer revokes this node → `Closed` with the code of a
  revocation and `Refusal::Revoked`; an admitted peer closes with a code of cygnus's range no release
  names, and with the largest code → `Closed` with that code and no refusal; the application's code,
  both sides; a message over the ceiling, both sides the same code; a policy's refusal → its code
  whole in the dialer's error and in the accepting end's `NotAdmitted`. A code this release does not
  know while a connection opens is T009's, on the mapping itself.
- [ ] T005 [C] `transport/introduced.rs`: the revoked introducer's connection ends as `Closed` with
  *not introduced*, read from the public end; the helper `closed_with` goes.

## Phase 2: The errors of an opening (E)

- [ ] T006 [E] `transport/error.rs`, `admit.rs`: `Error::Lost` for a connection lost while it opens,
  `Error::NotAccepted` for the peer's refusal before the handshake; the admission stream's own
  failures as `Error::Stream` (D4).
- [ ] T007 [E] `transport/error.rs`, `admit.rs`, `endpoint.rs`: `Handshake { alert }` in place of the
  dead `refusal`; its message names the alert and who sent it (D5).
- [ ] T008 [E] `admit.rs`, `endpoint.rs`: an opening given up at its deadline once its handshake ended
  closes the connection with *late* (D9).
- [ ] T009 [E] Tests: `lost` maps silence, a reset and QUIC's own close to `Lost`, and an application
  close to `RefusedBy` with its code; a dial over the cap is `NotAccepted`; a handshake refused for
  want of a common group carries the alert the peer sent; a late opening is closed with *late*, told
  whole to the dialer and in its event.

## Phase 3: The enums (N)

- [ ] T010 [N] `#[non_exhaustive]` on every public enum of `cygnus-core`, `cygnus-aws-lc`,
  `cygnus-rustcrypto`, `cygnus-chain` and `cygnus-sntrup761` but `Side`, `Hash` and `Host`, each of
  those with `#[expect(clippy::exhaustive_enums, reason = …)]`; `#![warn(clippy::exhaustive_enums)]`
  in each crate; the rustdoc of each marked enum says a later release may add a kind.
- [ ] T011 [N] The workspace's other crates and tests: a catch-all arm wherever one now matches on a
  marked enum of another crate.
- [ ] T012 [N] [P] `AGENTS.md`: the rule, and its three exceptions' kind.

## Phase 4: Written and closed (W)

- [ ] T013 [W] The whole suite, then clippy, the contracts and the lint.
- [ ] T014 [W] `docs/transport.md` (how a connection ended, the errors of an opening, the rule of
  the enums), `docs/wire.md` (the late code, codes a node does not know).
- [ ] T015 [W] Converge: FR-053's text as the plan says, FR-014 and FR-053 `[implemented]` with their
  Code and Test, their rows gone; the plan and tasks to
  `specs/004-transport/features/046-how-a-connection-ended/`; the PR body's draft.
