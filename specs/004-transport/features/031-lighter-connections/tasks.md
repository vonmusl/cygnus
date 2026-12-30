# Tasks: Lighter connections

**Plan**: [plan.md](plan.md) · **Branch**: `feature/031-lighter-connections`

Labels: `M` a connection's memory (004 FR-044). `[P]` runs beside the tasks around it.

## Phase 1: Specification (the maintainer's decisions)

- [x] T001 004 FR-044 `[pending]` with its row in `specs/deviations.md`; FR-011 sends the messages of
  one call, no longer in one write; User Story 6 scenario 3; SC-007; AD-08 and AD-09; `RFC-4787`
  referenced
- [x] T002 Plan and research; Q29, Q30 and Q33 answered

## Phase 2: The measurement first

- [x] T003 M `crates/cygnus-core/tests/memory.rs`: the counting allocator (research R5), one accepting
  and 16 dialing endpoints, windows 32/8, four streams per connection; idle, then full one way with
  64 KiB messages; medians of five looks; both figures printed; SC-007 held; `#[ignore]`, so
  `tests/native.sh` runs it alone
- [x] T004 M Run it on today's send: it fails by about the copy (research R1), the figures kept for the
  plan

## Phase 3: cygnus's own share

- [x] T005 M `transport/stream.rs`: `Sender::send` — every message checked against the ceiling first;
  lengths and messages gathered in at most 1 KiB, written when the next would overflow; a larger
  message's length and first bytes gathered, the rest written from the application's slice with the
  gather freed (research R2)
- [x] T006 M `transport/tests.rs`: the framing at every size — empty messages, many small ones in one
  call, one exactly filling a gather, one a byte over, one of 1 MiB — each read back whole, in order,
  and a message's bytes followed by bytes written after it
- [x] T007 M `transport/mod.rs`, `transport/endpoint.rs`: one watch per connection, following its path
  and racing its close; the application's connections publish how they ended, the members' tell the
  table (research R3)
- [x] T008 M `chain/mod.rs`: a chain's links shared by its clones (`Arc<[Link]>`), its interface
  unchanged (research R4)
- [x] T009 Run the memory test again: SC-007 holds, its bound three windows (research R6); both
  figures into the plan

## Phase 4: Documented and checked

- [x] T010 [P] `docs/transport.md`: what a connection holds and what bounds it, the heartbeat as
  released (AD-09), how memory is measured; `crates/cygnus-core/src/lists/mod.rs`: `Blacklist::new`
  says `Blacklist::default()` makes an empty one
- [x] T011 004 FR-044 `[implemented]` with **Code** and **Test**; its row leaves `specs/deviations.md`
- [x] T012 The test binaries built first with two jobs; `mise run test`, `mise run clippy`,
  `mise run lint`, `mise run spec-status`; the lock unchanged; stale build output removed
- [x] T013 `/speckit-converge`
- [x] T014 Move `plan.md`, `research.md` and `tasks.md` to `features/031-lighter-connections/`

## Order

T003 before T004 before T005; T006 to T008 after T005; T009 after T008; Phase 4 last.
