# Tasks: A dial from the round trip it knows

**Plan**: [plan.md](plan.md) | **Research**: [research.md](research.md) | **Specification**: [spec.md](../../spec.md)

Labels: `[T-US9]` spec 004's User Story 9. `[P]` may run beside the tasks around it.

## Phase 1 — The dial (FR-048)

- [x] T001 [T-US9] `crates/cygnus-core/src/transport/mod.rs`: `Dial { rtt }`, non-exhaustive, `Default`; `with_rtt`, `initial_rtt` within `SHORTEST` and `LONGEST` (R3)
- [x] T002 [T-US9] `crates/cygnus-core/src/transport/endpoint.rs`: `transport(options)` as a builder; a dial with a round trip gives its connection the endpoint's configuration with `initial_rtt`, one without shares the endpoint's (R1)
- [x] T003 [T-US9] `crates/cygnus-core/src/transport/endpoint.rs`: `dial_with`, `dial_members_with`; `dial` and `dial_members` through them with `Dial::default()`

## Phase 2 — The proofs

- [x] T004 [P] [T-US9] `crates/cygnus-core/src/transport/tests.rs`: the bounds — under 1 ms, over 333 ms, within, none (scenario 3)
- [x] T005 [P] [T-US9] `crates/cygnus-core/src/transport/tests.rs`: a dial from a round trip on the application's protocol and the members', each connection carrying a message and telling a round trip under 333 ms (scenario 1)
- [x] T006 [T-US9] `crates/cygnus-core/src/transport/tests.rs`: a hop that drops the dialer's packets for 50 ms; a dial from 10 ms opens in under 500 ms, one from none in no less than 900 ms — timed, ignored, run alone (scenario 2, SC-011, R6)
- [x] T007 [T-US9] `crates/cygnus-core/src/transport/tests.rs`: a peer on a runtime of its own, shut down and dropped with no close; the kernel's count of unreachables sent grows, and the connection ends as silent no sooner than 1 s before the idle time (scenario 4, SC-012, R5)

## Phase 3 — Pages and convergence

- [x] T008 `docs/transport.md`: the dial from a round trip, its bounds and the same network; unreachables end nothing, AD-13
- [x] T009 Converge: FR-048 and FR-049 `[implemented]`, their rows gone; the plan, research and tasks moved to `specs/004-transport/features/040-dial-rtt/`
