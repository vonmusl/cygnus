# Tasks: Introductions

**Plan**: [plan.md](plan.md) | **Research**: [research.md](research.md) | **Specification**: [spec.md](spec.md)

Labels: `[R-US7]` spec 013's User Story 7. `[P]` may run beside the tasks around it.

## Phase 1 — The pieces (FR-020, FR-025; 003 FR-018 to FR-020; 004 FR-052; 005 FR-007)

- [ ] T001 [R-US7] `crates/cygnus-core/src/introduce/mod.rs`: `Message`, `Why`, their bytes, the bounds; `introduce/tests.rs` and `vectors/stable-v1/introduce.hex` (R5)
- [ ] T002 [P] [R-US7] `crates/cygnus-core/src/config/{mod,toml}.rs`: `Introductions`, its validation and defaults, `[introductions]`; tests
- [ ] T003 [P] [R-US7] `crates/cygnus-core/src/admission/mod.rs`, `access/{mod,rules}.rs`: `Purpose::Introduce`, `Candidate::introduced`, `Direction::Introduce`, a dial's declared root on `out` (R3); tests
- [ ] T004 [P] [R-US7] `crates/cygnus-core/src/relay/known.rs`, `transport/relays.rs`: the relay of the introductions, alone among the home candidates (R1); tests
- [ ] T005 [R-US7] `crates/cygnus-core/src/transport/{error,mod}.rs`: `Refusal::NotIntroduced`, the errors, `Dial::network`

## Phase 2 — The protocol (FR-021 to FR-024)

- [ ] T006 [R-US7] `crates/cygnus-core/src/transport/admit.rs`: the network a dial names, checked before the policy; introduced keys alone through a relay or from outside, counted per introduction (R2, R3)
- [ ] T007 [R-US7] `crates/cygnus-core/src/transport/introductions.rs`: the member's introductions (`Taking`), the task that moves the relay, the hold on the introducer (R4, R6)
- [ ] T008 [R-US7] `crates/cygnus-core/src/transport/introductions.rs`: requests answered on each connection of the protocol; the asker's `Introducing` and `Introduction`; the introducer's `Introducer` over its inner endpoint (R5, R7)
- [ ] T009 [R-US7] `crates/cygnus-core/src/transport/endpoint.rs`: the protocol's ALPN, queue and task; `dial_introducer`, `dial_introduced`, `introduce`; `set_relays` refusing home relays on a member that takes introductions

## Phase 3 — The proofs

- [ ] T010 [R-US7] `crates/cygnus-core/src/transport/introduced.rs`: listed, introduced, dialed at the relay, messages through, the member at the relay then at none after the end (scenarios 1, 2, 4; SC-008)
- [ ] T011 [P] [R-US7] `crates/cygnus-core/src/transport/introduced.rs`: a key not introduced refused through the relay (scenario 3); a relay not listed (scenario 5); an asker with no rule (scenario 6); a lapse with no dial (scenario 4); the introducer revoked (scenario 7)
- [ ] T012 [P] [R-US7] `crates/cygnus-core/src/transport/tests.rs`: a dial naming a network the peer does not present, refused before the policy

## Phase 4 — Pages and convergence

- [ ] T013 `docs/transport.md`, `docs/wire.md`, `docs/access.md`, `docs/config.md`, `docs/organization.md`: introductions, the protocol's bytes, the direction, the options, the new files
- [ ] T014 Converge: the eleven requirements `[implemented]`, their rows gone; the plan, research and tasks moved to `specs/013-relays/features/042-introductions/`
