# Tasks: A wire that stays

**Plan**: [plan.md](plan.md) | **Research**: [research.md](research.md) | **Specification**: [spec.md](../../spec.md)

Labels: `[T-US10]` spec 004's User Story 10. `[P]` may run beside the tasks around it.

## Phase 1 — The vectors

- [x] T001 [T-US10] `crates/cygnus-core/src/vectors.rs`: the tests' reader — `vector(file, name)`, every file's names, each once (R2)
- [x] T002 [T-US10] `crates/cygnus-core/vectors/stable-v1/keys.hex`, `links.hex`, `revocations.hex`, `records.hex`, `transport.hex`: the profile's vectors from fixed seeds (R3)

## Phase 2 — The checks

- [x] T003 [P] [T-US10] `crates/cygnus-core/src/transport/tests.rs`: the ALPN, the admission message written and read back, the verdict, the close codes (scenarios 1, 2; FR-050)
- [x] T004 [P] [T-US10] `crates/cygnus-core/src/chain/tests.rs`: every link and chain read, validated against the root, its roles, groups, grants and claim, its bytes given back (002 FR-018)
- [x] T005 [P] [T-US10] `crates/cygnus-core/src/access/tests.rs`: the list taken for its network, its signer, order and entries, its bytes given back (003 FR-017)
- [x] T006 [P] [T-US10] `crates/cygnus-core/src/record/tests.rs`: the record read, judged, and signed again from its fields and key (007 FR-023)
- [x] T007 [P] [T-US10] `crates/cygnus-chain/src/tests.rs`: the links, chains and list made again from the seeds, byte for byte (002 FR-019)
- [x] T008 [T-US10] `crates/cygnus-core/src/transport/tests.rs`: a stream's bytes as they came — the tag, the framed messages, the bytes (scenario 3)
- [x] T009 [T-US10] `crates/cygnus-core/src/transport/tests.rs`: a hop between an IPv4 end and an IPv6 end, 1.5 MiB each way, every datagram's fixed bit set (scenario 4, SC-013, FR-051; R5, R6)
- [x] T010 [T-US10] `crates/cygnus-core/src/vectors.rs`: every vector of every file checked by a test (SC-013)

## Phase 3 — Pages and convergence

- [x] T011 `docs/wire.md`: the profile part by part, the vectors, the promise, what it does not hold (AD-14), how an application pins it; `docs/organization.md`, `README.md`
- [x] T012 Converge: the six requirements `[implemented]`, their rows gone; the plan, research and tasks moved to `specs/004-transport/features/041-stable-wire/`
