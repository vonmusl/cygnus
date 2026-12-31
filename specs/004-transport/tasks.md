# Tasks: Every random byte from the application's generator

**Plan**: [plan.md](plan.md) | **Research**: [research.md](research.md) | **Specification**: [spec.md](spec.md)

Labels: `[G-US7]` User Story 7. `[P]` may run beside the tasks around it.

## Phase 1 — The interface (FR-032, `cygnus-core`)

- [ ] T001 [G-US7] `crates/cygnus-core/src/backend/mod.rs`: `KeyExchange::start(&self, random: &dyn Random)`, `respond(&self, peer, random)`, the default `respond` starting with the generator handed; the page says the endpoint hands its backend's generator, and an exchange keeps none (R1)
- [ ] T002 [G-US7] `crates/cygnus-core/src/tls/adapt.rs`, `crates/cygnus-core/src/tls/mod.rs`: `Group { exchange, random }`; `Kept.groups` keyed by the pair of pointers; `provider` builds each group with the backend as its generator (R1)
- [ ] T003 [G-US7] `crates/cygnus-core/src/backend/tests.rs`, `crates/cygnus-core/tests/backend/mod.rs`: the tests' exchanges follow the interface
- [ ] T004 [G-US7] `crates/cygnus-core/src/tls/tests.rs`: an exchange of the tests records the generator it is handed — the endpoint's backend, the very object, on both ends of a handshake; a generator that fails when the exchange draws fails the handshake (edge case)
- [ ] T005 [G-US7] `crates/cygnus-core/src/random/mod.rs`: the page — handed to every exchange; the transport's own draws and the hook (FR-046, AD-06)

## Phase 2 — The crates that follow (FR-042, FR-043)

- [ ] T006 [P] [G-US7] `crates/cygnus-sntrup761/src/lib.rs`, `src/tests.rs`, `tests/handshake.rs`, `README.md`: `Sntrup761X25519::new(group)`, every draw from the generator handed (R2)
- [ ] T007 [P] [G-US7] `crates/cygnus-aws-lc/src/lib.rs`, `src/tests.rs`, `README.md`: X25519 of its own over AWS-LC's agreement, its private key drawn from the generator handed; X25519MLKEM768 the TLS library's group, its secrets AWS-LC's (AD-12), said on the crate's page; a test: the same drawn bytes give the same X25519 share (R2)

## Phase 3 — `cygnus-rustcrypto` (FR-045)

- [ ] T008 [G-US7] `crates/cygnus-rustcrypto/Cargo.toml`, `Cargo.toml`: the crate, its dependencies each with its reason, `check-cfg` for the hook's flag
- [ ] T009 [G-US7] `crates/cygnus-rustcrypto/src/exchange.rs`: X25519 and X25519MLKEM768 from the generator handed; lengths, FIPS 203's key check and the all-zero secret refused (R3, R4)
- [ ] T010 [G-US7] `crates/cygnus-rustcrypto/src/suite.rs`: the three suites — AEADs, header protection, key schedules, limits (R5)
- [ ] T011 [G-US7] `crates/cygnus-rustcrypto/src/lib.rs`: `Exchange`, `Suite`, `RustCrypto<R>` with `recommended` and `new`, `no_std` (R6)
- [ ] T012 [G-US7] `crates/cygnus-rustcrypto/src/tests.rs`: the profile and lists; ML-KEM-768 against OpenSSL's vectors; X25519 against RFC 7748; the hybrid's layout and refusals; the same bytes, the same shares; a failing generator; the suites against RFC 9001 A.2/A.5 and RFC 8439; HKDF against RFC 5869 and OpenSSL (R9, SC-008)
- [ ] T013 [G-US7] `crates/cygnus-rustcrypto/tests/handshake.rs`: two endpoints on the profile; lists of its own; the hybrid agreed with `cygnus-aws-lc` from either end (US7 scenario 6, SC-008)

## Phase 4 — The hook (FR-046)

- [ ] T014 [G-US7] `crates/cygnus-rustcrypto/tests/generator.rs`: the hook over a counting test generator the backend draws from too; dial, admit, a message on a stream; both counts above zero (R8, US7 scenario 7, SC-009)
- [ ] T015 [G-US7] `tests/native.sh`: the hook's stage after the suites, in a target of its own (R8)
- [ ] T016 [G-US7] `crates/cygnus-rustcrypto/README.md`: what it offers, the ten lines of the hook, what stays the operating system's (R7)

## Phase 5 — Contracts, documents, states

- [ ] T017 `tests/contracts/cargo-deps.sh` and its fixtures: `cygnus-rustcrypto`'s closed lists, `cygnus-aws-lc` as a workspace crate a test may name, ceiling 450
- [ ] T018 `tests/contracts/wrapped-libraries.sh`: what `cygnus-rustcrypto` wraps
- [ ] T019 `docs/backend.md`, `docs/organization.md`, `README.md`, `Cargo.toml`'s header: the new crate, the generator handed, the hook
- [ ] T020 `specs/004-transport/spec.md`, `specs/deviations.md`: FR-032, FR-042, FR-043, FR-045, FR-046 implemented with their code and tests; the five rows gone
- [ ] T021 Full suite, clippy, lint, contracts; the hook's stage; leak check on push
