# Tasks: A maker of chains, cygnus-chain

**Plan**: [plan.md](plan.md) · **Branch**: `feature/032-cygnus-chain`

Labels: `K` key pairs (002 FR-014), `L` links (002 FR-015), `R` revocation lists (003 FR-016). `[P]`
runs beside the tasks around it.

## Phase 1: Specification and constitution (the maintainer's decisions)

- [x] T001 Constitution 13.2.0: `cygnus-core` makes no key and signs no link; `cygnus-chain`, a crate of
  its own, makes them; AGENTS.md follows
- [x] T002 002 FR-014, FR-015, User Story 4, SC-005; 003 FR-016, SC-005; `RFC-8410`; three rows in
  `specs/deviations.md`
- [x] T003 Plan and research

## Phase 2: The crate

- [x] T004 `crates/cygnus-chain/`: manifest (version 0.1.0, `cygnus-core` by path and version without
  its defaults, ed25519-dalek, zeroize, thiserror), `LICENSE` link, README; the workspace's member;
  `tests/contracts/cargo-deps.sh` its closed lists and the ceiling 444; `wrapped-libraries.sh`
  ed25519-dalek its own
- [x] T005 `src/cbor.rs`: the deterministic writer (research R3), with its own tests of heads, lengths
  and key order
- [x] T006 K `src/key.rs`: `KeyPair` — generate from a `Random`, from and to a seed, from and to PKCS #8
  in PEM, its public key, debug formatting without the secret (research R2)
- [x] T007 L `src/link.rs`: `Statement`, `Issuing`, `issue`, `issue_with_id`; the checks before
  signing, then `cygnus-core`'s validation (research R4)
- [x] T008 R `src/list.rs`: `Revocations`, `revoke`; the checks before signing, then
  `Access::judge_list` (research R5)
- [x] T009 `src/lib.rs`: the crate's page and `Error`, each refusal its variant

## Phase 3: Proven

- [x] T010 K L R `src/tests.rs` (research R6): every link and list of the test set made again byte for
  byte; every key read and written again; a root, an anchor and a member made and validated (User
  Story 4, scenario 1); the set's broken chains refused before signing, each by its rule (scenario 3);
  a key read back by `cygnus-core` and by openssl (scenario 4); a list of no entry made and taken

## Phase 4: Documented and checked

- [x] T011 [P] `docs/chain.md` and `docs/access.md`: the maker beside the script; `docs/organization.md`
  and `README.md`: the crate
- [x] T012 002 FR-014, FR-015 and 003 FR-016 `[implemented]` with **Code** and **Test**; their rows
  leave `specs/deviations.md`
- [x] T013 The test binaries built first with two jobs; `mise run test`, `mise run clippy`,
  `mise run lint`, `mise run spec-status`; the lock at 444; `cargo package -p cygnus-chain` dry run
  waits for `cygnus-core` 0.3.0 on crates.io
- [x] T014 `/speckit-converge`
- [x] T015 Move `plan.md`, `research.md` and `tasks.md` to `features/032-cygnus-chain/`

## Order

T004 first; T005 before T006 to T008; T009 with them; T010 after; Phase 4 last.

## Phase 5: Convergence

- [x] T016 L User Story 4, scenario 1 (partial): `a_network_made_here_validates` in
  `crates/cygnus-chain/src/tests.rs` checks the member's key and group but not the two identifiers its
  path gives; the root's key pair is made from a seed, not from the backend's random bytes. Check both
  identifiers, and make the root from the backend.
