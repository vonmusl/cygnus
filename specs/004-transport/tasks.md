# Tasks: A backend on AWS-LC

**Plan**: [plan.md](plan.md) · **Branch**: `feature/028-aws-lc-backend`

Labels: `A` the crate `cygnus-aws-lc` (004 FR-043). `[P]` runs beside the tasks around it.

## Phase 1: Specification (the maintainer's decisions)

- [x] T001 Constitution 13.1.0: a backend an application may take, in a crate of its own (III, IX);
  `AGENTS.md`
- [x] T002 004 FR-043 `[pending]`, User Story 7 scenario 5, the backend entity, `LIT-AWS-LC`; its row
  in `specs/deviations.md` under `cygnus-aws-lc`
- [x] T003 Plan, research, data model, contract, quickstart; `RFC-5869` catalogued

## Phase 2: The crate (A)

- [ ] T004 `crates/cygnus-aws-lc/Cargo.toml` (MPL-2.0, keywords, `cygnus-core` by path and version
  with no default feature, `aws-lc-rs` 1.19 with `aws-lc-sys` and `prebuilt-nasm`, `rustls` 0.23.46
  with `std` and `aws_lc_rs`, `zeroize` 1.9; `tokio` for its tests), `LICENSE` linked to the root's,
  `README.md` (what it offers, the profile, lists of one's own, the pieces); the workspace's members
  (research R6)
- [ ] T005 `crates/cygnus-aws-lc/src/lib.rs`: `Exchange` and `Suite` with `get`, over rustls's groups
  and AWS-LC's AEADs, header protection, digests, HMAC and HKDF, each object made once for the
  process; `web_pki()`; `Generator`; `AwsLc::{recommended, new}`, `Random` and `Backend` for it;
  `Error::{Empty, Twice, NoInitialSuite}` naming what it refused (004 FR-043; contracts/api.md)
- [ ] T006 `crates/cygnus-aws-lc/src/tests.rs`: the profile's order and `backend::check` on it; every
  refusal of `new`, by its variant and message; an accepted list in the order given; HKDF-SHA256
  against RFC 5869 A.1, HKDF-SHA384 against its own known answer; RFC 9001 Appendix A's client
  Initial — the keys, the IV, the header-protection key and mask, the packet sealed — under
  `Suite::Aes128Gcm`; ChaCha20-Poly1305's header mask against RFC 9001 A.5 (004 FR-043)
- [ ] T007 `crates/cygnus-aws-lc/tests/handshake.rs`: two endpoints on the profile agree
  X25519MLKEM768 and ChaCha20-Poly1305; an endpoint on X25519 and AES-256-GCM (and AES-128-GCM)
  dials one on the profile and both agree X25519 and AES-256-GCM — told by counting wrappers around
  the crate's own pieces, written in the test (004 User Story 7, scenario 5)

## Phase 3: Contracts (A)

- [ ] T008 `tests/contracts/cargo-deps.sh`, `tests/fixtures/cargo-deps/`: `cygnus-aws-lc`'s closed
  lists (its own and its development ones); AWS-LC and the features that turn it on let into its own
  dependencies alone, still refused in every other manifest's; the fixture proves both (004 SC-004)
- [ ] T009 `tests/contracts/wrapped-libraries.sh`: `cygnus-aws-lc` names `aws_lc_rs` and `rustls`,
  and nothing else; `cygnus-core`'s sources still name neither

## Phase 4: Documents and checks

- [ ] T010 [P] `docs/backend.md` (the crate an application may take, and how to compose a backend
  from its pieces), `docs/organization.md` (the crate's folder and files), `README.md` (the crates
  table), `crates/cygnus-core/README.md` (where a backend comes from), `AGENTS.md` (the crate table)
- [ ] T011 004 FR-043 `[implemented]`, with **Code** and **Test**; its row leaves
  `specs/deviations.md` in the same commit; `checklists/requirements.md`
- [ ] T012 `mise run test`, `mise run clippy`, `mise run lint`, `mise run spec-status`; the lock's
  count checked against `cargo-deps.sh`'s ceiling; stale build output removed
- [ ] T013 `cargo package -p cygnus-aws-lc` in the build image: the crate packages and builds alone
- [ ] T014 `/speckit-converge`
- [ ] T015 Move `plan.md`, `research.md`, `data-model.md`, `quickstart.md`, `contracts/` and
  `tasks.md` to `features/028-aws-lc-backend/`

## Order

T004 before T005; T006 and T007 after T005; Phase 3 after T004 (the contracts read the manifest);
Phase 4 last. One commit per phase at least, each building and passing.
