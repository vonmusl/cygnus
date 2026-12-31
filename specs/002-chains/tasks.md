# Tasks: The application's claim in a link

**Plan**: [plan.md](plan.md) · **Branch**: `feature/035-application-claim`

Labels: `C` `cygnus-core` carries the claim (FR-016), `M` the makers write it (FR-017). `[P]` runs
beside the tasks around it.

## Phase 1: Plan

- [ ] T001 Plan, research and tasks

## Phase 2: The script and the test set

- [ ] T002 M `scripts/chain.sh`: `--app <hex>` in its usage and options, lowercase hexadecimal of an
  even count refused otherwise; `claims_of` writes `cy-app`; the test set gains `grant-anchor`,
  `grant-node` and the variant `app-not-bytes` (research R5)

## Phase 3: `cygnus-core`

- [ ] T003 C `crates/cygnus-core/src/chain/mod.rs`: `cy-app` read as a byte string and kept as the range
  of the link's bytes it lies in (research R1); `Link::app_claim`; `ValidatedPath` keeps the chain it
  validated and the path's length, `app_claims` (research R2)
- [ ] T004 C `crates/cygnus-core/src/chain/tests.rs`: `grant-node` validated against the root gives its
  two claims, leaf first, the same bytes the script wrote; a path whose leaf is the authority gives
  none; `app-not-bytes` refused as `Error::Claim` naming `cy-app`; a link without the claim gives none

## Phase 4: `cygnus-chain`

- [ ] T005 M `crates/cygnus-chain/src/link.rs`: `Statement::app`, written as `cy-app` (research R4);
  `src/lib.rs`, the crate's page
- [ ] T006 M `crates/cygnus-chain/src/tests.rs`: `statement_of` carries the claim, so every link of the
  test set, `grant-anchor` and `grant-node` among them, is made again byte for byte; a network made with
  claims gives them back through `cygnus-core` (User Story 4, scenario 5); a claim too large for the link
  refused as `LinkTooLarge` before anything is signed

## Phase 5: Documented and checked

- [ ] T007 [P] `docs/chain.md`: the claim
- [ ] T008 002 FR-016 and FR-017 `[implemented]` with **Code** and **Test**; their rows leave
  `specs/deviations.md`
- [ ] T009 The test binaries built first with two jobs; `mise run test`, `mise run clippy`,
  `mise run lint`, `mise run spec-status`; the lock at 444
- [ ] T010 `/speckit-converge`
- [ ] T011 Move `plan.md`, `research.md` and `tasks.md` to `features/035-application-claim/`

## Order

T002 first (the tests read the set); T003 before T004; T005 before T006; Phase 5 last.
