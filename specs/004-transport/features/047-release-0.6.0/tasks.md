# Tasks: Release 0.6.0, proven against the releases before it

**Plan**: [plan.md](plan.md) · **Branch**: `chore/047-release-0.6.0`

Labels:
- `V`: the versions;
- `R`: the suite across releases;
- `P`: packed and published.

## Phase 1: The versions (V)

- [X] T001 [V] The workspace 0.5.0 (`cygnus-aws-lc`, `cygnus-sntrup761`, `cygnus-vpn`), `cygnus-core`
  0.6.0, `cygnus-chain` 0.4.0, `cygnus-rustcrypto` 0.3.0; every crate names `cygnus-core` 0.6.0 and
  `cygnus-rustcrypto`'s tests `cygnus-aws-lc` 0.5.0; the lock moved by the workspace's own alone;
  `cygnus-core`'s page says 0.6.

## Phase 2: The suite across releases (R)

- [X] T002 [R] `crates/cygnus-releases`: the manifest, a page of docs, the workspace's member; the
  earlier releases fetched once, the lock grown by them alone.
- [X] T003 [R] `tests/releases.rs`: this release and 0.5.0, and this release and 0.4.0, meet both ways —
  keys proven, a message each way, a datagram each way —; refusals cross both ways, this release's
  with the code whole; an earlier node's revocation reaches this release's as the peer's close with
  the code of a revocation.
- [X] T004 [R] `tests/contracts/cargo-deps.sh`: the crate's closed lists, another name allowed there
  alone, the ceiling 454; `tests/fixtures/cargo-deps/releases/` proves the rule both ways.
- [X] T005 [R] [P] `AGENTS.md`, `README.md`, `docs/organization.md`: the crate; `docs/wire.md`: the
  profile proven on the wire; spec 004 FR-050's tests.

## Phase 3: Packed and published (P)

- [X] T006 [P] The whole suite, clippy, the contracts, the lint.
- [X] T007 [P] The dry run of the five packages; the leak check of every file they pack.
- [X] T008 [P] The plan and tasks to `specs/004-transport/features/047-release-0.6.0/`, and the PR. The
  five are published from `master` once it merges, with their tags.
