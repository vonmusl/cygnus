# Tasks: Membership records

**Input**: [plan.md](plan.md), [research.md](research.md), [data-model.md](data-model.md),
[contracts/api.md](contracts/api.md), [spec.md](../../spec.md) — FR-001, FR-002, FR-009 to FR-020; 003
FR-011; 004 FR-025; 005 FR-001 in part

**Tests**: each task names the test that shows it; the native suites, clippy, ShellCheck and the
contracts run at the end.

## Phase 1: Specification (the maintainer's answers)

- [X] T001 007's record as a COSE_Sign1 message, the order, signing past the own key's record, the
  members' name given, no qualifier on a record, FR-020; 003 FR-011 and 004 FR-025 reopened with their
  rows (Q1, Q2); RFC 9052, 8949 and 9596 for the record (`specs/007-lookup/spec.md`,
  `specs/003-membership/spec.md`, `specs/004-transport/spec.md`, `specs/deviations.md`,
  `specs/standards.md`)

## Phase 2: Shared pieces

- [x] T002 `order/`: `Order` moved from `access/revocation.rs`; `Ordering`; `Timeless`; `Clock`,
  `Timed`, `FLOOR`; `SystemClock` in `order/clock.rs`; tests of next, pass, a count running out, a
  clock before the floor and one going back (FR-020) (`crates/cygnus-core/src/order/`)
- [x] T003 `cose/`: the deterministic writer and `cose::sign`, checked by `cose::open`; the tests'
  CBOR writer of `access/tests.rs` built on it (`crates/cygnus-core/src/cose/`)
- [x] T004 `IdentityKey::sign` outside the tests (`crates/cygnus-core/src/identity/key.rs`)
- [x] T005 `admission::Path::Record`; `access` asks no qualifier of it (003 FR-011)
  (`crates/cygnus-core/src/admission/mod.rs`, `crates/cygnus-core/src/access/rules.rs`)

## Phase 3: The record (US4)

- [x] T006 `record/`: `Record::from_bytes` (strict claims, the locators' forms, at most 16, none twice,
  the chain), `verify`, `Fields`, `Record::sign`; `record::Error`; tests of every claim written and read
  back, and each malformed form refused, saying why (FR-011, FR-012) (`crates/cygnus-core/src/record/`)

## Phase 4: The table (US1, US3, US4, US6)

- [x] T007 `members/table.rs`: `Table` — records by key, indexes of addresses and subnets, the bound
  of 4 096, a newer record replacing an older one, lookups by address, subnet and key, two matches
  named (FR-009, FR-017) (`crates/cygnus-core/src/members/table.rs`)
- [x] T008 `members/mod.rs`: `Members` — `take` and `judge` in research R5's order, a record judged as a
  candidate on `Path::Record`, holds and verdicts by research R7, records dropped only on events, the
  own record signed and offered (`Own`), past the own key's record brought back newer (research R3),
  `lookup`, `get`, `watch` with the whole table first and again after a lag, the bound told once per
  key, `members::Error` (FR-001, FR-011, FR-013 to FR-018, FR-020) (`crates/cygnus-core/src/members/mod.rs`)
- [x] T009 `access`: `judge_list` and `offered` (FR-015, FR-019) (`crates/cygnus-core/src/access/mod.rs`)

## Phase 5: The endpoint (US1, US2, US3)

- [x] T010 `Options::members`, `members_alpn`, `found` with its named peers, validated; TOML
  `[endpoint] members`, `members-alpn`, `[found]`, `[[found.peers]]` (005 FR-001)
  (`crates/cygnus-core/src/config/`)
- [x] T011 The members' protocol on the endpoint: its admission (`Purpose::Members`), its ALPN with the
  application's when on, accepted connections routed by ALPN, `Members::dial` and `Members::accept`,
  `Error::Unserved`, its connections in the subscription (FR-001, FR-002)
  (`crates/cygnus-core/src/transport/`)
- [x] T012 `Endpoint::bind` takes the ordering; the record signed at bind and on each change of iroh's
  addresses (FR-011); a dial with no locators takes the table's and the named peers' (FR-010, 004
  FR-025) (`crates/cygnus-core/src/transport/endpoint.rs`)

## Phase 6: Tests

- [x] T013 `members/tests.rs`: five records in order, shuffled and twice over (SC-004); forged, foreign,
  revoked, older, another root (SC-005); a list and a rule taken away dropping a record, refused when
  brought again; a silent member kept; `via = "direct"` for `control`; 4 096 and one; lookups; the own
  key's record brought back; the subscription and a lagging subscriber; `take` and a lookup timed over
  1 000 runs (SC-001, SC-002)
- [x] T014 `transport/tests.rs`: eight members on loopback through a replication made for the test, a
  lookup and a dial by key alone (US1, US2, SC-003); a revocation list handed to one of five nodes,
  offered on and taken by all, every connection to the member closed (US5, FR-019); the members'
  protocol off, on, named, refused for `control`, never mixed with the application's, its connections in
  the subscription (FR-001, FR-002, US6); a dial from a named peer; no locator at all (004 FR-025)
- [x] T015 [P] `config/tests.rs`: the TOML form of the new fields; a bad named peer refused where it
  stands; the members' name equal to the application's refused

## Phase 7: Documents and checks

- [x] T016 [P] `docs/lookup.md`, `docs/transport.md`, `docs/config.md`, `docs/access.md`,
  `docs/admission.md`, `docs/organization.md`, `README.md`, the crate's documentation
- [x] T017 007 FR-001, FR-002, FR-009, FR-010, FR-012 to FR-020, 004 FR-025 `[implemented]`, 003 FR-011
  `[field validation]`, with their **Code** and **Test**; their rows leave `specs/deviations.md` in the
  same commit; 007 FR-011's and 005 FR-001's rows narrow to the relays
- [x] T018 `mise run test`, `mise run clippy`, `mise run lint`, `mise run spec-status`
- [x] T019 `/speckit-converge`
- [x] T020 Move `plan.md`, `research.md`, `data-model.md`, `quickstart.md`, `contracts/` and `tasks.md`
  to `features/020-membership-records/`

## Phase 8: Convergence

- [x] T021 Report SC-001 as measured to the maintainer: the first record of a key is taken in 1.25 ms
  (fastest tenth; 1.33 ms mean) on this host, three Ed25519 checks alone 1.06 ms; four links 2.0 ms; a
  newer record 0.69 ms, a lookup 5 µs — the criterion not loosened (research R16) per SC-001 (partial)
- [x] T022 Bring `contracts/api.md` and research R9, R12, R14 to the code: `Endpoint::dial_members` and
  `accept_members`, a replacement told as `Taken`, `Operation` of take and judge, `Own::now` an
  `Option`, `Order`'s public fields per plan: contracts (contradicts)
- [x] T023 Record in research R16 the link-check memo in `chain` and the held chain reused for a newer
  record, with the times before and after per plan: R16 (unrequested)
