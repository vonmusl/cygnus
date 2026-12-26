# Tasks: The application's cryptography

**Plan**: [plan.md](plan.md) · **Branch**: `feature/026-crypto-backends`

Labels: `B` the backend (001, 004, 005), `H` the hybrid's crate (004 FR-042). `[P]` runs beside the
tasks around it.

## Phase 1: Specification (the maintainer's decisions)

- [x] T001 Constitution 11.0.0: a crate's deviations come first; the Crate column of
  `specs/deviations.md`, both spec-format twins and their fixtures, `specs/status.sh` per crate
- [x] T002 Constitution 12.0.0, 12.1.0, 13.0.0; specifications 001, 004, 005, 013; 13 rows
- [x] T003 Plan, research, data model, contract, quickstart

## Phase 2: The interfaces (B)

- [x] T004 `crates/cygnus-core/src/backend/mod.rs`: `Backend`, `KeyExchange`, `PendingExchange`,
  `CipherSuite`, `Aead`, `HeaderProtection`, `KeySchedule`, `HashState`, `Hash`, `WebPki`,
  `CryptoError` (from `tls/custom.rs`), `NONCE_LEN`, `TAG_LEN`, `SAMPLE_LEN`, `Refused` and `check`
  (data-model.md, "The check"); on `core` + `alloc`, held there by clippy's `std_instead_of_*`;
  `lib.rs` exports (004 FR-032, FR-033, FR-037)
- [x] T005 `crates/cygnus-core/src/backend/tests.rs`: `check` passes a complete backend and refuses
  each lack — no group, no suite, too many, a number twice, no `TLS_AES_128_GCM_SHA256`, a standard
  suite of the wrong hash or key length, a key of 0 or 33 bytes — naming it (004 FR-037)
- [x] T006 `crates/cygnus-core/src/random/mod.rs`: `OsRandom`, `SharedRandom` and the feature
  `os-random` leave; the counting and failing generators of its tests stay (001 FR-001, FR-002)

## Phase 3: The adapters (B)

- [x] T007 `crates/cygnus-core/src/tls/adapt.rs` (`git mv` of `custom.rs`): a group over a
  `KeyExchange`; a TLS 1.3 suite over a `CipherSuite` — its hash and HKDF over the `KeySchedule`,
  HKDF's bound checked before the backend is asked; one `Aead` for QUIC's packets and for TLS records,
  their nonces and associated data built as RFC 9001 §5.3 and RFC 8446 §5.2–§5.3 say; the header
  protection; the generator; a key provider that loads no key; the Web PKI's checks as the TLS
  library's signature algorithms (004 FR-018, FR-032, FR-033, FR-040)
- [x] T008 `crates/cygnus-core/src/tls/mod.rs`: `provider(backend)` from the backend's lists in its
  order, Ed25519 alone to check a peer; `web_pki(backend)` — `None` when it gives no check; `KEPT`
  keyed by each object's address; `Profile`, `KeyExchange`, `CipherSuite`, `DEFAULT_GROUP`,
  `web_pki_provider` and `kx.rs` leave (004 FR-002, FR-041)
- [x] T009 `crates/cygnus-core/src/transport/endpoint.rs`, `error.rs`: `bind<B>` and `bind_with<B>`
  take `backend: &'static B`; `backend::check` before anything is built (`Error::Backend`); the
  servers' verifier from the backend's Web PKI; a declared relay under `Check::WebPki` with a backend
  that gives no check refused before binding (`Error::Unverifiable { url }`) (004 FR-034, FR-037,
  FR-040)
- [x] T010 `crates/cygnus-core/src/config/mod.rs`, `toml.rs`: `Options::peers` and `Options::group`
  leave, with their validation; the table `[endpoint.crypto]` leaves (005 FR-001, FR-003)
- [x] T011 `crates/cygnus-core/Cargo.toml`: version 0.2.0; `iroh` with no `tls-*` feature, `rustls`
  with `std` alone; `sntrup761`, `curve25519-dalek` and `getrandom` leave; default features `toml` and
  `portmapper`; development dependencies `aws-lc-rs` and `rustls` with `aws_lc_rs` (004 FR-038)

## Phase 4: The tests' backend, and the tests (B)

- [x] T012 `crates/cygnus-core/tests/backend/mod.rs`: the backend over AWS-LC (research R8) —
  X25519MLKEM768 then X25519; ChaCha20-Poly1305, AES-256-GCM, AES-128-GCM; the Web PKI's checks;
  AWS-LC's generator —, and a wrapper that counts its draws; included by the unit tests that need it
- [x] T013 [P] `crates/cygnus-core/src/tls/tests.rs`: the adapted AES-128-GCM gives RFC 9001
  Appendix A's client Initial key, IV and header protection, and protects its sample packet to the
  same bytes; a record sealed by an adapted suite opens with the TLS library's own AWS-LC suite, and
  back; HKDF refused past its bound before the backend is asked (004 FR-002, FR-033)
- [x] T014 `crates/cygnus-core/src/transport/tests.rs`, `relayed.rs`: through the tests' backend —
  the dialing end's order decides (FR-002); every group and suite outside an end's lists, offered alone
  from either end, opens no connection (SC-005); every random value of the handshake from the
  backend's generator (FR-018); two endpoints in one process with different backends, side by side
  (FR-041); an incomplete backend and a relay nothing can check refused at `bind`, naming them
  (FR-037, FR-040); a stock relay reached with the backend's lists (013 SC-005)
- [x] T015 [P] `crates/cygnus-core/tests/silence.rs`, `tests/simulated.rs`: the tests' backend
- [x] T016 [P] `crates/cygnus-core/src/config/tests.rs`: a file naming `[endpoint.crypto]` refused
  as an unknown key; no default names a primitive (005 FR-001, FR-003)

## Phase 5: The hybrid's crate (H)

- [x] T017 `crates/cygnus-sntrup761/`: manifest (MPL-2.0, `publish = false`, `cygnus-core` by path
  and version with no default feature, `sntrup761 =0.4.0`, `curve25519-dalek` 5, `zeroize`),
  `LICENSE` linked to the root's, `README.md`; `src/lib.rs` from `tls/kx.rs` —
  `Sntrup761X25519::new(group, random)`, `GROUP` —; the workspace's members (004 FR-042)
- [x] T018 `crates/cygnus-sntrup761/src/tests.rs`: the known answers and refusals of `tls/kx/tests.rs`;
  `tests/handshake.rs`: two endpoints whose one group is the hybrid agree it (004 FR-042)
- [x] T019 `tests/contracts/cargo-deps.sh`, `tests/fixtures/cargo-deps/`: a backend crate or a feature
  that turns one on refused outside the development dependencies of every manifest; `cygnus-core`'s
  closed lists without `sntrup761`, `curve25519-dalek`, `getrandom`, its development list with
  `rustls` and `aws-lc-rs`; `cygnus-sntrup761`'s lists and its pin; the fixture `bad/` refused on one
  line of each new rule (004 SC-004)

## Phase 6: Documents and checks

- [x] T020 [P] `docs/backend.md` (new), `docs/tls.md`, `docs/config.md`, `docs/random.md`,
  `docs/organization.md`, `README.md`, `crates/cygnus-core/README.md`,
  `crates/cygnus-sntrup761/README.md`, `AGENTS.md` (its cryptography and randomness rules, the crate
  table)
- [x] T021 004 AD-01 and AD-02 to the hybrid's crate, AD-05 and AD-06 rewritten, AD-07 removed; 001
  FR-001, 004 FR-002, FR-018, FR-032, FR-033, FR-034, FR-037, FR-038, FR-040, FR-041, FR-042, 005
  FR-001, FR-003 `[implemented]`, with **Code** and **Test**; their rows leave `specs/deviations.md`
  in the same commit; `checklists/requirements.md`
- [x] T022 `mise run test`, `mise run clippy`, `mise run lint`, `mise run spec-status`; stale build
  output of the workspace's own crates removed
- [x] T023 `/speckit-converge`
- [x] T024 Move `plan.md`, `research.md`, `data-model.md`, `quickstart.md`, `contracts/` and
  `tasks.md` to `features/026-crypto-backends/`

## Phase 7: Convergence

- [x] T025 `crates/cygnus-core/src/tls/adapt.rs`: `name`, `encrypted_payload_len` and `hash_len`
  moved before the functions that call them (constitution, *A function appears after every function it
  calls*)
- [x] T026 `crates/cygnus-core/src/transport/tests.rs`: SC-005 for every key exchange of the tests'
  backend, from either end, the refusal seen at once by the accepting end's alert, and for the suites
  outside an end's lists, never agreed (`nothing_outside_an_ends_lists_is_agreed`); SC-005, US7's
  scenario 3 and its Independent Test say so, since every backend gives AES-128-GCM (004 AD-05)
- [x] T027 `crates/cygnus-core/src/transport/tests.rs`: QUIC's Initial packets sealed by the backend's
  AES-128-GCM on a connection that agrees another suite (US7 scenario 2); two peers sharing only
  AES-128-GCM seal their session with it (004 FR-002, FR-037)
- [x] T028 `crates/cygnus-core/src/tls/tests.rs`: a failing generator fails the handshake, with
  nothing invented (001 FR-002); no provider set for the whole process (004 FR-041)

## Order

Phase 2 before 3; T011 with T008–T010 (the crate builds again only when all four are in); T012 before
T013–T016 and T018; Phase 5 after Phase 3; Phase 6 last. One commit per phase at least, each building
and passing.
