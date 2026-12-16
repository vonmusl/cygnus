# Tasks: The transport as released

**Input**: [plan.md](plan.md), [spec.md](../../spec.md) — FR-002, FR-006, FR-034, AD-05

**Tests**: each task names the test that shows it; the native suites, clippy and the contracts run at
the end.

## Phase 1: Governance and specification

- [x] T001 Amend the constitution to 7.0.0: Principle III — the dialing end's order, AES-128-GCM last,
  the transport's servers checked under the Web PKI with the peers' lists; Principle VI — a node keeps
  no ticket, the accepting end's tickets an Accepted Deviation (`.specify/memory/constitution.md`)
- [x] T002 Rewrite 004 FR-002, FR-006, FR-034 and AD-05; the requirements checklist's FR-002 line
  (`specs/004-transport/spec.md`, `specs/004-transport/checklists/requirements.md`)
- [x] T003 [P] The wording of 005 FR-003 and 013 FR-011, and 013 FR-011's row
  (`specs/005-configuration/spec.md`, `specs/013-relays/spec.md`, `specs/deviations.md`)
- [x] T004 [P] The security rules and the patch rule (`AGENTS.md`)

## Phase 2: The transport as released

- [x] T005 Drop `[patch.crates-io]`; remove `patches/`, `scripts/patched.sh` and `docs/patches.md`;
  the native runner fetches without a patch step (`Cargo.toml`, `tests/native.sh`)
- [x] T006 The dependency contract refuses every patch (`tests/contracts/cargo-deps.sh`)
- [x] T007 The endpoint keeps no ticket (`max_tls_tickets(0)`), offers its one provider to peers and
  servers, and checks the servers under the Web PKI through `ca_tls_config`
  (`crates/cygnus-core/src/transport/endpoint.rs`)

## Phase 3: One profile, AES-128-GCM last

- [x] T008 `Profile::peers` gains AES-128-GCM last; `Profile::servers` and the servers' provider give
  way to `web_pki_provider` (`crates/cygnus-core/src/tls/mod.rs`); test
  `the_peers_provider_offers_the_default_in_order`, `the_servers_are_checked_under_the_web_pki`
  (`crates/cygnus-core/src/tls/tests.rs`)
- [x] T009 The `servers` option and `[endpoint.crypto.servers]` leave; cipher suites without
  AES-128-GCM are refused (`crates/cygnus-core/src/config/mod.rs`, `toml.rs`); test
  `the_defaults_are_the_recommended_ones`, `a_profile_out_of_bounds_is_refused`,
  `the_toml_form_gives_the_same_configuration` (`crates/cygnus-core/src/config/tests.rs`)

## Phase 4: What the release does, shown

- [x] T010 The dialing end's order decides: `the_dialing_ends_order_decides`
  (`crates/cygnus-core/src/transport/tests.rs`)
- [x] T011 Two nodes of the default agree X25519MLKEM768 whichever end dials:
  `two_nodes_of_the_default_agree_the_post_quantum_hybrid`
- [x] T012 Peers sharing no other suite agree AES-128-GCM: `peers_sharing_no_other_suite_agree_aes_128_gcm`;
  peers sharing no key exchange are refused: `peers_with_no_key_exchange_in_common_are_refused`
- [x] T013 No second connection of a node starts with early data: `no_session_is_resumed`

## Phase 5: Documents and checks

- [x] T014 [P] `docs/tls.md`, `docs/transport.md`, `docs/config.md`, `docs/organization.md`, `README.md`
- [x] T015 `mise run test`, `mise run clippy`, `mise run lint`, the contracts; the lock's count
- [x] T016 Move `plan.md` and `tasks.md` to `features/016-stock-iroh/`
