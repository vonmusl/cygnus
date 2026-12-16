# Quickstart: Proving Explicit Connections

**Plan**: [plan.md](plan.md)

```sh
mise run test          # every contract, then the native suites in the container with no route out
mise run clippy
mise run lint
mise run spec-status   # 004 FR-025, FR-027, FR-035, FR-036 implemented; 76 open deviations left
```

| Scenario | Where | Expected | Proves |
|---|---|---|---|
| An endpoint with only its credentials, 30 s | `crates/cygnus-core/tests/silence.rs` | every send counter of the namespace unchanged, and moved by the control's datagram | 004 FR-035, FR-036, US5 |
| A key dialed with no locator | `crates/cygnus-core/src/transport/tests.rs` | `Error::NoLocator` naming the key, at once | 004 FR-025, US4 scenario 2 |
| The default options | `crates/cygnus-core/src/config/tests.rs` | port mapping off; no table and no lookup to turn on | 004 FR-027, 005 FR-003 |
| A TOML file naming `[table]` or `[lookup]` | `crates/cygnus-core/src/config/tests.rs` | refused, naming the unknown key and its line | 005 FR-004 |
| The closed list and the lock | `tests/contracts/cargo-deps.sh` | no table crate, no `blake3`; the lock under its new ceiling | R7 |
