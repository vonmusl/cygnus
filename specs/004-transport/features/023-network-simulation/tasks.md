# Tasks: Simulated networks

**Plan**: [plan.md](plan.md) · **Branch**: `feature/023-network-simulation`

Labels:
- `L`: the lab — the dependency, the image, the container, the test binary;
- `S`: the scenarios.

`[P]` marks a task that can run beside the tasks around it.

## Phase 1: The lab (L)

- [X] T001 [L] `crates/cygnus-core/Cargo.toml`: patchbay 0.8.0, `default-features = false`, under
  `[target.'cfg(target_os = "linux")'.dev-dependencies]`, with its reason; the test binary
  `simulated`, `harness = false`. `Cargo.lock` at 434 packages.
- [X] T002 [L] `tests/contracts/cargo-deps.sh`: patchbay in `core_dev`, refused outside the
  dev-dependencies as `iroh-relay` is; the ceiling 434, with its reason.
- [X] T003 [L] `image/Containerfile`: `nftables` and `iproute2`, with their reason (research R2).
- [X] T004 [L] `tests/native.sh`: `--security-opt unmask=/proc/sys` on the suites' container, with its
  reason beside it (research R2).
- [X] T005 [L] `scripts/chain.sh`: in the test set, a certificate for the lab's relay, for the address
  the lab gives it, from the `relay` key. Done without a change: the test set's relay certificate
  serves, since cygnus checks a relay by its key alone and never reads its address.
- [X] T006 [L] `crates/cygnus-core/tests/simulated.rs`: `main` enters the user namespace, reads the
  filter and `--ignored`, runs each scenario that matches on a runtime of its own, and says which ran;
  off Linux it says the lab needs Linux. Helpers: the lab with its relay on `dc` (HTTPS 443, QUIC
  address discovery 7842, the certificate of T005), an endpoint bound on a device's runtime from the
  test set's keys and chains, the hand-over of a record, waits on events under a named deadline.

## Phase 2: The scenarios (S)

- [X] T007 [S] `relay_then_direct`: through the relay at once, the dial timed against SC-001's one
  second, the first message within one relay round trip; then a direct route on the same connection
  (013 FR-003, SC-001).
- [X] T008 [S] `udp_refused`: behind a corporate firewall, through the relay over TCP, messages both
  ways (013 FR-003).
- [X] T009 [S] `idle_through_nats`: NAT binding timeouts of a few seconds; the connection idle for many
  of them, then a message both ways (004 FR-015). Done with each NAT counting the datagrams between
  the members that no binding carries — none while the heartbeat holds them, dozens when a 2 s
  timeout undercuts it.
- [X] T010 [S] `a_peer_drops`: a direct connection, the peer's link down, an end by silence after the
  idle time (004 FR-014).
- [X] T011 [S] `direct_only`: a `via = "direct"` rule; the peer's router refuses UDP; the connection
  moves onto the relay and ends as revoked, code 1 (003 FR-011). Done with a dial by key alone, so that
  the transport holds the peer's relay beside its locator (004 FR-025), and with the UDP between the
  two members dropped by a table of the test's own, so that their connections to the relay go on.
- [X] T012 [S] `underlay_only`: an `underlay` rule; the peer moves to a router of another network; an
  end as revoked, code 1 (003 FR-011).

## Phase 3: Specification and documents

- [X] T013 Mark `[implemented]`, with `tests/simulated.rs` as their **Test**: 003 FR-011, 004 FR-015,
  013 FR-003; 004 FR-014 names it beside its own. The field checks the lab shows leave (003 CHK001,
  004 CHK001 and CHK003, 013 CHK001 and CHK002), and the two files left empty go with them.
- [X] T014 `AGENTS.md`: the simulated networks, and the narrower definition of `[field validation]`
  (research R6). `docs/transport.md`, `docs/relays.md`, `docs/organization.md`, `README.md`: what the
  lab proves, the new files.

## Phase 4: Close

- [X] T015 `sh tests/native.sh test`, `clippy`, `mise run lint`, `sh specs/status.sh`, contracts, the
  leak check. Measure the suite's time with the lab. Done: every suite passes in 245 s on the Pi,
  builds included; the six scenarios take about 112 s of it, 62 s the idle minute of FR-015. Both
  twins of the format check now take a harness-less test binary's `main` as a test, which
  `simulated.rs` needed to be a requirement's **Test**; a fixture proves a `main` elsewhere is none.
- [X] T016 `/speckit-converge`. Then move the plan's documents to `features/023-network-simulation/`.
- [ ] T017 The PR. Then pause: tell the maintainer `cygnus-core` is ready for crates.io.

## Dependencies

T001–T005 before T006; T006 before every scenario; the scenarios in any order; T013 and T014 after
the scenarios pass; T015 to T017 last.
