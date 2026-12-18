# Implementation Plan: Simulated networks

**Branch**: `feature/023-network-simulation` | **Specification**: [004-transport](../../spec.md), with [003-membership](../../../003-membership/spec.md) and [013-relays](../../../013-relays/spec.md)

**Input**: the maintainer's word of 2026-12-18 — the move from a relay to a direct path (013 FR-003)
can be shown by network simulation, as iroh's own team does with its lab, patchbay — and the field
checks a simulated network can show: 003 FR-011 (CHK001), 004 FR-014 (CHK003) and FR-015 (CHK001),
013 FR-003 (CHK001, CHK002), with 013 SC-001

## Summary

Until now, what needs a NAT, a firewall or a link that drops was left to the field: a loopback has
none of them. This branch builds those networks inside the test container, out of Linux network
namespaces, with patchbay, the lab iroh's own team tests hole punching in: routers with home NATs and
corporate firewalls, devices behind them, a relay server on a public router, links that go down. A
new test binary, `crates/cygnus-core/tests/simulated.rs`, runs cygnus's endpoints in that lab and
proves, through `cygnus-core`'s public interface alone:
- two members behind home NATs meet through their relay at once, then move to the direct path, and
  each says both routes (013 FR-003, SC-001);
- a member whose network lets only TCP to port 443 out reaches its peers through the relay's TLS over
  TCP (013 FR-003);
- an idle connection through two NATs outlives their UDP bindings many times over (004 FR-015);
- a peer whose link goes down is reported silent once the idle time has passed (004 FR-014);
- a connection admitted only on a direct path, or only from an underlay network, is closed as
  revoked when it moves onto a relay or outside that network (003 FR-011).

The suite runs in the same build container, with no route out. The requirements it proves move to
`[implemented]`, and their field checks leave. One field check stays: a router that maps ports by
UPnP, PCP or NAT-PMP (004 FR-027), which the lab does not model.

## Philosophy and Goals

- **G2 — Through any NAT, any firewall**, through **T2** and **T5**: proven against the NATs and
  firewalls the field has, not only on a loopback that has none.
- **G7 — Secure and private by default**, through **T8**: a rule that admits only a direct path, or
  only one network, is shown to hold when the path moves, as the field would move it.

## Design Questionnaire

| # | Question | Answer |
|---|---|---|
| — | Can the move from relay to direct be tested? (asked with the relays PR) | Yes, by network simulation (the maintainer, 2026-12-18): iroh's team has its own tool for it, patchbay |

Nothing else is new for the maintainer: the dependency is test-only, as `iroh-relay`'s server is,
and named by the maintainer; the container keeps no route out (hard rule 12).

## Technical Context

**Crates affected**: `cygnus-core`'s tests alone. No public interface changes.
- `tests/simulated.rs` (new): a test binary of its own, `harness = false`, so that it enters its user
  namespace before any thread starts (research R3). It runs each scenario in a lab of its own, one
  after another, and takes a filter and `--ignored` as the standard harness does.
- `Cargo.toml`: patchbay 0.8.0, `default-features = false`, a dev-dependency on Linux alone.
- `image/Containerfile`: `nftables` and `iproute2`, which the lab's NAT, firewalls and links run.
- `tests/native.sh`: the suites' container gets `--security-opt unmask=/proc/sys`, so that the lab's
  namespaces can set their own network sysctls (research R2). It keeps `--network none`.
- `tests/contracts/cargo-deps.sh`: patchbay in the closed list of `cygnus-core`'s dev-dependencies,
  refused anywhere else; the ceiling from 429 to 434.
- `scripts/chain.sh`: the certificate of the lab's relay.

**Language**: Rust 2024, as pinned.
**Dependencies**: patchbay 0.8.0 (MIT OR Apache-2.0), test-only; five packages more in the lock.
**Testing**: the new binary runs in `sh tests/native.sh test`, after the unit tests, alone by
construction: cargo runs test binaries one after another.
**Target platform**: Linux, in the build container. Elsewhere the binary compiles to a `main` that
says the simulated networks need Linux.
**Performance goals**: 013 SC-001 — a dial through the relay in under one second, the first message
within one round trip through it, over links of a set latency.
**Constraints**: rootless podman; no route out; no capability beyond the container's own.
**Scale/Scope**: six scenarios, each in a lab of its own of two to six namespaces.

## Standards Consulted

| ID | Clause | Used for |
|---|---|---|
| `LIT-IROH` | hole punching, relays, QUIC address discovery | What the transport does behind NATs, which the scenarios check |
| `LIT-PATCHBAY` | labs, routers, NAT and firewall presets, link conditions | The simulated networks themselves |
| `RFC-4787` | §4.1, §4.3, §5 | The lab's NATs: endpoint-independent mapping, address-and-port-dependent filtering, UDP binding timeouts |
| `RFC-8085` | §3.5 | Keep-alives below the shortest binding timeout (004 FR-015) |
| `RFC-9308` | §2 | Networks that block UDP (013 FR-003) |

## Constitution Check

| Principle / rule | Verdict |
|---|---|
| VIII P2P first | pass — the lab shows the direct path taken once it opens, the relay only before it |
| XI Distrust of packages | pass — patchbay is test-only, admitted for reliability (the lab iroh's team proves hole punching in) and simplicity (NAT kinds, firewalls and link conditions written once, not in scripts of our own), on the maintainer's word; the contract refuses it outside `cygnus-core`'s dev-dependencies |
| XIII Event-driven | pass — every scenario waits on the endpoint's events and on connections' ends, under a deadline, never on a sleep that guesses |
| Hard rule 12 | pass — throwaway keys and roots, the container with no route out; the lab's networks exist only inside it |
| Hard rule 22 | pass — the image gains two Alpine packages; no dependency or build output in it |

## Open Specification Deviations

| Specification | Requirement | What the code does today | Does this plan fix it? |
|---|---|---|---|
| `013-relays` | FR-006 to FR-010, FR-015, FR-016 | `cygnus-relay` is not built | no: `cygnus-relay` |
| `014-vpn` | FR-001 to FR-027, FR-036, FR-037 | `cygnus-vpn` is not built | no: the vpn work |

None is in `cygnus-core`. This branch moves `[field validation]` requirements, not deviations. If a
scenario shows code that does not do what an `[implemented]` requirement says, that requirement goes
back to `[pending]` with its row, and is fixed on this branch.

## Standards Deviations Found

None.

## Impact on the Living Specification

At the end of this work:
- 003 FR-011, 004 FR-015 and 013 FR-003 become `[implemented]`, with `tests/simulated.rs` as their
  test; 004 FR-014 names it beside its own;
- the field checks the lab shows leave: 003 CHK001, 004 CHK001 and CHK003, 013 CHK001 and CHK002, and
  with them `specs/003-membership/checklists/field.md` and `specs/013-relays/checklists/field.md`;
  004 CHK002 (port mapping, FR-027) stays;
- `AGENTS.md` says how the simulated networks run, and that a check a simulated network can show is no
  field check.

## Project Structure

### Documents of this feature

```text
specs/004-transport/
├── spec.md
├── plan.md  research.md  data-model.md  quickstart.md  tasks.md
└── features/023-network-simulation/   # where they move in the PR that closes the work
```

No `contracts/`: no interface changes.

### Source code

```text
crates/cygnus-core/Cargo.toml              # patchbay, test-only; the `simulated` test binary
crates/cygnus-core/tests/simulated.rs      # new: the lab's scenarios
image/Containerfile                        # nftables, iproute2
tests/native.sh                            # unmask=/proc/sys for the suites
tests/contracts/cargo-deps.sh              # patchbay test-only; ceiling 434
tests/contracts/spec-format.sh             # a harness-less test binary's main holds a test
tests/spec_format.rs                       # the same, in the Rust twin
tests/fixtures/spec/                       # a test binary in good/; main-outside-tests/
AGENTS.md docs/transport.md docs/relays.md docs/organization.md README.md
```

**Structure decision**: one integration test binary, apart from the unit tests, because the lab must
enter its user namespace before any thread exists, and the standard harness starts threads first. It
uses `cygnus-core` as any application does, which is what the field sees.

## Complexity Tracking

> Not needed: no violation to justify.
