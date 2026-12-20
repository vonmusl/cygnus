# Field Checklist: Transport

**Purpose**: what only a real network confirms. The code does each of these, and neither loopback nor
the simulated networks of the test suite (`crates/cygnus-core/tests/simulated.rs`) can show it: what a
simulated network shows is proved there, and this list keeps what no simulation in the suite models.
This list is not a gate: `/speckit-implement` leaves it out of its count of open boxes.
**Feature**: [spec.md](../spec.md)

## Paths and NAT

- [ ] CHK002 FR-027 — A router that speaks UPnP, PCP or NAT-PMP maps the endpoint's port, and a peer outside the network dials the mapped address and port
