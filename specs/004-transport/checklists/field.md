# Field Checklist: Transport

**Purpose**: what only a real network confirms. The code does each of these, and the tests show it on
loopback; a real network, with real NATs and routers, has the last word. This list is
not a gate: `/speckit-implement` leaves it out of its count of open boxes.
**Feature**: [spec.md](../spec.md)

## Paths and NAT

- [ ] CHK001 FR-015 — Two nodes, each behind a real home NAT, keep an idle connection open for an hour: the 5 s heartbeat holds both bindings
- [ ] CHK002 FR-027 — A router that speaks UPnP, PCP or NAT-PMP maps the endpoint's port, and a peer outside the network dials the mapped address and port
- [ ] CHK003 FR-014 — A peer whose network drops in the middle of a connection is reported as silent once the idle time has passed
