# Field Checklist: Relays

**Purpose**: what only a real network confirms. The code does each of these, and the tests show it on
loopback against iroh's own relay server; a real network, with real NATs and networks that refuse
UDP, has the last word. This list is not a gate: `/speckit-implement` leaves it out of its count of
open boxes.
**Feature**: [spec.md](../spec.md)

## Paths

- [ ] CHK001 FR-003 — Two members, each behind a real NAT, dial each other by key: the connection opens through their relay at once, moves to the direct path once the transport punches it, and `Event::Path` tells both routes (SC-001)
- [ ] CHK002 FR-003 — A member on a network that refuses UDP reaches its peers through the relay, its packets inside the relay's TLS over TCP
