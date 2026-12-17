# Field Checklist: Membership

**Purpose**: what only a real network confirms. The code does each of these, and the tests show it on
loopback; a real network, with real addresses that change and relays that carry, has the last word. This
list is not a gate: `/speckit-implement` leaves it out of its count of open boxes.
**Feature**: [spec.md](../spec.md)

## Paths

- [ ] CHK001 FR-011 — A peer admitted by a rule qualified `via = "direct"` and an `underlay` network moves to an address outside that network, or onto a relay, while its connection is open: the transport reports the move and the node closes the connection as revoked, with code 1
