# Quickstart: Membership records

**Plan**: [plan.md](plan.md)

## A replication in a few lines

```rust
let endpoint = Endpoint::bind(options, credentials, policy, random, Box::new(Timeless::new(epoch))).await?;
let members = endpoint.members();

// Offer the node's own record each time it signs one.
let mut own = members.own();
spawn(async move { while let Some(record) = own.changed().await { replication.offer(record) } });

// Judge before passing on; take what the replication brought.
replication.on_arrival(|record| members.judge(record).is_ok());
replication.on_kept(|record| { let _ = members.take(record); });

// The replication's own connections: the members' protocol, served when `options.members` is on.
let link = endpoint.dial_members(peer, &[]).await?;

// Find a member from an address alone, then dial it by its key.
let member = members.lookup(address)?;
let connection = endpoint.dial(member.key(), &[]).await?;
```

The application persists `epoch` and raises it at each start. An application that loses it loses
nothing for long: the network's record of the node comes back through the replication, and the node
signs past it.

## Validate the outcomes

| Scenario | Where | Expect | Covers |
|---|---|---|---|
| The record's claims, written and read back; every malformed form | `crates/cygnus-core/src/record/tests.rs` | read alike; each refused, saying why | FR-011, FR-012 |
| Timeless and time-based orders: next, pass, the count running out, a clock before the floor or going back | `crates/cygnus-core/src/order/tests.rs` | always greater | FR-020 |
| Five records in order, shuffled, twice over | `crates/cygnus-core/src/members/tests.rs` | the same table | FR-015, SC-004, US3 |
| Forged, foreign, revoked, older records; a chain to another root | same | each refused, the right record kept | FR-016, SC-005, US4 |
| A list revoking a member; a rule taken away | same | its record dropped at once, refused when brought again | FR-016, FR-018, FR-019, US3, US5 |
| A member silent | same | its record kept | FR-018, US3 |
| A rule with `via = "direct"` for `control` | same | the member's record kept | FR-016, 003 FR-011 |
| 4 096 records, then a new key | same | refused once, the application told; a newer record of a held key taken | FR-017 |
| Lookups by address, by subnet, by key; two records in one subnet; nothing found | same | the key; both keys named; the address named | FR-009 |
| The own key's record brought back newer | same | signed past, offered | FR-011, research R3 |
| A subscription: the whole table, then each change, then a subscriber that falls behind | same | no gap | FR-013 |
| Eight members on loopback through a replication made for the test; a lookup; a dial by key alone | `crates/cygnus-core/src/transport/tests.rs` | the key with no message; a direct connection | US1, US2, SC-002, SC-003 |
| The members' protocol: off, on, its name given, a member refused for `control` | same | refused when off or not allowed; never mixed with the application's | FR-001, FR-002, US3 |
| A dial with no locators: the table, a named peer, neither | same | connects; connects; fails naming the key | FR-010, 004 FR-025 |
| `take` and a lookup over 1 000 runs on the Pi | `crates/cygnus-core/src/members/tests.rs` | a newer record and a lookup under 1 ms; the first record of a key and one of four links reported as measured (research R16) | SC-001, SC-002 |
| The configuration: members, its name, found | `crates/cygnus-core/src/config/tests.rs` | read, refused where it stands | 005 FR-001 |
| `mise run spec-status` | — | 005 FR-001 and 007 FR-010, FR-011, FR-013 left for the relays | |
