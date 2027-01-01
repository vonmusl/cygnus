# Research: Introductions

**Plan**: [plan.md](plan.md) | **Specification**: [spec.md](spec.md)

## R1 — How a member takes a relay, and leaves it, on stock iroh

**Decision**: the relay of an introduction is one more thing the node knows of relays
(`relay::known`). While the member holds one, its home candidates are that relay alone, and the
relays's check (a pinned key or the Web PKI) comes from the member's own list. iroh's relay map is
brought to it with `insert_relay` and `remove_relay`, as declared relays are (feature 039). The member
answers its introducer once `watch_addr` shows it at home there. It leaves by the same path when it holds
no introduction.

**Rationale**: it is what `set_relays` already does, measured at 0.31 s to home and record on the Pi
(feature 039). The registration that keeps two endpoints of one key off one relay (FR-012) covers the
introduction's relay too: one held by another endpoint of the key is refused (code 8).

**Given**: a relay left stays connected until a minute passes with nothing sent through it (AD-01).
FR-023 therefore applies on a member that takes introductions whether it holds one or not: whatever
comes in through that lingering connection still has to be introduced.

## R2 — Who must be introduced

**Decision**: on a member that takes introductions, a connection needs a holding introduction of its key
when its path at admission is not direct, or when the peer is not of the member's network. A peer is of
the network when its chain ends at the network's root, or when it is the root itself, with no link. It
is checked before the policy reads the candidate. A peer refused here is closed with *not introduced*,
2^32 + 8: the next of cygnus's own codes, after 7 (revoked).

**Rationale**: a member of its own network on the LAN keeps reaching it directly, as before (US7 edge
cases). A path the transport does not name (`Path::Unknown`) counts as not direct, which fails closed.
The path is read when admission runs, right after the handshake, when the first path is the one the
connection came on: the relay, for an introduced asker.

## R3 — A dial that names another network

**Decision**: `Dial::network`. The dialing end sends that root in its admission message, in place of
its own network's. It refuses, before its policy, a peer that presents any other network: code 1
(policy's *no rule*), the same as the default policy's refusal for a wrong network. The default policy
(`Access`) then takes, on the dialing side of the application's protocol (`out`), a network that is one
of its declared roots. It judges the peer by the rules of `out`, whose chain selectors already reach any
root (`root:`, `any-root`).

**Rationale**: the acceptor judges the asked network as it always has, against its own. Only the dialer
learns a new network, and only one its owner declared (Principle VIII).

## R4 — Where the relay is moved from

**Decision**: a task of the endpoint, generic over its table, owns moving the relay. It receives a *go
to this relay* or a *leave* on a channel. For a go, it holds the relay in the registry, brings iroh's map
and the node's record to it (`relays::remap`), waits for the home (bounded by the wait), and answers. The
member's introductions (`Taking`) are plain state behind a lock: admission reads and counts them without
knowing the table's type.

**Rationale**: admission (`transport::admit`) is not generic, while the record's table is. One task also
serializes every move: a *leave* followed by a *go* is applied in order.

## R5 — The protocol's shape

**Decision**: one request per stream. The asking end opens the stream with tag 0, writes one message
framed as a stream's messages are (four bytes of length, then the bytes), and finishes its half. The
other end answers with one message. Messages are a kind byte followed by fixed fields (spec 013, *The
introduction protocol*). The connection's message ceiling is the protocol's own, 131 075 bytes (a list of
4 096 keys), whatever the application's is.

**Rationale**: cygnus's stream framing is already in the stable profile, so nothing new frames the
protocol. A stream per request lets several requests wait on one connection, each on its own.

## R6 — An introduction ends with its introducer's admission (Q78)

**Decision**: when the member takes an Expect, it asks its policy for a hold on the introducer, judged
as a candidate of the direction `introduce` on the path it came on. The hold is kept with the
introduction. A verdict *revoked* ends every introduction that introducer made and closes the
connections they let in with *not introduced*. A normal end of the introducer's connection ends nothing.

**Rationale**: the introducer's connection ends once it is answered, so it cannot carry a later
verdict. A hold of the policy does: it is how every open connection is judged again (spec 003 FR-012).
Syncthing removes the devices an introducer stops listing (research R8); here only a revocation ends
them, as Q78 asks.

## R7 — The wait and the ceilings

**Decision**: the wait (30 s by default, 1 s to 5 min) bounds three things. On the member: reaching the
relay, and the dial after its *there*. On the introducer: the member's answer. The asker waits twice its
own wait for the introducer's answer. 16 introductions at once on a member (1 to 64) and 16 in progress
on an introducer. At most 4 096 keys in a list (the members' table's own bound).

**Rationale**: 30 s is what a dial that starts on a relay needs on a slow link, with room to spare, and
what RFC 8599's bucket timer leaves to local policy (research R8).

## R8 — What other systems do, and what was taken

Each source was read at its published page on 2027-01-01.

| System | What it does | Taken |
|---|---|---|
| RFC 8599, push notification with SIP | The proxy keeps a request for a sleeping device in a *bucket*, wakes the device through a channel it already holds, and forwards the request only after the device's REGISTER gets a 2xx. A *bucket timer* answers 480 when the device does not register in time. The push's parameters never reach the caller (§4.1, §5.6.2) | The whole shape: the introducer answers only after the member is at the relay; the wait refuses otherwise (code 3 or 9); the member's addresses are never in the introduction |
| libp2p Circuit Relay v2 | A reservation has an expiry and holds only while its connection lives; none is taken over a relayed connection; STOP lets the target accept or refuse each arrival, with status codes (100, 200 to 204, 400, 401); a relayed connection may be limited in time and data per direction | The expiry (the wait); no introduction over a relay (an introducer reaching the member through a relay is refused, R2); a refusal code for each reason. The limits belong to the relay server (`cygnus-relay`) |
| libp2p DCUtR | Once a direct connection is up, the relayed one *should be closed after a grace period* | Not taken (Q77): the transport keeps the relay as its backup path, and hole punching is iroh's, inside the connection |
| Syncthing's introducer | A device marked as introducer shares the devices it knows, and devices it stops listing are removed | The listing (FR-021); the removal, narrowed to a revocation (Q78, R6) |
| Syncthing's relay protocol v1 | A device joined permanently gets a *session invitation* when another asks for it; the two then join a session by a 32-byte key the relay made; the relay carries bytes, encrypted end to end inside | Nothing for introductions; the key per session is an idea for the TURN forwarding of `cygnus-relay` |
| Nebula's lighthouse and punchy | A query for a host also makes the lighthouse tell that host the querier's addresses, so it punches toward them (after `punchy.delay`, 1 s, and with `respond`, a handshake back after 5 s); the lighthouse checks nothing of the querier; `relay.relays` lists the relays a host may be reached through | The member's own list of relays (Q75). Not taken: telling the member the asker's addresses — iroh punches inside the connection, and the member's transport cannot send a bare packet; a task for cygnus's own client. cygnus's introducer checks its asker by rule |
| RFC 8445, ICE | Candidate types ranked host 126, peer-reflexive 110, server-reflexive 100, relayed 0: a relayed path never wins on round trip alone | Nothing here; for the TURN forwarding to come: a path through a forwarding server must rank below a direct one whatever its round trip |

## R9 — Testing on loopback

**Decision**: iroh's own relay server on loopback, as `transport/relayed.rs` runs it. Two networks from
the test set: the outer one with its root at `other-root` (the asker `stranger`, the introducer `node-a`
with no link, asking for `other-root`), the inner one with its root at `root` (the introducer `node-a`
and the member `node-b` under `anchor`). The asker dials the member by the relay alone, so the relay is
the connection's first path. A direct path then opens on loopback, as it would across NATs once punched.
