# Specification: Lookup

**Domain**: `007-lookup`

## Purpose and Scope

A member is named by its key alone (`specs/001-keys-and-identity`); where it is reached now, and what
proves it a member, come from its network's **membership table**. Every member signs a **record** about
itself — its locators, the relays it is found at, how far it is from each, and its chain — so that any
member checks, on its own, that the record is a member's. Every member holds every record of its
network, so finding a member by its key is a read of the local table, with no round trip. The table
lives in a **store**: `cygnus-core`'s own, in memory, by default, or one the application plugs in —
`cygnus-vpn`'s, a merkv collection held in memory —; whatever the store, `cygnus-core` judges every
record before it is kept, bounds the table, and judges again, when the node starts, what the store
already holds.

The records, and the network's revocation lists (`specs/003-membership`), travel between members by a
**replication** the application plugs in. `cygnus-core` keeps no links, replicates nothing of its own and
depends on no replication; it gives the replication what only it can give: connections under the
**members' protocol**, each admitted as every connection is; the node's own record, each time it signs
one; and the judgement of every record and list, before the replication keeps it or passes it on. It
takes from the replication what it brought, judges it, and keeps the table its lookups read.
`cygnus-vpn` plugs in merkv over egregora (`specs/014-vpn`).

What members share is records and revocation lists, and nothing else. Traffic between two members
always goes on a connection between them: the direct path first, a relay of the network's when no
direct path opens. It never crosses the members' protocol, and no member forwards another's packets.

**In scope**: the members' protocol, its name and version, and the connections it gives the
replication; the record and what it carries; offering the replication the node's own record, and
taking from it the records it brought; judging a record, for the table and for the replication; the
table, its bound and the events that end a record; the store the table lives in — its interface, its
default, and judging again at start what it holds —; the table built before any endpoint and bound to
one later; looking up a member by its key; handing what the
table holds to the transport's dial; taking and offering
revocation lists; the bounds of what the replication hands in; the table the application can watch;
the errors.

**Out of scope**: every name of a member but its key — the IPv6 address `cygnus-vpn` derives from a
key, and finding a key from an address (`specs/014-vpn`) —; validating a chain (`specs/002-chains`); the rules a record and a
connection are judged by, and the bytes of a revocation list (`specs/003-membership`); the connection,
its handshake and admission (`specs/004-transport`); the options' form (`specs/005-configuration`);
relays, and the choice among them (`specs/013-relays`); the replication itself — how records travel
between members, which `cygnus-vpn` does with merkv over egregora —, carrying packets, and routing them to
the key a lookup found (`specs/014-vpn`).

## Normative References

| ID | What it governs in this domain |
|---|---|
| `LIT-IROH` | The transport the members' protocol and the dial run on |
| `RFC-8032` | The Ed25519 signature of a record |
| `RFC-9052` | The record's envelope, a COSE_Sign1 message, and the bytes its signature covers |
| `RFC-9596` | The type that names a record in its protected header |
| `RFC-8949` | The record's one encoding, in CBOR's deterministic form |
| `RFC-7301` | The protocol name and version every connection of the members' protocol names in its handshake |
| `NIST-800-53` | Bounds on what a peer can make a node do, input validation, error handling |

## User Scenarios & Testing *(mandatory)*

### User Story 1 - The table lives where the application keeps it (Priority: P1)

The application plugs in the store the table lives in — `cygnus-vpn` a merkv collection held in
memory, another application one it keeps on disk — or leaves `cygnus-core` its own, in memory.
Whatever the store, `cygnus-core` judges every record before the store keeps it, bounds it, and, when
the node starts, judges again every record the store already holds.

**Why this priority**: an application that replicates the records already holds them; a second copy in
`cygnus-core` would double the memory a node needs, and leave two tables to disagree.

**Independent Test**: start a node on a store made for the test that already holds four records — a
member's, one of another network, one whose key is revoked and one forged —; see the three refused
taken out of the store and the application told why, the member's kept; then take records as the
table's own tests do, and see the store hold what `cygnus-core`'s own table holds.

**Acceptance Scenarios**:

1. **Given** a store the application plugs in, **When** a record is taken, **Then** the store holds it,
   and a lookup by its key reads it from there
2. **Given** a store that holds records when the node starts, **When** the node starts, **Then** every
   record is judged again, and each one refused is taken out of the store, the application told why
3. **Given** a store at the table's bound, **When** a record of a new key is taken, **Then** it is
   refused, whatever the store

---

### User Story 2 - Find a member's locators by its key (Priority: P1)

A node dials another member by its key alone. Its table already holds the member's record, so the dial
goes straight to the locators and relays the record names.

**Why this priority**: there is no public table to ask, and nothing should be asked: the network's own
records are local and current.

**Independent Test**: join three members by a replication made for the test; dial one by its key
alone; the connection opens at the locators its record gave.

**Acceptance Scenarios**:

1. **Given** a network whose records have spread, **When** a member dials
   another by its key alone, **Then** the connection opens at the locators the other member's record
   holds
2. **Given** a member whose locators change, **When** it signs a new record, **Then** every member of
   the network holds the new record within the time of the success criteria

---

### User Story 3 - Records spread with no server (Priority: P1)

The application plugs in a replication — `cygnus-vpn` plugs in merkv over egregora (`specs/014-vpn`) —,
and the node gives it the members' protocol: connections admission accepted for the direction
`control`. With no server and no coordinator, every member comes to hold every record of its network.
A record changes only when something happens — the member signs a newer one, its key is revoked —,
never with the passing of time: a member that stops keeps its record, which is still the way to reach
it when it comes back.

**Why this priority**: the lookup is only as good as the table it reads.

**Independent Test**: on loopback, hand one node the records of five members through a replication made
for the test, once in order and once shuffled and twice over; see its table hold the same five records
both times; then hand it a revocation list that revokes one, and see that record dropped at once and
refused when the replication brings it again; leave another member silent, and see its record stay.

**Acceptance Scenarios**:

1. **Given** a record the replication brings, **When** it passes the judgement, **Then** the table holds
   it, and the subscription shows it
2. **Given** a member whose key the network's owner revokes, **When** the revocation list reaches the
   members, **Then** every member drops its record, and refuses it when the replication brings it again
3. **Given** a member that stops, **When** nothing else happens, **Then** every member keeps its record
4. **Given** a peer that rules do not allow for `control`, **When** it opens a connection of the
   members' protocol, **Then** the connection is refused

---

### User Story 4 - A member that lies cannot take another's place (Priority: P2)

An admitted member may still misbehave. It can withhold records, but it cannot pass off a record of its
own as another's, keep a revoked member in the table, or make a node do unbounded work.

**Why this priority**: admission says who is in the network, not that each member behaves.

**Independent Test**: on loopback, hand the node, through the replication, a record for another's key
with its own signature, a record whose chain reaches another root, a record of a revoked key, and an
older record; see each refused, the replication told not to pass it on, and the right record kept.

**Acceptance Scenarios**:

1. **Given** a record whose signature does not verify, or whose chain does not reach the network's root,
   **When** it arrives, **Then** it is ignored
2. **Given** a record of a key that is revoked, or that the rules do not allow for `control`, **When** it
   arrives, **Then** it is ignored, and a record held of that key is dropped
3. **Given** a record or a list over its size, **When** the replication hands it in, **Then** it is
   refused before its signature is checked
4. **Given** a table at its bound, **When** a record of a new key arrives, **Then** it is refused, and
   the application is told

---

### User Story 5 - Revocations reach every member (Priority: P2)

The network's list key signs a revocation list. Handed to any member, it reaches every member through
the replication, and each judges its connections again.

**Why this priority**: a revocation that reaches only the node it was handed to revokes nothing
elsewhere.

**Independent Test**: join five nodes by a replication made for the test; hand one a revocation list
naming a member's key; see every node close its connections to that member.

**Acceptance Scenarios**:

1. **Given** a valid revocation list newer than the one held, **When** a member takes it, **Then** it
   offers it to the replication at once
2. **Given** a revocation list that does not verify, **When** it arrives, **Then** it is refused, and
   the replication is told not to pass it on

---

### User Story 6 - The application sees the table (Priority: P3)

The application watches the members its node knows and the connections of the members' protocol it
holds, to show them to a person.

**Why this priority**: a person who runs a node needs to see whom it knows and how it is linked.

**Independent Test**: subscribe to the table; see the whole picture first, then a change when a member's
record changes and when a connection of the members' protocol opens.

**Acceptance Scenarios**:

1. **Given** a subscription, **When** it starts, **Then** it gives every member known — key,
   locators, home relays — and the connections of the members' protocol
2. **Given** a subscription, **When** a record is taken or dropped, or such a connection opens or ends,
   **Then** the change is delivered when it happens

---

### User Story 7 - A table kept before its endpoint (Priority: P2)

A node carries a network's records before it is in that network — it joins when it is chosen, and
leaves when it is not —, so that it can dial at once when it joins. It keeps that network's table with
no endpoint: each record judged as a member's table judges it before it is kept or passed on. When the
node joins, its endpoint takes that table as it is, with no record judged twice; when it leaves, the
table stays, for the next time.

**Why this priority**: judging every record again when the node joins costs seconds — a signature or
three per record, up to the table's bound — at the moment it should start dialing.

**Independent Test**: build a table with no endpoint; take a member's record in it, and see a forged
one refused; bind an endpoint with the table; see it hold the record with no second judgement, and
sign the node's own record; close it, and bind another endpoint with the same table.

**Acceptance Scenarios**:

1. **Given** a table with no endpoint, **When** the replication hands it a record, **Then** the record
   is judged as an endpoint's table judges it, and kept or refused
2. **Given** a table holding records, **When** an endpoint binds with it, **Then** the endpoint keeps
   them with no second judgement, and the node's record is signed
3. **Given** a table an open endpoint uses, **When** a second endpoint binds with it, **Then** the
   second is refused
4. **Given** the endpoint that used a table closed, **When** another binds with it, **Then** it takes the
   table as the first left it

### Edge Cases

- A table built for one network is refused to an endpoint that asks for another.
- A record of a key already held, with an order not greater than the one held, is ignored, and the
  replication is told not to pass it on.
- A member whose replication has brought nothing knows only itself and the peers it holds connections
  to.
- The member sought is the node itself: the answer is its own record.
- A record whose key, or a link of whose chain, becomes revoked is dropped when that happens.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001** `[implemented]` — The system MUST keep no links and replicate no record of its own: serve the members' protocol — accept and dial connections under its name, each a connection of `specs/004-transport`, admitted for the direction `control` — only when the instance turns it on, and hand those connections to the replication the application plugs in, which carries records and revocation lists between members; take from that replication every record and list it brought (FR-016, FR-019); and offer it the node's own record each time it signs one (FR-011).
  - **Standard**: —
  - **Code**: `crates/cygnus-core/src/transport/endpoint.rs`, `crates/cygnus-core/src/members/mod.rs`, `crates/cygnus-core/src/access/mod.rs`
  - **Test**: `crates/cygnus-core/src/transport/tests.rs`
- **FR-002** `[implemented]` — The system MUST name, on every connection of the members' protocol, the protocol and its version — the name the instance gives, `cygnus-members` by default, a slash and the version number —, apart from the application's protocol, so that an application's connection never carries a record and a connection of the members' protocol never carries the application's data; and refuse such a connection with no version in common in the handshake.
  - **Standard**: [RFC-7301] §3.2 (clause not verified)
  - **Code**: `crates/cygnus-core/src/transport/endpoint.rs`, `crates/cygnus-core/src/transport/admit.rs`, `crates/cygnus-core/src/config/mod.rs`
  - **Test**: `crates/cygnus-core/src/transport/tests.rs`, `crates/cygnus-core/src/config/tests.rs`
- **FR-009** `[implemented]` — The system MUST answer a lookup by a key from its table alone, giving the member whose key it is, with no message sent to any node for it; and fail at once, naming the key, when no record holds it.
  - **Standard**: —
  - **Code**: `crates/cygnus-core/src/members/mod.rs`, `crates/cygnus-core/src/members/store.rs`
  - **Test**: `crates/cygnus-core/src/members/tests.rs`, `crates/cygnus-core/src/transport/tests.rs`
- **FR-010** `[implemented]` — The system MUST give the transport the locators and the home relays the table holds for a key, so that a dial by key alone reaches the member at them. What the table holds is a hint: the handshake still proves the key.
  - **Standard**: [LIT-IROH] (clause not verified)
  - **Code**: `crates/cygnus-core/src/transport/endpoint.rs`, `crates/cygnus-core/src/members/mod.rs`
  - **Test**: `crates/cygnus-core/src/transport/tests.rs`, `crates/cygnus-core/src/transport/relayed.rs`
- **FR-011** `[implemented]` — The system MUST put in its record exactly the claims of the table *The record*, and nothing else — no name, no peer, no group but what its chain grants —; sign it with its identity key, as a COSE_Sign1 message of the type `cygnus-record-v1`; give it an order from the ordering interface (FR-020); sign a new one whenever its locators, the home relay it is at or the URL it serves as a relay change, and only then — never to renew one that nothing changed —; and, when the replication brings a record of its own key that is not the one it signed last and whose order is not below its own, move its ordering past that order and sign a new record at once, so that a node that lost its epoch takes its place back in one round.
  - **Standard**: [RFC-8032] §5.1.6 · [RFC-9052] §4.2, §4.4 · [RFC-9596] §2 · [RFC-8949] §4.2.1 (clause not verified)
  - **Code**: `crates/cygnus-core/src/record/mod.rs`, `crates/cygnus-core/src/members/mod.rs`, `crates/cygnus-core/src/transport/endpoint.rs`, `crates/cygnus-core/src/transport/relays.rs`
  - **Test**: `crates/cygnus-core/src/record/tests.rs`, `crates/cygnus-core/src/members/tests.rs`, `crates/cygnus-core/src/transport/relayed.rs`
- **FR-012** `[implemented]` — The system MUST bound what the replication can make the node do, by the limits of the table below: refuse a record or a revocation list over its size, or that does not form a value of its type, before checking any signature on it; and hold no more records than the table's bound (FR-017).
  - **Standard**: [NIST-800-53] SC-5 · [NIST-800-53] SI-10 (clause not verified)
  - **Code**: `crates/cygnus-core/src/record/mod.rs`, `crates/cygnus-core/src/members/mod.rs`, `crates/cygnus-core/src/members/store.rs`, `crates/cygnus-core/src/access/revocation.rs`
  - **Test**: `crates/cygnus-core/src/record/tests.rs`, `crates/cygnus-core/src/members/tests.rs`, `crates/cygnus-core/src/access/tests.rs`
- **FR-013** `[implemented]` — The system MUST offer the application the lookup by key, and the table as a subscription — every member known, with its key, locators and home relays, and the connections of the members' protocol, each with its peer's key —, delivering the whole picture first and then each change when it happens; and show no record's bytes or signature.
  - **Standard**: —
  - **Code**: `crates/cygnus-core/src/members/mod.rs`
  - **Test**: `crates/cygnus-core/src/members/tests.rs`, `crates/cygnus-core/src/transport/tests.rs`
- **FR-014** `[implemented]` — The system MUST report every failure of this domain as a typed error of its module that says the operation — take, offer, judge, look up —, the peer or what was looked up, the cause, and the limit involved.
  - **Standard**: [NIST-800-53] SI-11 (clause not verified)
  - **Code**: `crates/cygnus-core/src/members/mod.rs`, `crates/cygnus-core/src/record/mod.rs`
  - **Test**: `crates/cygnus-core/src/members/tests.rs`, `crates/cygnus-core/src/record/tests.rs`
- **FR-015** `[implemented]` — The system MUST offer the replication the judgement of FR-016 and FR-019 on its own, for a record or a list before the replication keeps it or passes it on, so that no replication need relay what a member would not take; and take records and lists in any order, any number of times, leaving the same table.
  - **Standard**: —
  - **Code**: `crates/cygnus-core/src/members/mod.rs`, `crates/cygnus-core/src/access/mod.rs`, `crates/cygnus-core/src/access/revocation.rs`
  - **Test**: `crates/cygnus-core/src/members/tests.rs`, `crates/cygnus-core/src/access/tests.rs`
- **FR-016** `[implemented]` — The system MUST take a record only when it is for the node's network, its signature verifies strictly under the key it carries, its chain validates to the network's root with that key as its leaf — or is empty, the key the root itself — (`specs/002-chains`), no key or link on that chain is revoked, the access rules allow the key in the direction `control` (`specs/003-membership`) — judged with no path, so that no qualifier of a rule is asked of a record (`specs/003-membership`, FR-011) —, and its order is greater than the one held for that key; ignore any other; and drop a record held when its chain stops validating, or its key or a link of its chain is revoked.
  - **Standard**: [RFC-8032] §5.1.7 · [NIST-800-53] SI-10 (clause not verified)
  - **Code**: `crates/cygnus-core/src/members/mod.rs`, `crates/cygnus-core/src/record/mod.rs`, `crates/cygnus-core/src/admission/mod.rs`, `crates/cygnus-core/src/access/rules.rs`
  - **Test**: `crates/cygnus-core/src/members/tests.rs`
- **FR-017** `[implemented]` — The system MUST hold at most the records of the table's bound per network; refuse a record of a new key above it, telling the application, once per key, the key and the bound; and always let a newer record replace one of a key already held.
  - **Standard**: [NIST-800-53] SC-5 (clause not verified)
  - **Code**: `crates/cygnus-core/src/members/mod.rs`, `crates/cygnus-core/src/members/store.rs`
  - **Test**: `crates/cygnus-core/src/members/tests.rs`
- **FR-018** `[implemented]` — The system MUST end a record only on an event — a newer record of its key replaces it; its chain stops validating, or its key or a link of its chain is revoked, or the access rules stop allowing it (FR-016) —, telling the application of each record dropped; and never for its age, keeping no lifetime and asking no member to renew its record: whether a member is up is not the table's to say.
  - **Standard**: —
  - **Code**: `crates/cygnus-core/src/members/mod.rs`
  - **Test**: `crates/cygnus-core/src/members/tests.rs`, `crates/cygnus-core/src/transport/tests.rs`
- **FR-019** `[implemented]` — The system MUST take the network's revocation lists from the replication as it takes records: hand every list it brings to the revocations (`specs/003-membership`, FR-010); offer the replication each newer list the revocations took, whether from it or from the application; and judge a list for the replication before it is passed on (FR-015).
  - **Standard**: —
  - **Code**: `crates/cygnus-core/src/access/mod.rs`, `crates/cygnus-core/src/access/revocation.rs`
  - **Test**: `crates/cygnus-core/src/access/tests.rs`, `crates/cygnus-core/src/transport/tests.rs`
- **FR-020** `[implemented]` — The system MUST take the order of every record it signs from an ordering interface it declares — one that gives an order greater than every order it gave or was told to pass, and that is told to pass an order —, which the application may implement itself; offer two implementations of it: a timeless one, the default — an epoch the application persists and raises at each start, and a count kept in memory —, and a time-based one — the microseconds since 1970 that a clock the application gives reads, never below a floor fixed in the source and never going back, and a count among equal readings —; and sign nothing, failing with an error, when no greater order exists.
  - **Standard**: —
  - **Code**: `crates/cygnus-core/src/order/mod.rs`, `crates/cygnus-core/src/order/clock.rs`, `crates/cygnus-core/src/members/mod.rs`
  - **Test**: `crates/cygnus-core/src/order/tests.rs`, `crates/cygnus-core/src/members/tests.rs`
- **FR-021** `[implemented]` — The system MUST keep the table in a store it reaches through an interface it declares — keeping, dropping and reading a record by its key, counting the records and going through them —, the store chosen by the application when it is built: one of `cygnus-core`'s own, in memory, by default, or the application's own — `cygnus-vpn`'s a merkv collection held in memory (`specs/014-vpn`); put into the store only a record it judged and took (FR-016), and take out of it every record it drops (FR-018), so that, whatever the store, it holds no record the node would refuse and never more than the bound (FR-017); and, when the node starts, judge again every record the store already holds, as it judges one the replication brings, taking out each one refused and telling the application why.
  - **Standard**: [NIST-800-53] SC-5, SI-10 (clause not verified)
  - **Code**: `crates/cygnus-core/src/members/mod.rs`, `crates/cygnus-core/src/members/store.rs`, `crates/cygnus-core/src/transport/endpoint.rs`
  - **Test**: `crates/cygnus-core/src/members/tests.rs`
- **FR-022** `[implemented]` — The system MUST let the application build a network's table with no endpoint — over its store, for the network of a root key, with the node's credentials, the admission policy and the ordering interface —, judging every record the store holds as FR-021 says, taking and judging records and lists as FR-015, FR-016 and FR-019 say, and signing no record of the node's own while no endpoint uses it; and let an endpoint be bound with that table, whose network must be the one the endpoint asks to be admitted to, its credentials and its policy the table's: the endpoint keeps every record the table holds without judging it again, and signs the node's record once it gives its place (FR-011); refuse the table to a second endpoint while one uses it, and leave it, when that endpoint closes, as the endpoint left it, to be bound again.
  - **Standard**: —
  - **Code**: `crates/cygnus-core/src/members/mod.rs`, `crates/cygnus-core/src/transport/endpoint.rs`, `crates/cygnus-core/src/transport/error.rs`
  - **Test**: `crates/cygnus-core/src/members/tests.rs`, `crates/cygnus-core/src/transport/tests.rs`
- **FR-023** `[implemented]` — The system MUST read and sign, in every later release, a member's record in the bytes of the table *The record* — the type `cygnus-record-v1` — as the stable profile `cygnus-stable-v1` fixes them (`specs/004-transport`, FR-050): the profile's vector record is read as a record of its network, its key, order, locators, relays, relay server and chain, and is judged as one its network takes; a node of the vector's key, signing the same record, writes the same bytes; a change of them MUST come as a new type beside, never in its place.
  - **Standard**: [RFC-9052] §4.2 · [RFC-8949] §4.2.1 · [RFC-8032] §5.1.6 (clause not verified)
  - **Code**: `crates/cygnus-core/src/record/mod.rs`, `crates/cygnus-core/vectors/stable-v1/records.hex`
  - **Test**: `crates/cygnus-core/src/record/tests.rs`

### Limits

The limits of FR-011, FR-012 and FR-017. What the replication hands the node is bound by them,
whatever the configuration says.

| Limit | Value |
|---|---|
| A record or a revocation list handed in by the replication | 64 KiB |
| Records a network's table holds | 4 096 |

### The record

A COSE_Sign1 message, tagged, its protected header exactly `{1: -8, 16: "cygnus-record-v1"}` and its
unprotected header empty; its payload a map of exactly these claims, each written once and every one
known, in CBOR's deterministic form. A record over 64 KiB, or that does not form one, is refused before
its signature is checked.

| Claim | Value | What it holds |
|---|---|---|
| `cy-network` | 32 bytes | the network's root key |
| `cy-key` | 32 bytes | the member's key, which signs the record: its chain's leaf, or the root itself when the chain has no link |
| `cy-order` | two unsigned integers, `[epoch, count]` | the order the ordering interface gave (FR-020); a greater one, compared first by first, replaces a lesser one |
| `cy-locators` | at most 16 byte strings, none twice; left out when none | each an IPv4 address and a port (6 bytes) or an IPv6 address and a port (18 bytes) |
| `cy-relays` | at most 4, none twice; left out when none | the home relays it is at — one on iroh as released (`specs/013-relays`, FR-002) —, each a relay's key (32 bytes), or its URL (text) for a relay checked under the Web PKI |
| `cy-serves` | a URL, text, at most 256 bytes; left out when none | the relay server the member runs, at which it proves the key that signs the record; taken only from a member whose chain grants it the role `relay` (`specs/013-relays`, FR-001) |
| `cy-chain` | bytes | the member's chain to the network's root (`specs/002-chains`): at most 4 links, none for the root itself |
| Signature | 64 bytes | Ed25519, by `cy-key`, over COSE's signature structure of the record |

### Key Entities

- **Members' protocol**: the protocol name under which admitted connections carry the replication.
- **Replication**: what the application plugs in to carry records and revocation lists between members
  — merkv over egregora in `cygnus-vpn` (`specs/014-vpn`).
- **Record**: what a member signs about itself — its locators, its home relay, the relay it serves
  and its chain — under an order that grows.
- **Ordering**: what gives the records a node signs their order — timeless by default, an epoch the
  application persists and a count; by a clock the application gives; or the application's own.
- **Table**: every record a member holds of its network, at most the bound, in its store.
- **Store**: where the table's records live — `cygnus-core`'s own, in memory, by default, or one the
  application plugs in when it is built.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: A record or a revocation list the replication hands in is in the table, or refused, in
  under one millisecond on a small host — save a member's first record, whose chain is checked whole,
  which takes the time of its signature checks and under 0.2 ms more. Accepted as measured by the
  maintainer (2026-12-18): 1.23 ms on a Raspberry Pi 4 for a chain of two links, of which its three
  Ed25519 checks take 1.06 ms; a newer record takes 0.67 ms there.
- **SC-002**: A lookup by key answers from the table in under one millisecond,
  with no message sent.
- **SC-003**: A member dialed by its key alone, whose record the table holds, is connected in under one
  second on loopback.
- **SC-004**: The same records and lists, handed in any order and any number of times, leave the same
  table, in 100% of the tests.
- **SC-005**: Every forged, foreign, revoked or older record in the tests is refused, in 100% of the
  tests.
- **SC-006**: The stable profile's vector record is read and judged by `cygnus-core`, and signed again
  from its fields and key, byte for byte.

## Accepted Deviations

None.

## Assumptions

- Every member of a network learns every other member's locators, home relays and the relays it serves,
  and the roles and groups its chain grants: that is the price of a lookup with no round trip. A node
  that must not be seen by the others belongs in a network of its own.
- Records reach a member only through the replication the application plugs in; members its
  replication does not join up hold tables that do not know each other.
- Each connection of the members' protocol is admitted as every connection is (`specs/004-transport`),
  so a replication that carries records only over them reaches only the members of the networks a
  node is admitted to, and only those the rules allow for `control`. A replication that opened
  connections of its own would go around admission; `cygnus-vpn`'s does not (`specs/014-vpn`).
- A network holds at most the table's bound of members; a larger one is several networks.
- The application persists the epoch of the timeless ordering and raises it at each start. One that
  does not makes its node sign, at its start, below the record its network holds; that record comes
  back through the replication, and the node signs past it (FR-011): one round, never a refusal it
  cannot get out of.

## Related Documentation

- [`docs/lookup.md`](../../docs/lookup.md) — the table, its store, the replication that feeds it, and how a node finds a member by its key
