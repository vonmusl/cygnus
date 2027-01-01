# Specification: Relays

**Domain**: `013-relays`

## Purpose and Scope

Where no direct path opens between two members — both behind NAT, or UDP refused on the way — their
connection goes through a relay, and the search for a direct path is coordinated over it. A relay is
the network owner's own: a role a member with a public address takes, running `cygnus-relay`, the
relay daemon, declared by the owner in the configuration. A relay of anyone else is used only when the
configuration names it, and the public relays of the transport's operator are never a default. Each
node keeps two lists: its **home relays**, the candidates among which the transport keeps it connected
at one — the nearest by the transport's own measure —, where it can be found and which its record
announces; and its **dial relays**, through which it accepts to reach others; it reaches a peer at the
home relay the peer announces. Several home relays held at once are not possible on iroh as released,
which holds an endpoint at one; cygnus's own implementation of iroh's protocol makes them possible, at
the application's choice, when it replaces iroh (constitution, Principle XV). A cygnus relay
judges, by rules over the chains its clients present, who may stay connected at it and which pairs it
carries; and it carries only the two ends' cipher, untouched.

The domain spans two crates (constitution, Principle I). What a peer does — FR-001 to FR-003, FR-011 to
FR-013, FR-017 to FR-025 — is `cygnus-core`'s, with what a peer and a relay share: keys, chains and their roles, the
rules and the revocations, the TLS toward a relay. The relay server — FR-006 to FR-010 and FR-016 — is
`cygnus-relay`'s alone: the relay daemon a network's owner runs, an application of its own over
`cygnus-core`, egregora and merkv, speaking of keys alone, never of addresses, and configured by its
owner, so that one relay serves `cygnus-vpn` and any other application on the three blocks; no line of
it lives in `cygnus-core`. FR-014 holds in both, each crate's errors in its own modules.

On the wire, every relay is iroh's (constitution, Principle VIII; FR-015). A peer of any application
on `cygnus-core` speaks iroh's relay protocol, unchanged, to a cygnus relay and to a stock one alike,
and takes a stock iroh relay as a hop when its configuration names one. `cygnus-relay` is iroh's stock
relay underneath, with an application layer above it: `cygnus-core`'s access control, egregora's
spreading, merkv's stores — the members' table among them. What it adds, it adds above the relay
protocol, never in it.

**Introductions.** A member of a network no relay serves — a local network's — is reached from outside
through an **introducer**: a member of two networks, the outer one and the member's. An asker admitted
at the introducer asks it for the keys of the members of its other network, then for an introduction
to one of them at a relay: the introducer tells that member whom to expect and at which relay; the
member goes to that relay, if its own configuration lists it; the introducer tells the asker the
member's network, and the asker dials it there. The connection is theirs, end to end: it starts through
the relay, the transport opens a direct path when it can (FR-003), and the introducer carries nothing
of it. The member stays at the relay only while the introduction holds, and admits through a relay,
and from outside its network, only the keys introduced to it. It is always the asker that starts, on
demand.

**In scope**: a peer's use of relays, in `cygnus-core` — the relays it may use, its home and dial
relays, the first packets of a connection, the declared relays replaced while the endpoint runs, the report of how the
node reaches each home candidate, an endpoint that only measures them, the introductions —; the relay server, in `cygnus-relay` — the chains its clients present, its rules, its limits
per key, judging again when they change, its own configuration; stock relays, which check no chain;
what a relay learns.

**Out of scope**: the TLS spoken to a relay (`specs/004-transport`, FR-034); the record that carries a
member's home relay and the relay it serves (`specs/007-lookup`); the selectors and the revocations
relay rules use (`specs/003-membership`); the files an application names its relays in (`specs/014-vpn`, for
the VPN); carrying traffic through more than one relay, which cygnus does not do; a member carrying
others' traffic — an introducer introduces, and carries nothing (constitution, Principle I).

## Normative References

| ID | What it governs in this domain |
|---|---|
| `LIT-IROH` | The relay protocol, and the search for a direct path coordinated over it |
| `RFC-9308` | The networks that refuse UDP, which a relay answers |
| `RFC-8446` | The relay's own TLS, where it carries packets over TCP |
| `NIST-800-53` | Bounds per client, access control, error handling |

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Two members behind NAT connect through their network's own relay (Priority: P1)

The network's owner runs the relay server on a member with a public address and declares it. Two
members behind NAT, each with that relay as home and dial relay, connect to each other through it, and
move to a direct path when one opens.

**Why this priority**: without a relay, two nodes behind NAT may never reach each other.

**Independent Test**: in containers, put two members behind separate NAT and a third, public, running
the relay; dial one member from the other by key; the connection opens through the relay at once, and
moves to a direct path when the NATs allow one.

**Acceptance Scenarios**:

1. **Given** two members whose home and dial relays include the network's relay, **When** one dials
   the other, **Then** the connection opens through the relay
2. **Given** a connection through a relay, **When** a direct path opens, **Then** the connection moves
   to it, and the application is told

---

### User Story 2 - The first packet does not wait (Priority: P1)

A member dials a peer whose direct path is not known. Its first packets go through the relay at once,
while the search for a direct path runs beside them.

**Why this priority**: a connection that waits for hole punching costs every application its patience.

**Independent Test**: dial a peer that can only be reached through the relay; see the first packet
arrive within one round trip through the relay, not after the search for a direct path ends.

**Acceptance Scenarios**:

1. **Given** a peer reachable through a relay, **When** it is dialed, **Then** the connection opens
   through the relay without waiting for a direct path

---

### User Story 3 - A relay serves only whom its rules name (Priority: P1)

The owner's relay allows members of the owner's root to stay connected at it and carries pairs of
them, and nobody else. A stranger with a chain to another root is refused; a revoked member is cut at
once.

**Why this priority**: a relay that serves anyone carries anyone's traffic on its owner's bandwidth.

**Independent Test**: run a relay that allows one root; register a member of it and a stranger; see the
member kept and the stranger refused; revoke the member and see its relayed connection cut.

**Acceptance Scenarios**:

1. **Given** a relay with rules that allow one root, **When** a client of another root registers,
   **Then** it is refused
2. **Given** two clients under different declared roots, **When** one asks the relay to carry packets
   to the other, **Then** the relay refuses, unless a rule names that pair
3. **Given** a relay with no rule, **When** any client registers, **Then** it is refused

---

### User Story 4 - A member waits at one relay, and moves when it is lost (Priority: P2)

A member declares two home relays. The transport keeps it connected at one of them; when that relay
stops, the member moves to the other, signs a new record naming it, and its peers reach it there.

**Why this priority**: a member found at a relay that is gone cannot be reached until it moves.

**Independent Test**: run two relays; bind a member with both as home relays; see its record name the
one it is at; stop that relay; see the member move to the other, its record name it, and a peer that
dials it by key reach it there.

**Acceptance Scenarios**:

1. **Given** a member with two home relays, **When** it binds, **Then** it is connected at one of them,
   and its record names that one
2. **Given** the relay a member is at stops, **When** the transport finds it gone, **Then** the member
   moves to its other home relay, signs a new record naming it, and a peer dialing it by key reaches it
   there

---

### User Story 5 - The owner changes the relays while the node runs (Priority: P2)

The network's relays change while its members run: a relay added, one withdrawn. The application hands
the node the relays it now declares; the node leaves the one withdrawn, goes home to one still
declared, and signs its record anew, with no connection to a peer closed and no new endpoint bound.

**Why this priority**: binding the endpoint again drops every connection the node holds, each time the
list changes.

**Independent Test**: bind a member at home at one relay, with a connection open to a peer; give it a
list that names only another relay; see it go home there, its record name it, and the connection to
the peer stay open.

**Acceptance Scenarios**:

1. **Given** a member at home at a relay, **When** the application replaces its declared relays with
   another, **Then** it goes home at the other, its record names it, and its connections stay open
2. **Given** a list with an entry that is not valid, or a relay another endpoint of the key holds,
   **When** the application gives it, **Then** it is refused whole, saying which relay and why, and the
   relays in use stay as they were

---

### User Story 6 - The application sees how far each relay is (Priority: P2)

An application chooses which of its nodes stand for a group of them by their reach to the network's
relays: how many they reach, and how fast. Each node reports, for each of its home candidates, whether
it reached it and in what round trip, over UDP or over HTTPS alone — soon after it binds, and each time
the transport measures again. A node that binds only to measure names no relay in its record.

**Why this priority**: a choice among nodes by their reach needs the measure the transport already
makes.

**Independent Test**: bind a node with two home candidates, one of which is down, set to only measure;
see its first report, within seconds of the bind, give the round trip to the one that runs and say the
other is unreached; see its record name no relay.

**Acceptance Scenarios**:

1. **Given** a node with two home candidates, **When** it binds, **Then** its first report gives each
   one's reach within seconds
2. **Given** a home candidate that is down, **When** the report is made, **Then** it is reported
   unreached
3. **Given** a node bound to only measure, **When** it reports, **Then** its record names no relay
   (AD-02)

---

### User Story 7 - A member outside reaches one inside, through an introduction (Priority: P1)

An operator outside must reach one machine of a local network that no relay serves. A member of both
networks, the introducer, knows its network's members. The operator's node asks it which members it
can introduce, picks one and is introduced: that member goes to the relay the operator named — one its
own configuration lists — for this connection only; the operator dials it there, the two open their
connection end to end and, when they can, directly; when it ends, the member leaves the relay.

**Why this priority**: it is the only way in from outside with no member carrying another's traffic,
and the member is exposed only while, and only to whom, its introducer introduced.

**Independent Test**: a relay; an asker on network A; an introducer on A and B; a member of B that lists
the relay. The asker lists the introducer's members, asks for an introduction, dials; see the
connection open, the member at the relay and its record naming it meanwhile, a key not introduced
refused through the relay, and the member at no relay once the connection ends.

**Acceptance Scenarios**:

1. **Given** an asker a rule `introduce` allows at an introducer, **When** it asks for the members,
   **Then** it gets the keys of the members of the introducer's other network, and nothing else
2. **Given** a member whose configuration lists the relay the asker names, **When** the asker asks for
   an introduction to it, **Then** the member goes to that relay, the introducer answers with the
   member's network, and the asker's dial there opens a connection end to end
3. **Given** a member at a relay for an introduction, **When** a key not introduced to it dials it
   through the relay, **Then** it is refused, the connection closed with the code *not introduced*
4. **Given** an introduction, **When** its connection ends, or no dial comes within the wait, **Then**
   the member leaves the relay and its record names none
5. **Given** a relay the member's configuration does not list, **When** an introduction names it,
   **Then** the member refuses it and the asker is told why
6. **Given** an asker no rule `introduce` allows, **When** it dials the introducer on the introduction
   protocol, **Then** it is refused, and no member hears of it
7. **Given** an introduced connection open, **When** the member's policy revokes its introducer,
   **Then** the connection closes with the code *not introduced*, and the member leaves the relay

### Edge Cases

- An introducer lists and introduces only the members of its other network, never those of the
  network the asker reached it on.
- Two introductions to one member that name two relays: the second is refused while the first holds;
  a member is at one relay at a time.
- The introduced key dials again while its introduction holds: each connection is admitted, and the
  introduction holds until the last one ends.
- A revocation of the asker at the member closes its connection at once, as any revocation does; the
  introduction ends with it. A revocation of the introducer ends every introduction it made.
- The transport keeps the relay as its backup path for as long as an introduction holds, even once the
  connection has gone direct: a direct path lost falls back to it, and only introduced keys come in
  through it.
- What comes through a relay, or from outside the network, is refused on a member that takes
  introductions even when it holds none, so a relay left but still open for a while (AD-01) lets no one
  in.
- The introducer answers and the member is at the relay, but no dial comes: the member leaves the relay
  when the wait runs out.
- A member of its own network still reaches a member that is at a relay for an introduction directly,
  as before; only what comes through a relay, or from outside its network, must be introduced.
- A list of relays refused when it is given leaves the relays in use untouched.
- A relay no longer declared is dialed through no more, and refused at its next handshake; a connection
  that goes through it moves to another path or ends, as AD-01 says.
- A home candidate that answers over HTTPS alone is reported as reached over HTTPS alone: the network
  between them refuses UDP.
- A peer whose home relay is not among the node's dial relays cannot be reached through a relay; a dial
  by key with no locator that answers fails, naming the peer's home relay and the node's dial relays.
- A relay that the rules no longer allow is left at once, and the connections through it move to
  another relay or a direct path, or end.
- A stock relay checks no chain and applies none of a cygnus relay's rules: whoever reaches it can use it,
  as its own operator allows.
- A cygnus relay and a stock one speak the same relay protocol: a peer reaches either the same way,
  and a stock iroh endpoint reaches a cygnus relay too, refused only by its rules.
- Two endpoints with the same key never register at the same relay.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001** `[implemented]` — The system MUST use as a relay only one the configuration declares — by its URL and the Ed25519 key it proves, or by its URL alone for a relay checked under the Web PKI — or one the network announces: a member whose chain grants it the role `relay` (`specs/002-chains`), at the URL its record says it serves (`specs/007-lookup`), proving the key that signed that record, taken only when an access rule of the direction `relay` allows it (`specs/003-membership`); and use no relay at all by default — never the public relays of the transport's operator, nor any other the configuration does not name (AD-01).
  - **Standard**: [LIT-IROH] (clause not verified)
  - **Code**: `crates/cygnus-core/src/relay/known.rs`, `crates/cygnus-core/src/transport/relays.rs`, `crates/cygnus-core/src/tls/relay.rs`, `crates/cygnus-core/src/transport/endpoint.rs`
  - **Test**: `crates/cygnus-core/src/relay/tests.rs`, `crates/cygnus-core/src/tls/tests.rs`, `crates/cygnus-core/src/transport/relayed.rs`, `crates/cygnus-core/tests/silence.rs`
- **FR-002** `[implemented]` — The system MUST keep two lists of relays: its home relays — at most four: those its configuration declares, then those its network announces (FR-001), in the order of their keys —, the candidates among which the transport keeps it connected at one, the nearest by the transport's own measure, moving to another when that one is lost, and at which it can be reached; its record announces the one it is at (`specs/007-lookup`), and is signed anew when it moves; and its dial relays, through which it may reach others — those its configuration declares, its home relays when it declares none, and those its network announces —; and reach a peer through a relay only when that relay is a home relay the peer's record announces and among its own dial relays.
  - **Standard**: —
  - **Code**: `crates/cygnus-core/src/relay/known.rs`, `crates/cygnus-core/src/transport/relays.rs`, `crates/cygnus-core/src/transport/endpoint.rs`
  - **Test**: `crates/cygnus-core/src/relay/tests.rs`, `crates/cygnus-core/src/transport/relayed.rs`
- **FR-003** `[implemented]` — The system MUST open a connection to a peer whose direct path is not known through a relay at once, searching for a direct path at the same time, coordinated over the relay; move the connection to the direct path when it opens; and carry its packets, where the network refuses UDP, inside the relay's own TLS over TCP — the one exception to one cipher on traffic, which adds no secrecy and takes none away.
  - **Standard**: [LIT-IROH] · [RFC-9308] (clause not verified)
  - **Code**: `crates/cygnus-core/src/transport/endpoint.rs`
  - **Test**: `crates/cygnus-core/src/transport/relayed.rs`, `crates/cygnus-core/tests/simulated.rs`
- **FR-006** `[pending]` — The system MUST run, when the configuration asks, a relay server on the node, which proves the node's key to its clients, and carries between two clients only what they send each other, untouched — never reading, checking or encrypting it again.
  - **Standard**: [LIT-IROH] (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-007** `[pending]` — The system MUST take, for every client that registers at its relay server, its chain — from the network's members' table, or from the client over the members' protocol, never in the relay protocol, which stays iroh's (FR-015) —, checked as admission checks one (`specs/004-transport`, FR-004), and keep the client only when a rule `register` allows it and no key or link on its path is revoked; refusing it otherwise, and refusing every client when it has no such rule.
  - **Standard**: [NIST-800-53] AC-3 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-008** `[pending]` — The system MUST carry packets between two registered clients only when a rule `forward` allows the pair, judged as one, in both directions; a rule that allows the members of a set of declared roots among themselves allows two clients whose chains reach the same one of those roots, never two of different roots, and never a root the set does not name.
  - **Standard**: [NIST-800-53] AC-4 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-009** `[pending]` — The system MUST keep the judgement of a pair while neither its rules nor the revocations change, and, on every change of either, judge again at once every client and pair its relay server holds, cutting those no longer allowed.
  - **Standard**: [NIST-800-53] AC-2 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-010** `[pending]` — The system MUST bound, at its relay server, each client key's bandwidth, with a burst, and the new pairs it opens per minute, at the values the configuration gives; and cap the clients and the pairs the server holds at once, as the table *Limits* says.
  - **Standard**: [NIST-800-53] SC-5 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-011** `[implemented]` — The system MUST speak to a stock relay — one that checks no chain — with the peers' key exchanges and suites and its certificate checked under the Web PKI (`specs/004-transport`, FR-034), and mark it, in what it shows the application, as a relay that applies none of the rules of FR-007 to FR-010.
  - **Standard**: [RFC-8446] §4.4.2 (clause not verified)
  - **Code**: `crates/cygnus-core/src/relay/mod.rs`, `crates/cygnus-core/src/tls/relay.rs`, `crates/cygnus-core/src/transport/endpoint.rs`
  - **Test**: `crates/cygnus-core/src/tls/tests.rs`, `crates/cygnus-core/src/transport/relayed.rs`
- **FR-012** `[implemented]` — The system MUST keep each network's relays apart: an endpoint is found only at the home relays of the network it is in, its record announces no relay of another network, and two endpoints with the same key never register at the same relay.
  - **Standard**: —
  - **Code**: `crates/cygnus-core/src/relay/registry.rs`, `crates/cygnus-core/src/transport/relays.rs`, `crates/cygnus-core/src/members/mod.rs`
  - **Test**: `crates/cygnus-core/src/relay/tests.rs`, `crates/cygnus-core/src/transport/relayed.rs`
- **FR-013** `[implemented]` — The system MUST publish, for every connection, whether its path is direct or goes through a relay, and which, when that changes.
  - **Standard**: —
  - **Code**: `crates/cygnus-core/src/transport/mod.rs`
  - **Test**: `crates/cygnus-core/src/transport/relayed.rs`
- **FR-014** `[implemented]` — The system MUST report every failure of this domain as a typed error of its module that says the operation — register, choose, carry, judge —, the relay or the client, the cause, and the limit involved.
  - **Standard**: [NIST-800-53] SI-11 (clause not verified)
  - **Code**: `crates/cygnus-core/src/relay/mod.rs`, `crates/cygnus-core/src/transport/relays.rs`, `crates/cygnus-core/src/tls/relay.rs`
  - **Test**: `crates/cygnus-core/src/relay/tests.rs`, `crates/cygnus-core/src/tls/tests.rs`, `crates/cygnus-core/src/transport/relayed.rs`
- **FR-015** `[pending]` — The system MUST speak iroh's relay protocol as released, unchanged, to every relay and as every relay: a peer of any application on `cygnus-core` uses a stock iroh relay the configuration names as a hop, transparently, with nothing of its own protocol lost but the relay's rules (FR-011); and `cygnus-relay` is iroh's stock relay underneath, with `cygnus-core`'s access control, egregora's spreading and merkv's stores — the members' table among them — above it, so that a stock iroh endpoint speaks to it as to any iroh relay.
  - **Standard**: [LIT-IROH] (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-016** `[pending]` — The system MUST read the relay server's configuration from files of its own, apart from any application's — its identity and the chain it presents, where it listens, the networks it serves by their roots, its rules `register` and `forward` (FR-007, FR-008) and its limits per key (FR-010), in the words of the table *The relay server's configuration* —; refuse one with any error before it serves, naming the file, the line and why; and take one changed while it runs as a change of rules, as FR-009 says.
  - **Standard**: [NIST-800-53] CM-6 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-017** `[implemented]` — The system MUST let the application replace, while the endpoint runs, the relays its configuration declares — its home relays and its dial relays together, whole —: take the new ones only when they are valid as a configuration's are, the endpoint's backend can check each of them, and no other endpoint of the node's key holds one (FR-012), and otherwise refuse them whole, with an error that names the relay and why, and nothing changed; then leave every relay it declared and declares no more, as a relay its network stops announcing is left (AD-01), take every new one, and sign the node's record anew where it names a relay left or where its home relay moves (`specs/007-lookup`, FR-011), closing no connection to a peer.
  - **Standard**: —
  - **Code**: `crates/cygnus-core/src/transport/endpoint.rs`, `crates/cygnus-core/src/transport/relays.rs`, `crates/cygnus-core/src/relay/known.rs`
  - **Test**: `crates/cygnus-core/src/transport/relayed.rs`, `crates/cygnus-core/src/transport/tests.rs`, `crates/cygnus-core/src/relay/tests.rs`
- **FR-018** `[implemented]` — The system MUST offer the application, as a subscription — the latest report first, then each new one as the transport makes it —, how the node reaches each of its home candidates: the round trip of the transport's probes to it over UDP on IPv4, over UDP on IPv6 and over HTTPS, each absent when that probe got no answer, so that a candidate no probe reached is reported unreached and one reached over HTTPS alone is told apart; the first report made as the endpoint binds, each later one when the transport measures again, and no relay probed but the home candidates (FR-001).
  - **Standard**: [LIT-IROH] (clause not verified)
  - **Code**: `crates/cygnus-core/src/relay/mod.rs`, `crates/cygnus-core/src/transport/relays.rs`, `crates/cygnus-core/src/transport/mod.rs`, `crates/cygnus-core/src/transport/endpoint.rs`
  - **Test**: `crates/cygnus-core/src/transport/relayed.rs`, `crates/cygnus-core/src/relay/tests.rs`
- **FR-019** `[implemented]` — The system MUST let the application bind an endpoint that only measures its home candidates: its record names none of them, so that no member looks for it at a relay, and it reports them as FR-018 says; the transport as released keeps it connected at the nearest nonetheless, as it keeps any endpoint (AD-02).
  - **Standard**: [LIT-IROH] (clause not verified)
  - **Code**: `crates/cygnus-core/src/relay/mod.rs`, `crates/cygnus-core/src/relay/known.rs`, `crates/cygnus-core/src/transport/endpoint.rs`, `crates/cygnus-core/src/config/toml.rs`
  - **Test**: `crates/cygnus-core/src/transport/relayed.rs`, `crates/cygnus-core/src/relay/tests.rs`, `crates/cygnus-core/src/config/tests.rs`
- **FR-020** `[implemented]` — The system MUST speak, on an endpoint whose configuration turns introductions on (`specs/005-configuration`, FR-007), the introduction protocol — under the ALPN its configured name followed by `/1`, `cygnus-introduce/1` by default, beside the application's, each request a stream of its own that the asking end opens, one message each way, framed as a stream's messages are (`specs/004-transport`, FR-050), in the bytes of the table *The introduction protocol* —; refuse a message that is none of them or passes its bound; and answer a request the endpoint does not serve with a refusal that says so.
  - **Standard**: [RFC-7301] §3.1
  - **Code**: `crates/cygnus-core/src/introduce/mod.rs`, `crates/cygnus-core/src/transport/introductions.rs`, `crates/cygnus-core/src/transport/endpoint.rs`, `crates/cygnus-core/src/transport/admit.rs`
  - **Test**: `crates/cygnus-core/src/introduce/tests.rs`, `crates/cygnus-core/src/transport/introduced.rs`
- **FR-021** `[implemented]` — The system MUST let the application make a node an introducer between two of its endpoints — the outer and the inner — and then answer, on the outer, an asker admitted there on the introduction protocol (`specs/003-membership`, FR-018): asked for the members, with the keys of the inner endpoint's members' table, its own left out, and nothing more; asked for an introduction to one of them at a relay, by dialing that member on the inner endpoint over the introduction protocol, telling it the asker's key and the relay, and, once the member answers that it is there, telling the asker the inner network's root; refusing, with the refusal's reason, a key its inner table does not hold, a member that refuses — passing on its reason — or does not answer within the wait, and an introduction past its ceiling; and carrying nothing of what the asker and the member then say to each other.
  - **Standard**: —
  - **Code**: `crates/cygnus-core/src/transport/introductions.rs`, `crates/cygnus-core/src/transport/endpoint.rs`, `crates/cygnus-core/src/members/mod.rs`
  - **Test**: `crates/cygnus-core/src/transport/introduced.rs`
- **FR-022** `[implemented]` — The system MUST let a member take an introduction only from a peer admitted on the introduction protocol, only at a relay its configuration lists for introductions, and only while it holds fewer than its ceiling: go home at that relay — the only one it is at, its record naming it (`specs/007-lookup`, FR-011) —, answer its introducer once it is home there, and hold the introduction until every connection of the introduced key it admitted under it has ended, until no such connection came within the wait, or until its policy revokes the introducer — which ends every introduction that introducer made and closes every connection they let in, with the code *not introduced*; then, holding none, leave the relay as a relay no longer declared is left (AD-01); and refuse an introduction at another relay than the one its held introductions are at, one at a relay another endpoint of its key holds (FR-012), and one at a relay it does not reach within the wait.
  - **Standard**: [LIT-IROH] (clause not verified)
  - **Code**: `crates/cygnus-core/src/transport/introductions.rs`, `crates/cygnus-core/src/transport/relays.rs`, `crates/cygnus-core/src/relay/known.rs`, `crates/cygnus-core/src/transport/endpoint.rs`
  - **Test**: `crates/cygnus-core/src/transport/introduced.rs`, `crates/cygnus-core/src/relay/tests.rs`
- **FR-023** `[implemented]` — The system MUST, on a member that takes introductions, admit a connection that comes through a relay, or from a peer whose chain does not end at its network's root, only when the peer's key is one introduced to it and that introduction holds; refuse any other before its policy reads it, closing the connection with the code *not introduced* (`specs/004-transport`, FR-050); and tell its policy which introducer introduced each peer it admits so (`specs/003-membership`, FR-020).
  - **Standard**: [NIST-800-53] AC-3 (clause not verified)
  - **Code**: `crates/cygnus-core/src/transport/introductions.rs`, `crates/cygnus-core/src/transport/admit.rs`, `crates/cygnus-core/src/transport/error.rs`, `crates/cygnus-core/src/admission/mod.rs`
  - **Test**: `crates/cygnus-core/src/transport/introduced.rs`, `crates/cygnus-core/src/transport/tests.rs`
- **FR-024** `[implemented]` — The system MUST let the application, on an endpoint that speaks the introduction protocol, ask an introducer for its members, and for an introduction to one of them at a relay the node declares, and then dial that member at that relay as a member of the network the introducer named (`specs/004-transport`, FR-052): the connection starts through the relay, and the transport opens a direct path when it can (FR-003); an introduction at a relay the node does not declare is refused before anything is asked.
  - **Standard**: [LIT-IROH] (clause not verified)
  - **Code**: `crates/cygnus-core/src/transport/introductions.rs`, `crates/cygnus-core/src/transport/endpoint.rs`, `crates/cygnus-core/src/transport/mod.rs`
  - **Test**: `crates/cygnus-core/src/transport/introduced.rs`
- **FR-025** `[implemented]` — The system MUST take, in every later release, the introduction protocol's bytes — its ALPN, the messages of the table *The introduction protocol*, the close code *not introduced* — as part of the stable profile `cygnus-stable-v1` (constitution, Principle IX), with vectors in `cygnus-core`'s package that every release reads and writes back unchanged.
  - **Standard**: —
  - **Code**: `crates/cygnus-core/src/introduce/mod.rs`, `crates/cygnus-core/src/transport/error.rs`, `crates/cygnus-core/src/vectors.rs`, `crates/cygnus-core/vectors/stable-v1/introduce.hex`
  - **Test**: `crates/cygnus-core/src/introduce/tests.rs`, `crates/cygnus-core/src/transport/tests.rs`, `crates/cygnus-core/src/vectors.rs`

### Limits

| Limit | Value |
|---|---|
| Home relays a node takes, declared or announced | 4, connected at one at a time |
| Dial relays a node declares | 16 |
| A relay's URL | 256 bytes |
| Clients a relay server holds at once | 4 096 |
| Pairs a relay server carries at once | 16 384 |
| Introductions an introducer makes at once | 16 |
| Introductions a member holds at once, all at one relay | 16 by default, 1 to 64 |
| Relays a member lists for introductions | 4 |
| The wait for an introduction's answer, and for its dial | 30 seconds by default, 1 second to 5 minutes |
| Keys in a list of members | 4 096 |

### The introduction protocol

ALPN `cygnus-introduce/1` by default: the protocol's configured name, then `/1`. Each request is a
bidirectional stream the asking end opens: its tag byte `0`, then one message, framed as a stream's
messages are — its length in four bytes, big-endian, then its bytes (`specs/004-transport`, FR-050) —;
the answer is one message back, and each end then finishes its half.

| Message | From | Bytes |
|---|---|---|
| Members? | asker → introducer | `01` |
| Members | introducer → asker | `02` ‖ the count, two bytes, big-endian ‖ each key, 32 bytes, in ascending order |
| Introduce | asker → introducer | `03` ‖ the member's key, 32 bytes ‖ the relay's URL: its length, two bytes, big-endian, at most 256, then its UTF-8 |
| Introduced | introducer → asker | `04` ‖ the member's network's root key, 32 bytes |
| Expect | introducer → member | `05` ‖ the asker's key, 32 bytes ‖ the relay's URL, as in Introduce |
| There | member → introducer | `06` |
| Refused | any end that answers | `07` ‖ why, one byte: `1` not served here, `2` no such member, `3` the member did not answer, `4` a relay not listed, `5` at the ceiling, `6` at another relay, `7` garbled or unexpected, `8` the relay is held by another endpoint of the member's key, `9` the relay not reached within the wait |

The code a member closes a connection with when it did not introduce its key (FR-023), *not
introduced*, is cygnus's own code 8: 2^32 + 8 (`specs/004-transport`, FR-050).

### The relay server's configuration

What `cygnus-relay`'s own files hold (FR-016); its grammar comes with `cygnus-relay`. The selectors and
sets are those of `specs/003-membership`.

| Words | What they give |
|---|---|
| `identity <path>`, `chain <path>` | The key the relay server proves and the chain it presents |
| `listen <address:port>` | Where it serves |
| `network <root>` | A network it serves, by its root key; one or more |
| `allow register from <sel>` | Who may stay connected at it (FR-007) |
| `allow forward from <sel> to <sel>`, `allow forward between same-root in <set>` | Which pairs it carries (FR-008) |
| `limit per-key bandwidth <rate> [burst <size>]`, `limit per-key new-pairs <count>/<unit>` | Its limits per client key (FR-010) |

### Key Entities

- **Relay**: a server two nodes reach each other through, by its URL and the key it proves, or the Web
  PKI for a stock one.
- **Home relays**: the relays a node may be found at; it stays connected at one, which its record
  announces.
- **Dial relays**: the relays a node accepts to reach others through.
- **Relay server**: `cygnus-relay` run on a member — iroh's stock relay, with the network's access
  control above it —, with its own configuration, rules and limits.
- **Relay report**: how a node reaches each of its home candidates — the round trip over UDP on IPv4,
  over UDP on IPv6 and over HTTPS, or none.
- **Pair**: two clients a relay server carries packets between, judged as one.
- **Introducer**: a member of two networks that lists the members of one to an asker of the other, and
  introduces it to one of them; it carries nothing of their connection.
- **Introduction**: an introducer's word to a member that a key will dial it at a relay; the member is
  at that relay, and admits that key through it, while the introduction holds.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: Two members behind separate NAT in containers connect through their network's relay in
  under one second, and the first packet arrives within one round trip through it.
- **SC-002**: A client refused by the relay's rules, or revoked, is refused or cut in under one second,
  in 100% of the tests.
- **SC-003**: A member with two home relays whose relay stops moves to the other, and a peer dialing it
  by key reaches it there, in 100% of the tests.
- **SC-004**: A node with no relay declared sends no packet to any relay.
- **SC-005**: A peer whose backend speaks a key exchange and a cipher suite of the stock relay's — the
  tests' backend does — reaches its peers through a stock iroh relay as released,
  and a stock iroh endpoint registers at a `cygnus-relay` its rules allow, with no change on either
  side, in 100% of the tests.
- **SC-006**: A node bound with two home candidates, one of them down, reports the round trip to the
  one that runs and the other unreached within 10 seconds of its bind, in 100% of the tests.
- **SC-007**: A node at home at one relay, given a list that names only another, is at home at the
  other and its record names it within 10 seconds, every connection to a peer still open, in 100% of
  the tests.
- **SC-008**: An asker of one network reaches a member of an introducer's other network through an
  introduction — listed, introduced, dialed at a relay — in under 5 seconds on loopback; a key not
  introduced is refused through the relay; and the member's home is no relay, and its record names
  none, within 10 seconds after the connection ends, or after the wait with no dial; in 100% of the
  tests.

## Accepted Deviations

### AD-01 — A withdrawn home relay, as the transport as released holds it

- **Standard**: [LIT-IROH] (clause not verified)
- **What the standard asks**: nothing of a relay the node stops using; FR-001 asks that the node use no relay its configuration does not declare and no rule allows
- **What the system does**: when a relay is withdrawn — its record dropped or revoked, or no `relay` rule allowing it any more —, the node names it in its record no more, signing the record anew at once, dials through it no more, and refuses it at its next handshake; and when it was the node's home relay and no other home candidate remains, the transport as released gives it up as its home relay at once, but keeps its connection to it open until a minute has passed with nothing sent through it — so for a minute at least, and for as long as a connection of the node still sends through that relay —, for its interface cannot close one relay connection (FR-001, FR-002)
- **Concept**: the transport as everyone gets it from the public registry, which chooses its home relay among the candidates it is given, gives it up when it leaves them, and ends a connection to a relay that is not its home once a minute passes with nothing sent through it
- **Reason**: the maintainer chose to accept it while cygnus runs on the stock transport (2026-12-18, feature 022): rebinding the endpoint to drop the connection would drop every connection the node holds
- **Goal**: a relay the owner withdraws carries nothing new for the node
- **How it reaches the goal**: no peer learns the withdrawn relay from the node's record any more, the node opens no connection through it and refuses it at its next handshake; while another home candidate remains, the transport moves to it at once
- **Safeguard**: what the relay can still carry is QUIC between peers, end to end encrypted, each connection admitted by the node under its rules, so the relay sees no content, only the metadata any relay sees (*Assumptions*); the connection ends a minute after the last datagram the node sends through it, which cygnus's tests show on every run (`transport/relayed.rs`, the announced relay that is left), when it breaks, or when another candidate is taken; the deviation ends with cygnus's own implementation of the transport's protocol, which can close one relay connection (constitution, Principle XV)

### AD-02 — An endpoint that only measures, as the transport as released holds it

- **Standard**: [LIT-IROH] (clause not verified)
- **What the standard asks**: nothing of an endpoint that only measures; FR-019 asks that it connect to no relay as its home
- **What the system does**: an endpoint bound to only measure names no relay in its record and reports its home candidates (FR-018); the transport as released still keeps it connected at the nearest candidate its report finds, as it keeps any endpoint, so that relay sees the node's key come and go
- **Concept**: the transport as everyone gets it from the public registry, which takes as its home the relay its report finds nearest, with no setting that keeps it from taking one
- **Reason**: the maintainer chose to write an application's ask as the goal of cygnus's own implementation of the transport's protocol, and to accept the transport as released until then (the maintainer, 2027-01-01)
- **Goal**: an endpoint that probes its home candidates, reports them, and connects to none as its home
- **How it reaches the goal**: not yet; its record names no relay, so no member looks for it at one and no peer reaches it through one
- **Safeguard**: the relay learns only that the node's key connected, what it learns of any member at home there (*Assumptions*); the migration path is cygnus's own client, which probes its home candidates without taking one

## Assumptions

- A relay learns who talks to whom through it, when, how much, and from which IP addresses; it never
  learns what they say. The owner places relays, and chooses whom they serve, knowing that.
- Where a relay stands decides the latency of what it carries: the owner runs at least one near the
  network's members.
- A node behind NAT with no relay reaches only the peers it can reach directly.
- A member that takes introductions reaches, from its own network, the relays its configuration lists
  for them: going to one is how a peer outside reaches it.

## Related Documentation

- [`docs/transport.md`](../../docs/transport.md) — the endpoint, and the paths its connections take
- [`docs/tls.md`](../../docs/tls.md) — the profile spoken to the transport's servers, relays among them
