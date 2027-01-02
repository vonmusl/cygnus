# Specification: Transport

**Domain**: `004-transport`

## Purpose and Scope

Two cygnus nodes talk over the connections of a peer-to-peer transport, iroh's protocol: QUIC whose
handshake is mutual TLS 1.3 with raw public keys, the key exchanges and cipher suites of the
**cryptographic backend** the application plugs in, and one signature scheme, Ed25519. cygnus
implements no cryptography and compiles none: the application chooses its backend, builds it and plugs
it into each endpoint, and every primitive cygnus uses comes from it, but the identity's Ed25519,
`cygnus-core`'s own (`specs/001-keys-and-identity`).
A node has one **endpoint**, bound to one UDP port, from which it dials peers by their key and
accepts them. Right after the handshake the two ends exchange their chains of keys, check them, and
hand each other, with the network each asks to be admitted to, to the **admission policy** the
application plugs in, which admits or refuses; only then does the application see the connection,
which carries messages on streams and packets as datagrams until silence, a close or a revocation ends
it. An endpoint contacts nothing its configuration does not name. A node can be found with no server
at all — by the records its network's members share (`specs/007-lookup`), or at the locators the
application gives, however it found them. It tells where it is to its own network and to no one else:
it publishes nothing in a public table, looks no one up in one, and announces nothing on the local
network.

**In scope**: the endpoint; dialing by key; finding where a peer is reached — its locators, given with
the dial, or held in its network's table (`specs/007-lookup`) — and publishing them in no public table and on no local
network; asking the local router to open a port, when turned
on; contacting nothing unwritten; the TLS profile: the key exchanges and cipher suites of the backend,
in its order; the interface of the backend the application plugs in; the cryptography kept to each
endpoint; credentials; admission right after
the handshake, the network named inside it, and the interface of an admission policy; the protocol
name and its version; streams, messages and datagrams; limits and deadlines; keep-alive; the
randomness of the handshake; the round trip a dial starts from; what a report that a datagram could
not be delivered changes; how a connection ends; what the application sees of a connection; the
bytes of a connection every later release accepts — the stable profile — and their vectors; the
fixed bit.

**Out of scope**: validating a chain (`specs/002-chains`); the default admission policy, the
revocations and the access rules (`specs/003-membership`); the options' form
(`specs/005-configuration`); every name of a node but its key — the IPv6 address and the names
`cygnus-vpn` derives from a key, and finding a key from an address (`specs/014-vpn`) —; finding peers
on the local network, which the application does above cygnus and hands to the dial as locators —
`cygnus-vpn` with egregora's sealed beacon (`specs/014-vpn`); relays and
the NAT traversal they coordinate (`specs/013-relays`); carrying traffic between two other nodes,
which only a relay does.

## Normative References

| ID | What it governs in this domain |
|---|---|
| `RFC-9000` | QUIC: streams, connection IDs, idle timeout, stateless reset, address validation |
| `RFC-9001` | TLS inside QUIC, and the Initial and Retry packets' protection |
| `RFC-9221` | QUIC datagrams |
| `RFC-9287` | The QUIC bit's grease, never announced, so that every packet keeps the fixed bit set |
| `RFC-9308` | How an application maps its data onto QUIC: in order on one stream, large and independent on a stream of its own, read as it comes; datagrams not flow-controlled |
| `RFC-8446` | TLS 1.3: version, suite, groups, mutual authentication |
| `RFC-7250` | Raw public keys in the TLS handshake |
| `RFC-9325` | Secure configuration of TLS |
| `RFC-7301` | The application protocol, and its version, each use names |
| `RFC-8439` | ChaCha20-Poly1305 |
| `NTRU-PRIME` | sntrup761 |
| `SNTRUP-SSH` | The model of the sntrup761 + X25519 hybrid |
| `LIT-AWS-LC` | The backend `cygnus-aws-lc` offers: AWS-LC's primitives and generator |
| `FIPS-203` | ML-KEM-768: its key pair and encapsulation, the randomness each takes, and the check of an encapsulation key |
| `TLS-MLKEM` | X25519MLKEM768: its number, and how its shares and secret are laid out |
| `LIT-RUSTCRYPTO` | The ML-KEM-768, X25519, AEADs, header protection, hashes, HMAC and HKDF `cygnus-rustcrypto` offers |
| `LIT-GETRANDOM` | The hook through which a program feeds the transport's own draws from its generator |
| `RFC-5869` | HKDF, the key derivation of every key schedule a backend gives |
| `RFC-7748` | X25519 |
| `RFC-8032` | Ed25519 |
| `RFC-6887` | Asking the local router for a port mapping |
| `RFC-9002` | The round trip a dial starts from before it measures one, and the timer granularity under which none is taken |
| `RFC-8085` | Keep-alive pacing for NAT bindings; what an application does with a report that a datagram could not be delivered |
| `RFC-792` | ICMP's destination unreachable, for a datagram sent over IPv4 |
| `RFC-4443` | ICMPv6's destination unreachable, for a datagram sent over IPv6 |
| `RFC-4787` | How long a NAT keeps a UDP mapping, which a heartbeat must outlast |
| `LIT-IROH` | The peer-to-peer transport and its protocol |
| `NIST-800-53` | Denial-of-service protection, input validation, error handling |

## User Scenarios & Testing *(mandatory)*

### User Story 1 - One endpoint dials by key and accepts (Priority: P1)

A node opens one endpoint on one port; from it, it dials peers by their key and accepts peers, and
every connection, whichever end opened it, proves both keys before anything else.

**Why this priority**: a single port that both dials and accepts, reached by key, is what direct
peer-to-peer paths are built on.

**Independent Test**: open two endpoints on loopback; each dials the other by key at its address;
both connections open, each end seeing the other's proven identity.

**Acceptance Scenarios**:

1. **Given** two endpoints with chains to a common root, **When** one dials the other by key, **Then**
   both get a connection with the other's proven key
2. **Given** a dial to a key, **When** the node at the address proves another key, **Then** the
   handshake ends and no connection exists

---

### User Story 2 - Prove, admit, then carry data (Priority: P1)

After the handshake, both ends exchange their chains on the connection, validate and judge each
other, and only then hand the connection to the application, under the newest protocol version both
speak.

**Why this priority**: no application byte may cross before both ends are proven, admitted and speak
a common version.

**Independent Test**: dial with a chain that fits no group; see the connection closed with the
refusal's code, and the accepting application never told of it.

**Acceptance Scenarios**:

1. **Given** a peer whose chain fits no group, **When** it dials, **Then** the connection is closed
   before either application sees it, the dialing end learning the refusal
2. **Given** a peer whose chain's leaf is not the key it proved, **When** it dials, **Then** it is
   refused
3. **Given** overlapping version lists, **When** a connection opens, **Then** both ends use the newest
   version both speak; **Given** disjoint ones, **Then** the handshake fails

---

### User Story 3 - Messages and bytes on streams, packets as datagrams (Priority: P1)

The application opens tagged streams, both ways or one way, by priority; on them it sends whole messages,
and bytes of any length that the other end reads as they come, into room of its own. It sends datagrams
several at once, which carry packets without retransmission, and none it gave is ever dropped unseen.

**Why this priority**: QUIC gives three ways to carry data, and an application uses each for what it
fits: a stream for what must arrive in order, a stream of its own for what is large and independent,
and a datagram for what fits one packet and may be lost — a tunnel's packets, a message repaired by a
later one.

**Independent Test**: send messages on two streams of different priority, a body larger than the
message cap as bytes on a one-way stream, and datagrams several at once; see whole messages arrive, the
body read as it comes with the receiver never holding more than it asked for, and datagrams arrive or
be lost whole, none dropped at the sender without its knowing.

**Acceptance Scenarios**:

1. **Given** a message under the size cap, **When** it is sent, **Then** it arrives whole, never split
2. **Given** a message over the cap, **When** it is sent, **Then** it is refused without sending, naming
   the size and the cap
3. **Given** a datagram over the path's current maximum, **When** it is sent, **Then** it is refused,
   naming the maximum
4. **Given** a body many times the message cap, **When** one end writes it as bytes on a one-way
   stream, **Then** the other end reads it as it comes, at most what it asks for at a time, and the
   sender waits while the reader does not read
5. **Given** datagrams waiting to be sent up to the bound the application gave, **When** the
   application sends one more, **Then** it waits for room, or is refused when the application asked so,
   and no datagram already given is dropped

---

### User Story 4 - Found only inside its network (Priority: P2)

A node tells where it is to the members of its network and to no one else: it publishes its addresses
in no public table, and looks no one up in one. A peer known only by its key is dialed at what its
network's table holds, and a key the table does not hold fails at once.

**Why this priority**: a public table tells anyone who looks that a key exists, where, and when; a
private network has nothing to tell strangers.

**Independent Test**: in a container whose every outgoing packet is recorded, start an endpoint and
dial a key its network's table does not hold, with no locator; see the dial fail at once, naming the
key, and no packet leave; put the key's record in the table, dial again, and see the connection open at
the locators the record holds.

**Acceptance Scenarios**:

1. **Given** any configuration, **When** the node runs, **Then** it publishes where it is nowhere but in
   its own record, to its own network
2. **Given** a key its network's table does not hold and no locator, **When** it is dialed, **Then** the
   dial fails at once, naming the key, and no packet leaves
3. **Given** a key whose record the table holds, **When** it is dialed by the key alone, **Then** the
   connection opens at the locators the record holds

---

### User Story 5 - Nothing unwritten connects (Priority: P1)

An operator starts an endpoint with nothing but its credentials. It sends nothing to anyone — no table,
no relay, no router, no local network — until the operator dials a peer or names one.

**Why this priority**: every contact the operator did not ask for tells someone that the node exists,
where, and when.

**Independent Test**: in a container whose every outgoing packet is recorded, start an endpoint with an
empty configuration beyond its credentials; see no packet leave in a minute; name a peer and see
packets go to that peer alone.

**Acceptance Scenarios**:

1. **Given** an endpoint with only its credentials, **When** it runs, **Then** no packet leaves it
2. **Given** the same endpoint, **When** the application dials a peer at a given address, **Then** the
   only packets that leave go to that peer alone — the address given, and those the peer proves it is
   reached at

---

### User Story 6 - Limits, deadlines and the end of a connection (Priority: P2)

Every connection and the endpoint as a whole are bounded; keep-alive keeps NAT bindings open; and the
application learns how each connection ended.

**Why this priority**: an unbounded endpoint is one a peer can exhaust.

**Independent Test**: open one connection over the cap and see it refused; go silent past the idle
timeout and see the connection end as silent.

**Acceptance Scenarios**:

1. **Given** the connection cap reached, **When** another peer dials, **Then** it is refused before the
   handshake and the application is told once
2. **Given** a peer silent past the idle timeout, **When** the timeout passes, **Then** the connection
   ends and is reported as ended by silence
3. **Given** a peer that reads nothing, **When** the application sends 64 KiB messages on four streams
   until each waits, **Then** the connection holds no more than it holds idle and three times its
   connection window, and no whole copy of the application's messages
4. **Given** an admitted peer whose policy revokes this node, **When** it closes the connection,
   **Then** this node is told the peer closed it, with the code of a revocation and the refusal it
   names
5. **Given** a peer that closes a connection with a code of cygnus's own range this release names no
   refusal for, **When** the connection opens or once it is admitted, **Then** the application is told
   the peer closed it, with that code whole

### User Story 7 - The application's own cryptography (Priority: P1)

An application chooses its cryptographic backend, builds it, and plugs it into each endpoint: its key
exchanges, its cipher suites with the hashes of their key schedules, the AES-128-GCM QUIC protects its
Initial packets with, its verifier of servers' certificates and its generator. `cygnus-core` compiles
none of it and imposes none — the identity's Ed25519 alone is cygnus's —; the application writes its
backend, or takes one cygnus offers in a crate of its own — on AWS-LC, or in Rust alone with every
secret drawn from the application's own generator —; nothing but the cryptography it chose is in its
program, and nothing else is ever agreed with a peer.

**Why this priority**: whoever ships a program answers for every primitive in it: an application may
be held to a closed list of primitives, may run where a given library cannot be built — a
microcontroller (constitution, Principle XV) —, or may trust its own implementations over anyone's.

**Independent Test**: list `cygnus-core`'s dependency graph: no implementation of a key exchange, a
cipher, a hash of a key schedule or a generator in it, and none of a signature scheme but Ed25519's. Give two endpoints the tests' backend and see
them connect; offer one of them, from either end, only key exchanges the backend does not list, and
see no connection open; offer it suites the backend does not list, and see none of them agreed.

**Acceptance Scenarios**:

1. **Given** `cygnus-core` built for an application, **When** its dependency graph is listed, **Then**
   no cryptographic implementation is in it but the identity's Ed25519
2. **Given** two endpoints and the application's backend, **When** they connect, **Then** they agree
   what that backend lists, in its order, and QUIC's Initial packets are protected with its
   AES-128-GCM
3. **Given** an endpoint and its backend, **When** a peer that offers only key exchanges the backend
   does not list dials it or is dialed by it, **Then** no connection opens; and when the peer offers
   cipher suites the backend does not list, **Then** none of them is agreed — the AES-128-GCM every
   backend gives being the floor two ends share (AD-05)
4. **Given** two endpoints in one process with different backends, **When** each connects to a peer of
   its own backend, **Then** each agrees its own backend's key exchange and cipher
5. **Given** two endpoints whose application takes `cygnus-aws-lc`'s profile, **When** they connect,
   **Then** they agree X25519MLKEM768 and ChaCha20-Poly1305, and an application that names lists of its
   own from what the crate offers is given exactly those, in its order
6. **Given** two endpoints whose application takes `cygnus-rustcrypto`'s profile with a generator of its
   own, **When** they connect, **Then** they agree X25519MLKEM768 and ChaCha20-Poly1305, every secret of
   the exchange drawn from that generator: given the same bytes again, a key exchange gives the same
   shares; and a generator that fails starts no handshake
7. **Given** a program built with the hook of the transport's random-number library set to the
   application's generator, which its backend draws from too, **When** two of its endpoints dial, admit
   and exchange messages, **Then** every byte that library drew came from that generator

---

### User Story 8 - Two endpoints of one key, side by side (Priority: P2)

A node in two networks at once runs one endpoint in each, under one key, in one process — each with
its own options, rules, relays and table. One of them starts and stops while the other runs on,
untouched.

**Why this priority**: a node that stands for its group in a wider network joins it and leaves it as
the group chooses, and its connections within the group must not notice.

**Independent Test**: bind two endpoints of one key — one with no relay, one with a relay —; hold four
connections on the first; close the second and bind it again, twice; see the first's connections stay
open and its events say nothing of the second.

**Acceptance Scenarios**:

1. **Given** two endpoints of one key in one process, **When** one closes, **Then** every connection of
   the other stays open
2. **Given** one of them closed, **When** an endpoint of the same key binds again, **Then** it binds at
   once
3. **Given** two endpoints of one key, **When** either dials or accepts, **Then** it uses its own
   relays, locators and table, never the other's, and its events tell nothing of the other

---

### User Story 9 - Dialing again from the round trip it knows (Priority: P3)

A node that dials a peer again over the same network starts from the round trip it measured on its
last connection, not from the transport's default of a third of a second, so that a packet lost while
the connection opens is sent again within milliseconds on a local network, not a second later. A peer
that is gone is found by its silence; a report that a datagram could not be delivered, which anyone on
the path can forge, ends nothing.

**Why this priority**: a group whose members come and go on one local network opens connections
often; a lost first packet should cost a few round trips, not a second.

**Independent Test**: drop every packet a node sends for the first 50 ms of a dial: dialed from a
round trip of 10 ms, the connection opens in well under half a second; dialed from none, only after
the first second. Then take a peer away with no close, its kernel answering each datagram with "port
unreachable": the connection ends by its silence, at the idle time, and no sooner.

**Acceptance Scenarios**:

1. **Given** a connection open, **When** the application reads its round trip, **Then** it gets the
   smoothed round trip of the path the connection uses now
2. **Given** a round trip handed to a dial, **When** the dial's first packets are lost, **Then** they
   are sent again after a few times that round trip, not after a second
3. **Given** a round trip under 1 ms or over 333 ms, **When** it is handed to a dial, **Then** the dial
   starts from 1 ms or from 333 ms
4. **Given** a peer gone with no close, its kernel answering with "port unreachable", **When** those
   reports arrive, **Then** the connection stays open until its silence ends it, at the idle time

### User Story 10 - A wire that stays (Priority: P2)

A device that was away for years comes back and still talks with a node built from a much newer
release: the bytes cygnus writes beneath the application's messages — the protocol's name and
version, the admission, the codes a connection ends with, a stream's framing — are the stable profile
`cygnus-stable-v1`, which every later release accepts, and the profile's vectors, published with
`cygnus-core`, let the applications above pin them in their own tests.

**Why this priority**: only the owner of the wire can promise it; an application that freezes its own
messages is still cut off by any change beneath them.

**Independent Test**: have the release at hand read the profile's published vectors, and write each
one again from what it says, byte for byte; carry a connection through a hop that reads every
packet, and find the fixed bit set on each.

**Acceptance Scenarios**:

1. **Given** the profile's vector of a protocol's name and version, **When** an endpoint offers that
   version, **Then** the ALPN it offers is the vector's bytes
2. **Given** the profile's vector of an admission message, **When** an endpoint presents that chain for
   that network, **Then** it sends exactly those bytes, and reads them back as that chain and network
3. **Given** messages sent on a stream, **When** the other end reads the stream's bytes as they came,
   **Then** they are the profile's framing of those messages
4. **Given** a connection open, **When** every packet of it is read on the path, **Then** every one has
   the fixed bit set
5. **Given** a later release that changes a byte the profile holds, **When** it is built, **Then** the
   change is a new version beside the profile, and the profile's vectors still pass

### Edge Cases

- An endpoint closed and bound again under one key, beside another endpoint of that key, changes
  nothing in the other.
- A round trip handed to a dial over another network than the one it was measured on — a local one's
  for a dial that ends at a relay — makes the opening send again sooner than it needs to, on each new
  path too, until it measures one; it fails nothing.
- A report that a datagram could not be delivered ends no connection and moves none: a forged one
  cannot cut a connection.
- A change of a byte the stable profile holds comes as a new version beside it — a new version in the
  ALPN, a new kind of admission message, a new type of signed object —; the profile's own vectors
  still pass.
- A datagram whose fixed bit is clear is not a packet of any connection of an endpoint: it is
  discarded.
- A close code of a later release, one this release knows no refusal for, reaches the application
  whole, as the peer's close: a newer peer's refusal is never read as a failure of this end.
- A chain message larger than its bound, or one that does not arrive within the opening deadline,
  closes the connection as refused.
- A connection whose peer its admission policy revokes mid-stream ends at once, as revoked, whatever it
  was sending.
- A backend that gives no key exchange, no cipher suite, no AES-128-GCM for the Initial packets, or a
  suite without the hashes of its key schedule, is refused, saying what it lacks, before any endpoint
  is built.
- A relay vouched for only by the Web PKI, when the backend gives no verifier, is refused, naming it,
  before any packet is sent to it.
- A generator that fails when a key exchange draws from it fails that handshake, with the generator's
  error; no other source is drawn from.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001** `[implemented]` — The system MUST offer an endpoint bound to one UDP address and port — an unspecified address meaning every IPv6 and IPv4 address of the host —, from which the application dials a peer by its public key, at the IP addresses and ports it gives — always both, never an address alone, since every node may listen on a port of its own — or at those FR-025 names, and accepts whoever dials; says the IP addresses and ports it listens on; and closes.
  - **Standard**: [RFC-9000] §5 (clause not verified)
  - **Code**: `crates/cygnus-core/src/transport/endpoint.rs`
  - **Test**: `crates/cygnus-core/src/transport/tests.rs`
- **FR-002** `[implemented]` — The system MUST open every connection between peers with the TLS 1.3 handshake inside QUIC version 1, each end proving its Ed25519 key as a raw public key, with no certificate in the handshake; offer exactly the key exchanges and the cipher suites the endpoint's backend gives, in its order of preference, and agree the first both ends support, in the dialing end's order, agreeing nothing the accepting end's lists leave out and refusing a peer that offers none of its key exchanges; and protect the Initial packets as QUIC fixes them, with the backend's AES-128-GCM — whether a session may agree it too is the backend's choice (AD-05).
  - **Standard**: [RFC-8446] §4.2.7 · [RFC-7250] §4.1 · [RFC-9001] §5 (clause not verified)
  - **Code**: `crates/cygnus-core/src/tls/mod.rs`, `crates/cygnus-core/src/tls/adapt.rs`, `crates/cygnus-core/src/transport/endpoint.rs`
  - **Test**: `crates/cygnus-core/src/tls/tests.rs`, `crates/cygnus-core/src/transport/tests.rs`
- **FR-003** `[implemented]` — The system MUST take, as an end's credentials, its identity key and its chain — its links, leaf first, the leaf's key the identity's public key, up to an authority the peer holds, or none when its own key is one —, refusing credentials whose two parts do not match; use the same credentials when dialing and when accepting; and wipe the key and every copy when it stops being used.
  - **Standard**: [RFC-8446] §4.4.2 (clause not verified)
  - **Code**: `crates/cygnus-core/src/tls/mod.rs`, `crates/cygnus-core/src/transport/endpoint.rs`
  - **Test**: `crates/cygnus-core/src/tls/tests.rs`
- **FR-004** `[implemented]` — The system MUST, right after the handshake and before any application data, have each end send, as one bounded message on the connection's first stream, its chain and the network it asks to be admitted to — named by the network's root key, inside the encrypted connection and never in the protocol name the handshake carries —; refuse a chain that does not read, whose links do not each verify (`specs/002-chains`), or whose leaf's key is not the key the handshake proved; hand the proven key, the chain, the network, the use — the application's protocol and version, or a link of the members (`specs/007-lookup`) — and the side — dialing or accepting — to the admission policy the application gives (FR-028), admitting the peer into the group it names; and close a connection that is not admitted, with the policy's refusal code, before the application learns of it, the other end learning the refusal.
  - **Standard**: [RFC-8446] §4.4.3 (clause not verified)
  - **Code**: `crates/cygnus-core/src/transport/admit.rs`, `crates/cygnus-core/src/admission/mod.rs`
  - **Test**: `crates/cygnus-core/src/transport/admit.rs`, `crates/cygnus-core/src/transport/tests.rs`
- **FR-005** `[implemented]` — The system MUST name, in the handshake, the application protocol of the use together with its version — the use's name, a slash and the version number —, the dialing end offering the versions the application gives it, newest first, at most 16, and the accepting end taking the first of them it also speaks; refuse in the handshake, before any stream, a peer with no version in common; and tell the application the version agreed.
  - **Standard**: [RFC-7301] §3.2 (clause not verified)
  - **Code**: `crates/cygnus-core/src/transport/admit.rs`, `crates/cygnus-core/src/transport/endpoint.rs`
  - **Test**: `crates/cygnus-core/src/transport/admit.rs`, `crates/cygnus-core/src/transport/tests.rs`
- **FR-006** `[implemented]` — The system MUST NOT resume a session: an endpoint keeps no ticket, so every handshake it dials is full and it sends no early data, and it hands the application nothing of a connection before the handshake is complete and the peer admitted (AD-05); and the server name MUST NOT travel in the clear.
  - **Standard**: [RFC-8446] §2.2 · [RFC-9325] §4 (clause not verified)
  - **Code**: `crates/cygnus-core/src/transport/endpoint.rs`
  - **Test**: `crates/cygnus-core/src/transport/tests.rs`
- **FR-007** `[implemented]` — The system MUST let the dialing end name the node it wants by its public key alone, and end the handshake, with no connection, when the key the other end proves is not that one, telling the dialing end the key it asked for.
  - **Standard**: [RFC-8446] §6.2 (clause not verified)
  - **Code**: `crates/cygnus-core/src/transport/endpoint.rs`, `crates/cygnus-core/src/transport/admit.rs`, `crates/cygnus-core/src/transport/error.rs`
  - **Test**: `crates/cygnus-core/src/transport/tests.rs`
- **FR-009** `[implemented]` — The system MUST give, of every connection, the peer the handshake proved and admission accepted — the chain it presented, its public key, the network it was admitted to and the group it was admitted into —, the IP address and port it is reached at now, and nothing more about who it is.
  - **Standard**: —
  - **Code**: `crates/cygnus-core/src/transport/mod.rs`, `crates/cygnus-core/src/transport/admit.rs`
  - **Test**: `crates/cygnus-core/src/transport/tests.rs`
- **FR-010** `[implemented]` — The system MUST let either end of a connection open bidirectional streams and one-way streams, each beginning with a one-byte tag the opening end writes and the other end receives when accepting it; cap, each at the number the application gives, the bidirectional and the one-way streams the peer keeps open at once, besides the one admission uses; and, when more than one stream has something to send, send first the one with the higher priority the application gave it.
  - **Standard**: [RFC-9000] §4.6 (clause not verified)
  - **Code**: `crates/cygnus-core/src/transport/mod.rs`, `crates/cygnus-core/src/transport/stream.rs`, `crates/cygnus-core/src/transport/endpoint.rs`
  - **Test**: `crates/cygnus-core/src/transport/tests.rs`
- **FR-011** `[implemented]` — The system MUST carry on a stream whole messages, each preceded by its length, and bytes as they come: send in one call all the messages the application gives at once; hand a message to the application only when it has arrived whole, and the end when the peer finishes the stream; refuse, sending nothing, a message larger than the cap the application gives, naming the size and the cap, and end the connection that receives one larger; and let the application write bytes of any length to a stream, and read from it — after the whole messages it took — the bytes that have come, at most as many as it asks for at a time, so that it reads a body of any length into room of its own while the peer's sending is paced by what it has read.
  - **Standard**: [NIST-800-53] SI-10 · [RFC-9000] §2.2, §4 · [RFC-9308] §4.4 (clause not verified)
  - **Code**: `crates/cygnus-core/src/transport/stream.rs`, `crates/cygnus-core/src/transport/packet.rs`
  - **Test**: `crates/cygnus-core/src/transport/tests.rs`, `crates/cygnus-core/src/transport/packet.rs`
- **FR-012** `[implemented]` — The system MUST let either end of a connection send and receive unreliable datagrams on it once it is admitted, each delivered whole or not at all, several at once in one call, sending the bytes the application hands over without copying them; refuse a datagram larger than the connection's current maximum, naming the maximum; tell the application that maximum as it changes; bound what it holds of datagrams given and not yet sent by the number of bytes the application gives, and, at that bound, make the sender wait for room or refuse the datagram, as the application asks, never dropping one it was given without the application's knowing; and bound what it holds of datagrams received and not yet taken.
  - **Standard**: [RFC-9221] §5 (clause not verified)
  - **Code**: `crates/cygnus-core/src/transport/mod.rs`, `crates/cygnus-core/src/transport/packet.rs`, `crates/cygnus-core/src/transport/endpoint.rs`, `crates/cygnus-core/src/config/mod.rs`
  - **Test**: `crates/cygnus-core/src/transport/tests.rs`, `crates/cygnus-core/src/config/tests.rs`
- **FR-013** `[implemented]` — The system MUST cap the endpoint's connections at the number the application gives, counting the open ones and the ones opening; refuse the one over the cap before the handshake, telling the application of each refused dial once; give up an opening — handshake and admission — that does not end within the deadline the application gives; and bound what it holds of connections still on their way in.
  - **Standard**: [NIST-800-53] SC-5 · [RFC-9000] §8.1 (clause not verified)
  - **Code**: `crates/cygnus-core/src/transport/mod.rs`, `crates/cygnus-core/src/transport/endpoint.rs`
  - **Test**: `crates/cygnus-core/src/transport/tests.rs`
- **FR-014** `[implemented]` — The system MUST end a connection on which nothing arrives for the idle time the application gives; let the application close a connection with a code; and say how every connection ended — by silence, by a close with its code and the side that closed, by a revocation, or by a failure.
  - **Standard**: [RFC-9000] §10.1 (clause not verified)
  - **Code**: `crates/cygnus-core/src/transport/mod.rs`, `crates/cygnus-core/src/transport/endpoint.rs`, `crates/cygnus-core/src/transport/stream.rs`, `crates/cygnus-core/src/transport/introductions.rs`
  - **Test**: `crates/cygnus-core/src/transport/tests.rs`, `crates/cygnus-core/src/transport/introduced.rs`, `crates/cygnus-core/tests/simulated.rs`
- **FR-015** `[implemented]` — The system MUST keep every connection, and each path it uses, alive with signs of life every 5 s — the transport's heartbeat, below the shortest common NAT binding timeout —, so that a connection ends as silent only when its peer is gone or unreachable (AD-09).
  - **Standard**: [RFC-9000] §10.1.2 · [RFC-8085] §3.5 (clause not verified)
  - **Code**: `crates/cygnus-core/src/transport/endpoint.rs`
  - **Test**: `crates/cygnus-core/tests/simulated.rs`
- **FR-018** `[implemented]` — The system MUST draw every random value of the TLS handshake — its random fields, and the key shares of its key exchanges — from the generator of the endpoint's backend (`specs/001-keys-and-identity`, FR-001), the transport's own random values from its generator, which an application may feed from its own (FR-046, AD-06); and issue no address-validation token and send no Retry.
  - **Standard**: [RFC-8446] §4.1.2 · [RFC-9000] §8.1 (clause not verified)
  - **Code**: `crates/cygnus-core/src/tls/adapt.rs`, `crates/cygnus-core/src/tls/mod.rs`, `crates/cygnus-core/src/transport/endpoint.rs`
  - **Test**: `crates/cygnus-core/src/tls/tests.rs`, `crates/cygnus-core/src/transport/tests.rs`
- **FR-020** `[implemented]` — The system MUST show the application only the endpoint, its connections, streams, datagrams, options, events and errors — no type of the transport, of the QUIC library, of the TLS library or of a network socket, no packet, token, record or route.
  - **Standard**: —
  - **Code**: `crates/cygnus-core/src/transport/mod.rs`, `tests/contracts/wrapped-libraries.sh`
  - **Test**: `tests/contracts/wrapped-libraries.sh`
- **FR-021** `[implemented]` — The system MUST publish the endpoint's events as a subscription — a connection opened, a connection ended and how, a peer's group changed, a dial refused over the cap, a peer refused at admission —, delivering each one when it happens.
  - **Standard**: —
  - **Code**: `crates/cygnus-core/src/transport/mod.rs`, `crates/cygnus-core/src/transport/endpoint.rs`
  - **Test**: `crates/cygnus-core/src/transport/tests.rs`
- **FR-024** `[implemented]` — The system MUST report every failure of this domain as a typed error of its module that says the operation — bind, dial, look up, accept, handshake, admit, send, receive —, the address or the peer, the cause, and the limit involved.
  - **Standard**: [NIST-800-53] SI-11 (clause not verified)
  - **Code**: `crates/cygnus-core/src/transport/error.rs`, `crates/cygnus-core/src/transport/admit.rs`
  - **Test**: `crates/cygnus-core/src/transport/tests.rs`
- **FR-025** `[implemented]` — The system MUST publish the node's addresses in no public table and look up no peer in one: a peer dialed by its key alone is reached at the locators the dial gives — however the application found them, the local network included — or, when it gives none, at those its network's table holds (`specs/007-lookup`, FR-010) and those the configuration names for that key — at most 4 096 peers named, each with at most 16 locators (`specs/005-configuration`) —; and the dial fails at once, naming the key, when none has any.
  - **Standard**: [NIST-800-53] CM-7 (clause not verified)
  - **Code**: `crates/cygnus-core/src/transport/endpoint.rs`, `crates/cygnus-core/src/transport/error.rs`, `crates/cygnus-core/src/config/mod.rs`, `crates/cygnus-core/src/config/toml.rs`
  - **Test**: `crates/cygnus-core/src/transport/tests.rs`, `crates/cygnus-core/src/config/tests.rs`, `crates/cygnus-core/tests/silence.rs`
- **FR-027** `[field validation]` — The system MUST, only when the instance turns it on — it is off by default —, ask the local router to map the endpoint's port, by the port-mapping protocols routers speak, and offer the mapped address and port as one of the node's own; and ask nothing otherwise.
  - **Standard**: [RFC-6887] (clause not verified)
  - **Code**: `crates/cygnus-core/src/transport/endpoint.rs`, `crates/cygnus-core/src/config/mod.rs`
  - **Test**: `crates/cygnus-core/src/config/tests.rs`, `crates/cygnus-core/tests/silence.rs`
- **FR-028** `[implemented]` — The system MUST take as admission policy any implementation of an interface it declares, which, given a candidate — the proven key, its checked chain, the network it asks for, the use and the side —, admits it into a group or refuses it with a code from 0 to 65 535 and a reason; and which, once it admitted a peer, may at any time while the connection is open revoke it, the connection then closed as revoked with the policy's reason, or move it to another group, the application then told; and stop following the connection once it ends.
  - **Standard**: [NIST-800-53] AC-2 (clause not verified)
  - **Code**: `crates/cygnus-core/src/admission/mod.rs`, `crates/cygnus-core/src/transport/admit.rs`, `crates/cygnus-core/src/transport/mod.rs`, `crates/cygnus-core/src/access/mod.rs`
  - **Test**: `crates/cygnus-core/src/admission/tests.rs`, `crates/cygnus-core/src/transport/tests.rs`
- **FR-029** `[implemented]` — The system MUST offer a stack of admission policies: every layer judges the candidate in order, the first refusal ends the judgement with that layer's refusal, the first layer's group names the peer, any layer may later revoke it, and only the first layer's regrouping moves it; and an empty stack admits no one.
  - **Standard**: —
  - **Code**: `crates/cygnus-core/src/admission/mod.rs`
  - **Test**: `crates/cygnus-core/src/admission/tests.rs`, `crates/cygnus-core/src/transport/tests.rs`
- **FR-030** `[implemented]` — The system MUST offer an admission policy made of a function the application gives, which judges each candidate once and never revokes or moves a peer afterwards.
  - **Standard**: —
  - **Code**: `crates/cygnus-core/src/admission/mod.rs`
  - **Test**: `crates/cygnus-core/src/admission/tests.rs`, `crates/cygnus-core/src/transport/tests.rs`
- **FR-032** `[implemented]` — The system MUST take the endpoint's key exchanges from its backend, each through an interface cygnus declares — one that names its TLS group number, starts an exchange with a public share, completes it with the peer's share into a secret, answers a peer's share with its own and the secret at once, and refuses a share that is not one —, with no type of the TLS library in the interface; and hand the endpoint's generator — its backend's — to every exchange it starts and every share it answers, so that every secret a key exchange draws comes from that generator and an exchange keeps no generator of its own.
  - **Standard**: [RFC-8446] §4.2.8 (clause not verified)
  - **Code**: `crates/cygnus-core/src/backend/mod.rs`, `crates/cygnus-core/src/tls/adapt.rs`, `crates/cygnus-core/src/tls/mod.rs`
  - **Test**: `crates/cygnus-core/src/backend/tests.rs`, `crates/cygnus-core/src/tls/tests.rs`, `crates/cygnus-core/src/transport/tests.rs`
- **FR-033** `[implemented]` — The system MUST take the endpoint's cipher suites from its backend, each through an interface cygnus declares — one that names its TLS suite number, seals and opens a packet under a key and a nonce, gives QUIC's header-protection mask from a key and a sample, and gives the hash, the keyed hash and the key derivation of its key schedule —, with no type of the TLS library in the interface.
  - **Standard**: [RFC-8446] §5.2, §7.1, §B.4 · [RFC-9001] §5.3, §5.4 (clause not verified)
  - **Code**: `crates/cygnus-core/src/backend/mod.rs`, `crates/cygnus-core/src/tls/adapt.rs`, `crates/cygnus-core/src/tls/mod.rs`
  - **Test**: `crates/cygnus-core/src/backend/tests.rs`, `crates/cygnus-core/src/tls/tests.rs`, `crates/cygnus-core/src/transport/tests.rs`
- **FR-034** `[implemented]` — The system MUST speak to the transport's servers — relays, their address discovery, DNS over HTTPS — with the key exchanges and cipher suites of the endpoint's backend, the transport taking one set for its peers and its servers, so that a server that speaks none of them is not reached; check the certificate of a relay declared by its Ed25519 key or announced by the network (`specs/013-relays`, FR-001) by that key alone, with the identity's Ed25519 (`specs/001-keys-and-identity`, FR-015) — the certificate's key is it and signs the handshake, and nothing else the certificate says is read —; and check any other server's certificate under the Web PKI with the backend's verifier (FR-040); while a peer's proof stays Ed25519 alone.
  - **Standard**: [RFC-8446] §4.2.3, §4.2.7, §4.4.2 · [LIT-IROH] (clause not verified)
  - **Code**: `crates/cygnus-core/src/tls/mod.rs`, `crates/cygnus-core/src/tls/relay.rs`, `crates/cygnus-core/src/transport/endpoint.rs`
  - **Test**: `crates/cygnus-core/src/tls/tests.rs`, `crates/cygnus-core/src/transport/relayed.rs`
- **FR-035** `[implemented]` — The system MUST contact nothing the configuration does not name: an endpoint given only its credentials sends no packet to any address — no relay, no router, no local network, no server of the transport's operator — until the application dials a peer or the configuration names a peer, a relay or a mechanism to use; and it sends no telemetry and asks no one for updates.
  - **Standard**: [NIST-800-53] CM-7 (clause not verified)
  - **Code**: `crates/cygnus-core/src/transport/endpoint.rs`, `crates/cygnus-core/src/config/mod.rs`
  - **Test**: `crates/cygnus-core/tests/silence.rs`
- **FR-036** `[implemented]` — The system MUST announce nothing on the local network and listen there for no announcement — no multicast and no broadcast of its own, but the router's discovery when the port mapping is turned on (FR-027) —: a peer the application finds on the local network reaches the endpoint as a locator of the dial (FR-025), its key still proven by the handshake (maintainer, 2026-12-16).
  - **Standard**: [NIST-800-53] CM-7 (clause not verified)
  - **Code**: `crates/cygnus-core/src/transport/endpoint.rs`
  - **Test**: `crates/cygnus-core/tests/silence.rs`

- **FR-037** `[implemented]` — The system MUST build each endpoint with the cryptographic backend the application gives it — through an interface it declares, with no type of the TLS library in it — and take from that backend every cryptographic primitive the endpoint uses: its key exchanges (FR-032) and cipher suites (FR-033), the AES-128-GCM of QUIC's Initial packets, the verifier of servers' certificates under the Web PKI (FR-040), and the generator of every random value (`specs/001-keys-and-identity`, FR-001); and refuse a backend that lacks what an endpoint needs, saying what, before the endpoint is built.
  - **Standard**: [RFC-8446] §4.2.7, §7.1, §B.4 · [RFC-9001] §5.2 (clause not verified)
  - **Code**: `crates/cygnus-core/src/backend/mod.rs`, `crates/cygnus-core/src/tls/mod.rs`, `crates/cygnus-core/src/transport/endpoint.rs`
  - **Test**: `crates/cygnus-core/src/backend/tests.rs`, `crates/cygnus-core/src/transport/tests.rs`
- **FR-038** `[implemented]` — The system MUST compile, in every build, no implementation of a key exchange, a cipher, a hash of a key schedule or a random generator, and none of a signature scheme but the identity's Ed25519 (`specs/001-keys-and-identity`, FR-015) — none of its own and none of a library's —, and offer none as a default: the backend is the application's alone; its own tests take one as a development dependency, never shipped.
  - **Standard**: —
  - **Code**: `crates/cygnus-core/Cargo.toml`, `tests/contracts/cargo-deps.sh`
  - **Test**: `tests/contracts/cargo-deps.sh`
- **FR-040** `[implemented]` — The system MUST check a server's certificate under the Web PKI only with the verifier the endpoint's backend gives, and refuse, naming it, a server that only the Web PKI could vouch for when the backend gives none — before any packet is sent to it.
  - **Standard**: [RFC-8446] §4.4.2 · [LIT-IROH] (clause not verified)
  - **Code**: `crates/cygnus-core/src/tls/relay.rs`, `crates/cygnus-core/src/tls/mod.rs`, `crates/cygnus-core/src/transport/endpoint.rs`
  - **Test**: `crates/cygnus-core/src/tls/tests.rs`, `crates/cygnus-core/src/transport/tests.rs`
- **FR-041** `[implemented]` — The system MUST keep the backend each endpoint is given to that endpoint, so that two endpoints in one process run different backends side by side; and set no cryptographic default for the whole process.
  - **Standard**: —
  - **Code**: `crates/cygnus-core/src/tls/mod.rs`, `crates/cygnus-core/src/transport/endpoint.rs`
  - **Test**: `crates/cygnus-core/src/tls/tests.rs`, `crates/cygnus-core/src/transport/tests.rs`
- **FR-042** `[implemented]` — The system MUST offer its sntrup761 + X25519 hybrid as a key exchange in a crate of its own, `cygnus-sntrup761`, apart from `cygnus-core` — which never depends on it —, for any backend to take through the key-exchange interface (FR-032): the two public shares concatenated, the session secret the sntrup761 secret followed by the X25519 one, under the TLS group number the backend gives it, every draw from the generator the endpoint hands it (FR-032); refusing a share that is not one, and an all-zero X25519 secret (AD-01, AD-02).
  - **Standard**: [NTRU-PRIME] · [SNTRUP-SSH] · [RFC-7748] §6.1 · [RFC-8446] §4.2.8 (clause not verified)
  - **Code**: `crates/cygnus-sntrup761/src/lib.rs`
  - **Test**: `crates/cygnus-sntrup761/src/tests.rs`, `crates/cygnus-sntrup761/tests/handshake.rs`
- **FR-043** `[implemented]` — The system MUST offer a backend on AWS-LC in a crate of its own, `cygnus-aws-lc`, apart from `cygnus-core` — which never depends on it —, implementing every interface of the backend (FR-032, FR-033, FR-037, FR-040) with what the constitution recommends and nothing else: the key exchanges X25519MLKEM768 and X25519, the cipher suites ChaCha20-Poly1305 and AES-256-GCM, and the AES-128-GCM of QUIC's Initial packets, each suite with its confidentiality and integrity limits; AWS-LC's checks of a server's certificate under the Web PKI, and its generator; X25519's private key drawn from the generator the endpoint hands it (FR-032), and X25519MLKEM768's secrets from AWS-LC's own (AD-12); one profile — X25519MLKEM768 then X25519, ChaCha20-Poly1305 then AES-256-GCM then AES-128-GCM — that an application names to take it, or lists of its own drawn from those, in its order, refused, naming why, when one is empty, names one twice, or leaves out AES-128-GCM; writing no primitive and no construction of its own, and taking the hybrid X25519MLKEM768 from the TLS library's AWS-LC group.
  - **Standard**: [LIT-AWS-LC] · [RFC-8446] §4.2.7 · [RFC-9001] §5.3, §6.6, Appendix A · [RFC-5869] Appendix A · [RFC-8439] (clause not verified)
  - **Code**: `crates/cygnus-aws-lc/src/lib.rs`
  - **Test**: `crates/cygnus-aws-lc/src/tests.rs`, `crates/cygnus-aws-lc/tests/handshake.rs`
- **FR-044** `[implemented]` — The system MUST keep what a connection holds to what the transport needs for it and what the windows let a peer leave unread: copy no message the application sends whole — lengths and the messages short enough to go with them gathered, 1 KiB at most a write, so that no length goes alone, and the rest written from the application's own bytes —; keep one watch of its own on each connection, not one per concern; and hold the peer's admitted chain once for the connection, shared by all that refer to it — so that a connection whose streams are written full one way holds no more than it holds idle and three times its connection window (SC-007, AD-08).
  - **Standard**: [RFC-9000] §4
  - **Code**: `crates/cygnus-core/src/transport/stream.rs`, `crates/cygnus-core/src/transport/mod.rs`, `crates/cygnus-core/src/transport/endpoint.rs`, `crates/cygnus-core/src/chain/mod.rs`
  - **Test**: `crates/cygnus-core/tests/memory.rs`, `crates/cygnus-core/src/transport/tests.rs`
- **FR-045** `[implemented]` — The system MUST offer a backend in Rust alone in a crate of its own, `cygnus-rustcrypto`, apart from `cygnus-core` — which never depends on it —, implementing the interfaces of the backend (FR-032, FR-033, FR-037) with the key exchanges and cipher suites FR-043 names and nothing else — X25519MLKEM768 and X25519; ChaCha20-Poly1305, AES-256-GCM and the AES-128-GCM of QUIC's Initial packets, each suite with its confidentiality and integrity limits —, FR-043's one profile, and lists of the application's own from those, refused alike; shipping no generator — the backend is built with the application's, and draws every secret of every key exchange from the generator the endpoint hands it: X25519's private key, and ML-KEM-768's key pair and encapsulation from the randomness FIPS 203 names, so that the same bytes give the same shares —; laying out X25519MLKEM768 as TLS-MLKEM fixes it — the ML-KEM-768 share before the X25519 one, and ML-KEM's secret before X25519's —, refusing a share of the wrong length, an encapsulation key that fails FIPS 203's check and an all-zero X25519 secret; giving no check of a server's certificate under the Web PKI, so that a relay it reaches is one declared by its key (FR-034, FR-040); and building with no standard library (AD-10, AD-11).
  - **Standard**: [LIT-RUSTCRYPTO] · [FIPS-203] · [TLS-MLKEM] · [RFC-7748] §6.1 · [RFC-8446] §4.2.7, §7.4.2 · [RFC-9001] §5.3, §5.4, §6.6, Appendix A · [RFC-5869] Appendix A · [RFC-8439] (clause not verified)
  - **Code**: `crates/cygnus-rustcrypto/src/lib.rs`, `crates/cygnus-rustcrypto/src/exchange.rs`, `crates/cygnus-rustcrypto/src/suite.rs`
  - **Test**: `crates/cygnus-rustcrypto/src/tests.rs`, `crates/cygnus-rustcrypto/tests/handshake.rs`
- **FR-046** `[implemented]` — The system MUST show an application how to draw every random byte of its program from its one generator — the backend's, and the transport's own draws through the one hook the transport's random-number library offers a program, set when the program is built — and prove it on every run of the tests: a program built with the hook set to a generator of the test's own, which its backend draws from too, dials, admits and exchanges messages on a stream, while that library has no other source and the test counts what it drew (AD-06).
  - **Standard**: [LIT-GETRANDOM] (clause not verified)
  - **Code**: `crates/cygnus-rustcrypto/README.md`, `crates/cygnus-core/src/random/mod.rs`, `tests/native.sh`
  - **Test**: `crates/cygnus-rustcrypto/tests/generator.rs`
- **FR-047** `[implemented]` — The system MUST keep two endpoints of one key in one process apart: each with its own options, admission policy, backend, relays, members' table and events, nothing one holds — its paths, the addresses it found, its relays, its records — reaching the other's dials or events; closing one leaving every connection of the other open; and another endpoint of the same key bound as soon as one has closed.
  - **Standard**: —
  - **Code**: `crates/cygnus-core/src/transport/endpoint.rs`, `crates/cygnus-core/src/transport/relays.rs`, `crates/cygnus-core/src/members/mod.rs`
  - **Test**: `crates/cygnus-core/src/transport/relayed.rs`
- **FR-048** `[implemented]` — The system MUST let the application dial a peer — on its protocol or the members' — starting from a round trip it measured before, over the same network, in place of the transport's default of 333 ms: the round trip the dial's loss recovery takes until it measures one, on each path the connection opens, taken as 1 ms when shorter and as 333 ms when longer; and tell the application the smoothed round trip of the path a connection uses now, to hand to a later dial.
  - **Standard**: [RFC-9002] §6.2.2 · [RFC-9002] §6.1.2
  - **Code**: `crates/cygnus-core/src/transport/mod.rs`, `crates/cygnus-core/src/transport/endpoint.rs`
  - **Test**: `crates/cygnus-core/src/transport/tests.rs`
- **FR-049** `[implemented]` — The system MUST end no connection and give up no path because a report that a datagram could not be delivered arrived — an ICMP or ICMPv6 destination unreachable, which anyone on the path can forge —, a peer that is gone being found by the connection's silence (FR-014); and tell the application, as a hint of the connection, of each such report that answers a datagram the connection sent, naming the peer and the path, changing nothing by itself — reports the transport as released does not read, so that none is told until cygnus's own client reads them (AD-13).
  - **Standard**: [RFC-8085] §5.2 · [RFC-4443] §3.1 · [RFC-792] p. 4
  - **Code**: `crates/cygnus-core/src/transport/endpoint.rs`
  - **Test**: `crates/cygnus-core/src/transport/tests.rs`
- **FR-050** `[implemented]` — The system MUST write, and every later release MUST accept, cygnus's bytes on a connection as the stable profile `cygnus-stable-v1` fixes them: the application protocol's name and version in the ALPN as `name/version`, the version in decimal digits, the dialing end's versions newest first, and the members' protocol at version 1 under its own name; the admission exchange on the first stream both ways, which the dialing end opens — each end's admission message, the byte `0x01`, the network's root key in 32 bytes, the chain's length in 2 bytes, big-endian, and the chain, then its verdict, the byte `0x02`, and the end of its half —; the codes an endpoint closes a connection with, with no reason — 0 for a normal end, the application's own below 2^32, and from 2^32: + 3 for a leaf not proven, + 5 for a garbled admission, + 6 for a late one, + 7 for a peer revoked, + 8 for a key not introduced (`specs/013-relays`, FR-023), + 0x100 for a message over the ceiling, + 0x10000 and the policy's code for the policy's refusal —; a stream's tag, the one byte the end that opens it writes first, then each message as its length in 4 bytes, big-endian, and its bytes, and bytes written as they are; and a datagram as the application's bytes, unframed. A change of any of them MUST come beside the profile, under a new version, never in its place; and the profile's bytes MUST be published as vectors in `cygnus-core`'s package, which every release checks. The transport's own protocol beneath cygnus's bytes — its paths, its frames, its relay protocol — is not in the profile while the transport is used as released (AD-14).
  - **Standard**: [RFC-7301] §3.1 · [RFC-9000] §2.1 · [RFC-9000] §19.19
  - **Code**: `crates/cygnus-core/src/transport/admit.rs`, `crates/cygnus-core/src/transport/stream.rs`, `crates/cygnus-core/src/transport/error.rs`, `crates/cygnus-core/vectors/stable-v1/transport.hex`
  - **Test**: `crates/cygnus-core/src/transport/tests.rs`, `crates/cygnus-core/src/vectors.rs`, `crates/cygnus-releases/tests/releases.rs`
- **FR-051** `[implemented]` — The system MUST never announce the QUIC bit's grease, MUST discard every packet whose fixed bit is clear, and MUST send every packet of its connections with the fixed bit set, as part of the stable profile (FR-050): a datagram with the bit clear is never one of an endpoint's connections, on the transport as released and on cygnus's own client.
  - **Standard**: [RFC-9287] §3 · [RFC-9000] §17.2 · [RFC-9000] §17.3
  - **Code**: `crates/cygnus-core/src/transport/endpoint.rs`
  - **Test**: `crates/cygnus-core/src/transport/tests.rs`
- **FR-052** `[implemented]` — The system MUST let the application dial a peer as a member of another network, naming that network's root: send it in the admission message in place of the node's own network (FR-004), and admit the peer only when it presents that same network and the policy admits it as one of it (`specs/003-membership`, FR-019); and dial a member an introducer introduced at the relay the introduction names (`specs/013-relays`, FR-024).
  - **Standard**: —
  - **Code**: `crates/cygnus-core/src/transport/mod.rs`, `crates/cygnus-core/src/transport/admit.rs`, `crates/cygnus-core/src/transport/endpoint.rs`
  - **Test**: `crates/cygnus-core/src/transport/introduced.rs`, `crates/cygnus-core/src/access/tests.rs`
- **FR-053** `[implemented]` — The system MUST, whenever the peer closes a connection with an application's close code — while it opens, at its admission, or once admitted —, hand the application that code whole, as the peer sent it, up to 2^62 − 1, in the error or the end it reports; and beside it the refusal the code names, when it is one of cygnus's own this release knows (FR-050). A code this release does not know — one a later release adds, or another implementation's — MUST reach the application as the peer's close with that code, never as a failure of this end, and never dropped, so that a refusal a later release adds reaches an older node whole. This end's own close MUST be told with the code it sent, as the peer is told it. A connection that ends while it opens with no such close — lost to silence, to a reset, to the transport's own close — MUST be reported as lost, never as the peer's refusal; the peer's refusal of a new connection before its handshake, as that refusal; and a TLS alert that ends the handshake, with its number and the side that sent it.
  - **Standard**: [RFC-9000] §19.19, §20.1, §20.2; [RFC-9001] §4.8 (clause not verified)
  - **Code**: `crates/cygnus-core/src/transport/error.rs`, `crates/cygnus-core/src/transport/admit.rs`, `crates/cygnus-core/src/transport/mod.rs`, `crates/cygnus-core/src/transport/endpoint.rs`
  - **Test**: `crates/cygnus-core/src/transport/tests.rs`, `crates/cygnus-core/src/transport/admit.rs`, `crates/cygnus-core/src/transport/introduced.rs`

### Key Entities

- **Endpoint**: one UDP port and one identity, from which a node dials and accepts.
- **Locator**: the IP address and port a peer is reached at — always both; never a name of the peer,
  which its key alone is (`specs/001-keys-and-identity`).
- **Network**: what a peer asks to be admitted to, named by the network's root key.
- **Connection**: a proven and admitted peer, an agreed version, streams and datagrams, until it ends.
- **Credentials**: the identity key and the chain whose leaf carries its public key.
- **Proven peer**: chain, key, network and group.
- **Cryptographic profile**: the key exchanges and the cipher suites an endpoint offers, in order —
  its backend's; the signature scheme is always Ed25519.
- **Cryptographic backend**: everything cryptographic an endpoint uses — its key exchanges, its cipher
  suites with the hashes of their key schedules, the Initial packets' AES-128-GCM, its verifier of
  servers' certificates and its generator —, which the application chooses, builds and plugs in;
  `cygnus-core` ships none; `cygnus-aws-lc` and `cygnus-rustcrypto` are ones an application may take (FR-043, FR-045). The identity's Ed25519 is not the backend's: it is `cygnus-core`'s own.
- **Admission policy**: what decides, from a proven key, its checked chain, the network it asks for,
  the use and the side, whether a peer is admitted, into which group, and whether it stays; the
  revocations and the access rules by default (`specs/003-membership`).
- **Stream**: a tagged, prioritized carrier, both ways or one way, of whole messages and of bytes read as
  they come.
- **Datagram**: an unreliable packet, delivered whole or not at all, sent and received several at once.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: Two endpoints on loopback open a connection, proven and admitted, in under 100 ms on a
  small host.
- **SC-002**: A key its network's table does not hold, dialed with no locator, fails in under one
  millisecond, with no packet sent.
- **SC-003**: A connection over the cap, a chain that fits no group, a message over the cap and a
  silent peer are each handled as this specification says in 100% of the tests.
- **SC-004**: `cygnus-core`'s dependency graph, outside its development dependencies, holds no
  implementation of a key exchange, a cipher, a hash of a key schedule or a random generator, and none
  of a signature scheme but the identity's Ed25519, beyond those the transport as released brings for
  its own values (AD-06), checked on every run of the contracts.
- **SC-006**: On the reference board (Raspberry Pi 4), on loopback, a 64 MiB body written as bytes on a
  one-way stream is read at 25 MiB/s or more by a reader that never holds more than 1 MiB of it at once,
  and a thousand datagrams of 1 000 bytes sent in one call are all sent, none dropped at the sender.
- **SC-007**: On loopback, with windows of 32 KiB per connection and 8 KiB per stream and four streams
  open on each connection, a connection whose four streams are written full one way — 64 KiB messages,
  the reader reading nothing — holds, both ends together, no more than the same connection holds opened
  and idle plus three times its connection window — the bytes the reader leaves unread, in the packets
  that carried them, and the sender's buffer of a burst, each a window and a little more —, every
  allocation counted; and what a connection holds opened and idle is measured and reported beside it
  (AD-08).
- **SC-005**: With the tests' backend, every key exchange it implements outside the lists an endpoint
  is given, offered alone by a peer, from either end, opens no connection, and every cipher suite
  outside them is never agreed — the two ends falling to the AES-128-GCM every backend gives
  (AD-05) —, in 100% of the tests.
- **SC-008**: With `cygnus-rustcrypto` and a generator that gives the bytes a test chooses, every key
  exchange it offers gives, from either end, the shares and the secret that published test vectors or an
  independent implementation give for the same bytes, and the same shares on every run, in 100%
  of the tests.
- **SC-009**: A program whose transport's random-number library has no source but the application's
  generator, set through its hook, completes a handshake, an admission and an exchange of messages on a
  stream, on every run of the tests.
- **SC-010**: Two endpoints of one key in one process: the one with a relay closed and bound again
  twice while the other holds four connections, which stay open, its events telling nothing of the
  other, in 100% of the tests.
- **SC-011**: On the reference board, on loopback, with every packet of the dialing end dropped for the
  first 50 ms of the dial, a dial from a round trip of 10 ms opens in under 500 ms, and one from no
  round trip in no less than 900 ms, in 100% of the tests.
- **SC-012**: A peer gone with no close, its kernel answering the connection's datagrams with "port
  unreachable", ends as silent no sooner than 1 s before the idle time, in 100% of the tests.
- **SC-013**: Every vector of the stable profile `cygnus-stable-v1` is read, validated and written
  again byte for byte by the release at hand, in 100% of the vectors; and every packet of a connection
  carried through a hop that reads them — at least 1 000 packets each way — has its fixed bit set.
- **SC-014**: Every code a peer closes a connection with — the application's own, each of cygnus's
  own, and one of cygnus's range no release names — reaches the application whole, with the refusal
  it names when there is one, in 100% of the closes tested, both while the connection opens and once
  it is admitted.

## Accepted Deviations

### AD-01 — sntrup761 from an implementation without a public audit

- **Standard**: [NTRU-PRIME] (clause not verified)
- **What the standard asks**: nothing about audits; constitution Principle IV asks for an audited implementation first
- **What the system does**: `cygnus-sntrup761` computes the post-quantum half of its sntrup761 + X25519 key exchange — a piece an application may put in its backend, never a default, and never in `cygnus-core` (FR-042) — with a Rust sntrup761 implementation that states it has had no security audit and makes no constant-time guarantee
- **Concept**: the post-quantum half is kept even unaudited, because the classical half alone falls to a quantum computer
- **Reason**: no audited implementation of sntrup761 is available to the workspace; the maintainer chose to keep the hybrid as a choice an application may make, a lattice of another construction than ML-KEM's, in a crate of its own
- **Goal**: sessions that stay secret against a future quantum computer, for an application that chooses this hybrid
- **How it reaches the goal**: the session secret depends on both halves, so breaking it takes breaking sntrup761 and X25519
- **Safeguard**: X25519 still protects the session if the sntrup761 implementation fails; the implementation is pinned to one reviewed version and tested against the published known answers; it lives in one crate, which `cygnus-core` never depends on, so no application compiles it unless it chooses it; the migration path is an audited post-quantum implementation, at the maintainer's decision

### AD-02 — The hybrid combiner and X25519 written in cygnus

- **Standard**: [SNTRUP-SSH] · [RFC-7748] §6.1 (clause not verified)
- **What the standard asks**: the hybrid model combines both secrets; X25519 refuses an all-zero shared secret
- **What the system does**: `cygnus-sntrup761` implements its sntrup761 + X25519 key exchange in cygnus's own code — the two shares concatenated, the secret the sntrup761 secret followed by the X25519 one, X25519 on an audited curve implementation's Montgomery ladder — rather than through an audited library's group (FR-042)
- **Concept**: a small, reviewed piece of glue between two primitives, instead of an unavailable audited hybrid
- **Reason**: no audited library offers the sntrup761 + X25519 group
- **Goal**: the hybrid key exchange in TLS 1.3, under a group number the application chooses — a private-use one, since no number is registered for this hybrid
- **How it reaches the goal**: the concatenated secret feeds TLS 1.3's key schedule, which hashes it with the transcript
- **Safeguard**: the code is short and tested with the RFC 7748 vectors, small-order keys are refused, and a handshake of two endpoints whose one key exchange it is agrees it; the migration path is an audited hybrid group, at the maintainer's decision

### AD-03 — A peer-to-peer transport and QUIC stack without a public audit

- **Standard**: [RFC-9000] · [RFC-9001] · [LIT-IROH] (clause not verified)
- **What the standard asks**: nothing about audits; constitution Principle IV asks for an audited implementation first
- **What the system does**: runs every connection on iroh and its QUIC implementation, neither of which has a public security audit, at a major version whose wire protocol is stable (FR-001)
- **Concept**: a maintained transport that already finds paths through NAT and between networks replaces a hand-written one, and is bounded and wrapped
- **Reason**: the maintainer chose iroh as the transport; no audited peer-to-peer transport or QUIC stack exists for the workspace's language
- **Goal**: direct connections between nodes wherever they are, found by key, with streams, datagrams and path migration
- **How it reaches the goal**: the transport's TLS is the audited one, given cygnus's own profile; cygnus admits every peer itself, right after the handshake, and bounds what a peer can make the endpoint hold (FR-004, FR-013)
- **Safeguard**: the transport is wrapped in one module and named nowhere else; no type of it reaches the application; advisories are tracked and the version raised; the migration path is an audited transport when one exists

### AD-05 — The transport and its TLS library as released

- **Standard**: [RFC-9001] §5.2 · [RFC-8446] §2.2, §4.1.1, §4.2.7, §4.2.9 (clause not verified)
- **What the standard asks**: QUIC protects its Initial packets with AES-128-GCM, a cipher apart from the suites TLS negotiates; TLS 1.3 lets a server issue tickets and accept early data, which constitution Principle VI forbids cygnus, and lets the server agree the client's order of suites and groups or its own
- **What the system does**: builds the transport and its TLS library from their crates.io releases unchanged (FR-002, FR-006, FR-034): the transport takes the Initial packets' AES-128-GCM from the backend's suites, so every backend gives it, and whether a session may agree it too is the backend's — where it puts it in its list (the maintainer, 2026-12-26); the TLS library's server agrees in the dialing end's order; one set of key exchanges and suites serves the peers and the transport's servers; and an accepting endpoint issues each peer it admits two tickets, kept by its TLS library for single use, and would take early data from a client that kept one
- **Concept**: the transport as everyone gets it from the public registry, with every setting it offers turned to the strictest
- **Reason**: the maintainer chose the transport as released: a crate on crates.io cannot carry its workspace's patches to those who build on it, and cygnus-core is built on from there; the release offers no setting for the Initial cipher, the server's order, the servers' set or the tickets an accepting end issues
- **Goal**: what each end's backend ranks first, a full handshake on every connection a node dials, and the transport's stock servers usable
- **How it reaches the goal**: an endpoint keeps no ticket, so it never resumes and never sends early data; an accepting end agrees nothing its own backend leaves out; two nodes whose backends give one order agree its first whichever end dials; the transport hands cygnus a connection only once its handshake is complete, and cygnus admits the peer before the application learns of it
- **Safeguard**: a session agrees AES-128-GCM only when a dialing end's backend ranks it above every suite the accepting end's shares, or when two backends share nothing else — a backend that wants it for the Initial packets alone lists it last; a ticket is single-use, issued only to a peer whose handshake proved its key, and resumes only that key, with a fresh key exchange (`psk_dhe_ke`); cygnus's own tests show on every run that the dialing end's order decides the key exchange and the suite, that two nodes of one order agree its first, that two peers sharing no other suite agree AES-128-GCM, and that no second connection of a node can start with early data; the migration path is cygnus's own client, which replaces the transport, or the transport offering these settings

### AD-06 — The transport's own random values and primitives

- **Standard**: [RFC-9000] §10.3 · [RFC-9001] §5.8 · [LIT-GETRANDOM] (clause not verified)
- **What the standard asks**: stateless reset tokens and connection IDs unpredictable to an outsider; constitution Principle III takes every primitive, and every random byte, from the application's backend, but the identity's Ed25519
- **What the system does**: lets the transport draw its connection IDs, path challenges, reset and token keys, and the identifiers of its hole punching and its relay transactions, from its own generator — seeded from the operating system, unless the program sets the hook of the transport's random-number library to a generator of its own, set when the program is built (FR-046) —; build them with its own primitives — BLAKE3 for its reset keys, the AES-128-GCM RFC 9001 fixes for a Retry packet's integrity tag —; sign its side of the handshake with its own copy of the identity's Ed25519 (FR-018; SC-004); and leave to the standard library and the runtime the few draws that protect no secret — the keys of their hash tables, the runtime's scheduling, the jitter of the transport's retries —, which they seed from the operating system whatever the hook says
- **Concept**: values internal to QUIC stay with the stack that uses them; the application decides where their randomness comes from, at the one place the stack lets it
- **Reason**: the transport as released offers no way to hand it the backend's generator or these constructions, only the hook its random-number library offers the whole program; iroh is the transport until cygnus's own client replaces it (the maintainer, 2026-12-26; the hook, 2026-12-31)
- **Goal**: every random byte of the program from the application's one generator, the transport's included, and every primitive from the backend
- **How it reaches the goal**: in part: a program that sets the hook draws the transport's secrets and identifiers from its own generator (FR-046); the hash tables' keys, the scheduling and the retries' jitter still come from the operating system, and the primitives stay the transport's
- **Safeguard**: none of these values protects application data, which the keys of the backend's key exchanges and suites protect; the transport sends no Retry (FR-018); the contract `tests/contracts/cargo-deps.sh` keeps every cryptographic backend out of `cygnus-core`'s own dependencies; a test proves on every run that a program whose transport's random-number library has no source but the hook still connects (SC-009); the migration path is cygnus's own client, which takes every random byte and every primitive from the backend
### AD-08 — The transport's memory as released

- **Standard**: [RFC-9000] §4 · [RFC-9001] §4.9.1, §4.9.2
- **What the standard asks**: flow control lets a receiver limit what it must hold of a peer's data (RFC 9000 §4); the keys of the Initial and Handshake packets are discarded once they are no longer needed, the Handshake keys when the handshake is confirmed (RFC 9001 §4.9); constitution Principle XV asks every bound fit for a small device
- **What the system does**: builds on the transport as released, which keeps for every connection state no setting reaches — the packet spaces of the Initial and Handshake packets after the handshake, tables kept per path for a connection that uses one, a transmit buffer grown to its largest burst and kept after its last send, channels and tasks of its own —: about 118 KiB for each end of an idle connection with four streams open, as an application measured it, against about 40 KiB with another QUIC stack; written full one way, beyond its idle state, the bytes a reader leaves unread and a tenth more of the packets that carried them, and the sender's transmit buffer grown to the burst a window allows, up to about 33 KiB (measured: 69 KiB at a window of 32 KiB, 175 KiB at 128 KiB); and, for each endpoint, a receive buffer of about 2.9 MiB, zero-filled and mostly not resident until traffic touches it, and a DNS cache of a fixed size
- **Concept**: the transport as everyone gets it from the public registry; cygnus's own share of a connection a few kilobytes
- **Reason**: the maintainer chose the transport as released, with no patch (the maintainer, 2026-12-30); the release offers no setting for these
- **Goal**: an idle connection end of at most about 40 KiB with four streams open, so that a board with 1 GB of memory holds 1 024 connections in about 40 MiB; and an endpoint a small board can size: its receive buffer set by the application, and no cache beyond what its relays need
- **How it reaches the goal**: cygnus copies no message a connection sends whole, keeps one watch of its own on each connection and holds the peer's chain once (FR-044); the windows bound what a connection holds beyond its idle state (SC-007); the cap on connections bounds the whole
- **Safeguard**: the memory test (`crates/cygnus-core/tests/memory.rs`) measures a connection idle and full on every run of the suite; the migration path is cygnus's own client, which drops the Initial and Handshake state once the handshake is confirmed, keeps a connection on one path without per-path tables, releases its transmit buffer when idle, carries a connection's events without channels of its own, and lets the application size the endpoint's receive buffer

### AD-09 — The transport's heartbeat as released

- **Standard**: [RFC-8085] §3.5 · [RFC-9308] §3.2 · [RFC-4787] §4.3
- **What the standard asks**: an application that keeps middlebox state alive SHOULD NOT send keep-alives more often than once every 15 s, SHOULD use longer intervals when possible, and is recommended to vary their timing slightly (RFC 8085 §3.5); for QUIC, 30 s may suit the public Internet with a NAT on the path, keep-alives sent more often than that over long idle periods are unproductive traffic and drain power-constrained devices, and idle timeouts under 30 s handle brief interruptions worse — what suits an application depending on its latency needs (RFC 9308 §3.2); a NAT's UDP mapping MUST NOT expire in less than two minutes (RFC 4787 §4.3, REQ-5), though many deployed middleboxes keep it for less
- **What the system does**: every connection, and each path it uses, hears from the endpoint every 5 s (FR-015) — the transport's heartbeat as released, which ignores a longer keep-alive for a path and ends a path left idle for 15 s
- **Concept**: the transport as everyone gets it from the public registry, its heartbeat fixed
- **Reason**: the maintainer chose the transport as released, with no patch (the maintainer, 2026-12-30); the release caps a path's keep-alive at 5 s and its idle time at 15 s
- **Goal**: a heartbeat the application sets for each endpoint — 15 s by default, the floor RFC 8085 sets, never less, longer when the application asks for it —, with jitter, and the connection's and the paths' idle times following it, always longer; and a heartbeat per path that adapts: shortened, never below 15 s, on a path that died because a NAT forgot its mapping, and lengthened again, up to the one the application set, while the path lasts (the maintainer, 2026-12-30)
- **How it reaches the goal**: not yet: a heartbeat of 5 s keeps a path through the shortest mapping timeouts deployed, at three times the packets of 15 s and five times those of 25 s — a cost on metered and satellite links, and across many connections on one node
- **Safeguard**: the idle time an application sets stays longer than the heartbeat, checked when the configuration is validated; the migration path is cygnus's own client, which takes the heartbeat from the configuration

### AD-10 — A backend of Rust alone, in part without a public audit

- **Standard**: [LIT-RUSTCRYPTO] · [FIPS-203] (clause not verified)
- **What the standard asks**: nothing about audits; constitution Principle IV asks for an audited implementation first
- **What the system does**: `cygnus-rustcrypto` computes ML-KEM-768 with RustCrypto's implementation, which says it has never been independently audited — its key pair from a seed and its encapsulation from given bytes, the latter an interface the crate marks as for those who know what they do —; X25519 with x25519-dalek over curve25519-dalek, a large part of which is formally verified, with no public audit of the release; and SHA-2, HMAC and HKDF with RustCrypto's implementations, which state no audit; its AEADs and ciphers — ChaCha20-Poly1305, AES-GCM, ChaCha20, AES — carry the one audit NCC Group made of them, with no significant finding (FR-045)
- **Concept**: one family of implementations, in the language alone, that builds with no standard library and takes every random byte from the caller — the transport already compiles part of it, ML-KEM among it
- **Reason**: an application must draw every secret from its own generator, and AWS-LC offers no supported way to hand ML-KEM its randomness (the maintainer, 2026-12-31: Q42); RustCrypto is cygnus's choice for a program with no standard library, so that a program carries one set of implementations, not two (the maintainer, 2026-12-31); no audited ML-KEM takes the caller's randomness in Rust alone
- **Goal**: a backend in which every secret comes from the application's generator, buildable down to a microcontroller (constitution, Principle XV), each piece audited
- **How it reaches the goal**: in part: the AEADs and ciphers are audited; the session secret of X25519MLKEM768 depends on both halves, so a fault of one alone does not give it away; X25519's curve arithmetic is in large part verified
- **Safeguard**: every primitive is tested against published or independent vectors — ML-KEM-768's key pairs and encapsulations against OpenSSL's, X25519 against RFC 7748's, the suites against RFC 9001's and against AWS-LC's output on the same bytes, the key schedules against RFC 5869's and OpenSSL's — and a handshake with `cygnus-aws-lc` on the other end agrees what both list, from either end (SC-008); the versions are pinned in the lock and raised only after the same tests; the crate lives apart, so no application compiles it unless it chooses it; the migration path is each piece's audited release, at the maintainer's decision
### AD-11 — The X25519MLKEM768 combination written in cygnus

- **Standard**: [TLS-MLKEM] · [RFC-7748] §6.1 · [RFC-8446] §7.4.2 (clause not verified)
- **What the standard asks**: the hybrid's client share is the ML-KEM-768 encapsulation key followed by the X25519 share, the server's the ML-KEM-768 ciphertext followed by its X25519 share, and the secret ML-KEM's followed by X25519's; X25519 refuses an all-zero shared secret
- **What the system does**: `cygnus-rustcrypto` lays the two halves side by side in its own code, as the draft fixes them, rather than through an audited library's group (FR-045)
- **Concept**: a small, reviewed piece of glue between two primitives, the layout the draft fixes and nothing more
- **Reason**: no audited library offers the hybrid group in Rust alone with every secret drawn from the caller's generator, and RustCrypto's ML-KEM offers none
- **Goal**: X25519MLKEM768 as every TLS 1.3 stack that speaks it agrees it
- **How it reaches the goal**: the concatenated secret feeds TLS 1.3's key schedule, which hashes it with the transcript
- **Safeguard**: the code is short; a share of the wrong length, an encapsulation key that fails FIPS 203's check and an all-zero X25519 secret are refused; a handshake with `cygnus-aws-lc`'s group, AWS-LC's own combination, agrees it from either end (SC-008); the migration path is an audited hybrid group that takes the caller's randomness, at the maintainer's decision

### AD-12 — `cygnus-aws-lc`'s hybrid draws from AWS-LC's generator

- **Standard**: [LIT-AWS-LC] · [FIPS-203] (clause not verified)
- **What the standard asks**: constitution Principle III takes every random byte from the generator the application gives the endpoint
- **What the system does**: `cygnus-aws-lc` draws X25519's private key from the generator the endpoint hands it, but takes X25519MLKEM768 from the TLS library's AWS-LC group, whose two halves AWS-LC draws from its own generator (FR-043)
- **Concept**: the AWS-LC backend as its library supports it
- **Reason**: AWS-LC computes an ML-KEM key pair or encapsulation from given randomness only through functions its own headers mark experimental, which its Rust bindings do not wrap; reaching them takes code outside the language's safety checks (the maintainer, 2026-12-31: Q42, `cygnus-rustcrypto` meets the requirement instead)
- **Goal**: every secret of the hybrid from the application's generator
- **How it reaches the goal**: not on AWS-LC; an application that needs it takes `cygnus-rustcrypto` (FR-045)
- **Safeguard**: AWS-LC's generator is the one its FIPS 140-3 validation covers; an application that names `cygnus-aws-lc`'s profile is told, by the crate's documentation, which secrets come from where; the migration path is AWS-LC's deterministic key generation and encapsulation reaching its Rust bindings as a supported interface

### AD-13 — The transport reads no report of a datagram not delivered

- **Standard**: [RFC-8085] §5.2 · [RFC-4443] §3.1 · [RFC-792] p. 4
- **What the standard asks**: an application can use the ICMP errors the UDP layer passes up; it SHOULD check that a report answers a datagram it actually sent, and its response SHOULD be robust to transient "unreachable" reports, which ought not to abort communication (RFC 8085 §5.2); a destination unreachable — ICMP type 3, ICMPv6 type 1 — reports a packet that could not be delivered, a closed port among the reasons (RFC 792, RFC 4443 §3.1)
- **What the system does**: the transport as released asks the kernel for no such report and reads none, so the application is told of none (FR-049); a peer whose process is gone is found when the connection's silence reaches its idle time
- **Concept**: the transport as everyone gets it from the public registry
- **Reason**: the maintainer chose the transport as released, with no patch (the maintainer, 2026-12-30); the maintainer chose to specify the hint now and hold it by this deviation (the maintainer, 2027-01-01: Q61)
- **Goal**: a hint of the connection for each destination unreachable the kernel reports for a datagram sent on one of its paths — checked against what was sent, naming the peer and the path, changing nothing by itself —, so that an application that already suspects a peer can act sooner than the idle time
- **How it reaches the goal**: not yet: a connection's silence ends it at the idle time the application sets
- **Safeguard**: since no report is read, a forged one can end nothing and move nothing (FR-049, SC-012); the migration path is cygnus's own client, which reads the socket's queue of errors

### AD-14 — The stable profile stops at the transport's own protocol

- **Standard**: [LIT-IROH] (clause not verified)
- **What the standard asks**: nothing of a profile that stays; FR-050 asks that every later release accept cygnus's bytes on a connection
- **What the system does**: the stable profile `cygnus-stable-v1` holds the bytes cygnus writes, and its vectors are checked by every release (FR-050, FR-051); the transport as released puts its own protocol beneath them — several paths at once, the frames that coordinate hole punching and the paths' changes, its relay protocol — and may change it between its releases, so two nodes of releases far apart may not reach each other where that protocol changed, through a relay above all
- **Concept**: the transport as everyone gets it from the public registry, whose own protocol is its maintainers' to change
- **Reason**: the maintainer chose to freeze cygnus's own bytes now and leave the paths and the relay hop to cygnus's own client (the maintainer, 2026-12-31: Q46), with no protocol name of the profile's own, which the transport as released could not use to turn its own protocol off (the maintainer, 2027-01-01: Q65)
- **Goal**: a profile that also holds what lies beneath cygnus's bytes — one path per connection, no frame of the transport's own, the relay hop —, so that a node back after years reaches a newer one through a relay too
- **How it reaches the goal**: not yet: two nodes reach each other directly over QUIC v1 and TLS 1.3, the standards' own, with cygnus's bytes unchanged; whatever the transport adds beneath is as its release has it
- **Safeguard**: the application's version agreement is in the profile (FR-050): two ends that share no version fail the handshake, before any byte of the application; the migration path is cygnus's own client, which adds a profile beside this one

## Assumptions

- The application gives credentials made externally, and the rules and lists of
  `specs/003-membership`.
- Without a relay of the network's own (`specs/013-relays`), a connection needs one end reachable: a
  public address, a port the router mapped, or the same local network.
- The endpoint tells the local network nothing. An application that finds peers there decides what it
  announces; `cygnus-vpn`'s way, egregora's beacon, is signed and encrypted under the network's key,
  and off by default (`specs/014-vpn`).

## Related Documentation

- [`docs/tls.md`](../../docs/tls.md) — the TLS profile and the hybrid key exchange
- [`docs/transport.md`](../../docs/transport.md) — the endpoint, admission, connections, streams, datagrams and keep-alive
- [`docs/admission.md`](../../docs/admission.md) — the admission policy: the candidate, refusals and their codes, the stack and the function policy
