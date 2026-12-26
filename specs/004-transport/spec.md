# Specification: Transport

**Domain**: `004-transport`

## Purpose and Scope

Two cygnus nodes talk over the connections of a peer-to-peer transport, iroh's protocol: QUIC whose
handshake is mutual TLS 1.3 with raw public keys, a cipher suite and a key exchange — cygnus's default
profile, those the application chose, its closed profile, or the application's own — and one signature
scheme, Ed25519. The cryptography is the build's choice too: the default backend, AWS-LC's, is compiled
only into a build that asks for it, and a build without it carries only what cygnus writes itself and
what the application plugs in.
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
on; contacting nothing unwritten; the TLS profile: the default, the key exchanges and cipher suites an
instance may choose, the closed profile, and the interfaces of an application's own; the cryptographic
backend a build compiles, and a build with none; the cryptography kept to each endpoint; credentials; admission right after
the handshake, the network named inside it, and the interface of an admission policy; the protocol
name and its version; streams, messages and datagrams; limits and deadlines; keep-alive; the
randomness of the handshake; how a connection ends; what the application sees of a connection.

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
| `RFC-8446` | TLS 1.3: version, suite, groups, mutual authentication |
| `RFC-7250` | Raw public keys in the TLS handshake |
| `RFC-9325` | Secure configuration of TLS |
| `RFC-7301` | The application protocol, and its version, each use names |
| `RFC-8439` | ChaCha20-Poly1305 |
| `NTRU-PRIME` | sntrup761 |
| `SNTRUP-SSH` | The model of the sntrup761 + X25519 hybrid |
| `RFC-7748` | X25519 |
| `RFC-8032` | Ed25519 |
| `RFC-6887` | Asking the local router for a port mapping |
| `RFC-8085` | Keep-alive pacing for NAT bindings |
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

### User Story 3 - Messages on streams, packets as datagrams (Priority: P1)

The application opens tagged streams that carry whole messages, by priority, and sends datagrams that
carry packets without retransmission.

**Why this priority**: streams carry control, datagrams carry the tunnel's packets.

**Independent Test**: send messages on two streams of different priority and datagrams at once; see
whole messages arrive and datagrams arrive or be lost whole.

**Acceptance Scenarios**:

1. **Given** a message under the size cap, **When** it is sent, **Then** it arrives whole, never split
2. **Given** a message over the cap, **When** it is sent, **Then** it is refused without sending, naming
   the size and the cap
3. **Given** a datagram over the path's current maximum, **When** it is sent, **Then** it is refused,
   naming the maximum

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

### User Story 7 - The cryptography an application builds in (Priority: P1)

An application builds cygnus without its default backend, so that AWS-LC is never compiled into it, and
gives its own key exchange and cipher suite — or takes cygnus's closed profile: one key exchange, one
cipher, one signature scheme, and nothing else ever agreed with a peer.

**Why this priority**: an application may have to show that no other cryptography is in its binary —
a closed list it is held to —, may run where AWS-LC cannot be built — a microcontroller (constitution,
Principle XV) —, or may trust its own implementations over cygnus's backend.

**Independent Test**: build without the default backend and list the dependency graph: no AWS-LC in
it. Connect two endpoints of the closed profile, and see them agree its key exchange and its cipher;
then offer one of them, from either end, only other key exchanges or only other suites, and see no
connection open.

**Acceptance Scenarios**:

1. **Given** a build without the default backend, **When** its dependency graph is listed, **Then**
   AWS-LC is not in it
2. **Given** that build, and a key exchange and a cipher suite of the application's own, **When** two
   endpoints connect, **Then** they agree those
3. **Given** two endpoints of the closed profile, **When** either dials the other, **Then** they agree
   sntrup761 + X25519 and ChaCha20-Poly1305
4. **Given** an endpoint of the closed profile, **When** a peer that offers only other key exchanges, or
   only other cipher suites, dials it or is dialed by it, **Then** no connection opens
5. **Given** two endpoints in one process, one of the default profile and one of the closed, **When**
   each connects to a peer of its own profile, **Then** each agrees its own profile's key exchange and
   cipher

### Edge Cases

- A chain message larger than its bound, or one that does not arrive within the opening deadline,
  closes the connection as refused.
- A connection whose peer its admission policy revokes mid-stream ends at once, as revoked, whatever it
  was sending.
- A configuration that names a key exchange or a cipher suite the build does not carry — one of the
  default backend's, in a build without it — is refused at its path, naming it, before any endpoint is
  built.
- A relay vouched for only by the Web PKI, in a build without the default backend and with no
  verifier of the application's, is refused, naming it, before any packet is sent to it.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001** `[implemented]` — The system MUST offer an endpoint bound to one UDP address and port — an unspecified address meaning every IPv6 and IPv4 address of the host —, from which the application dials a peer by its public key, at the IP addresses and ports it gives — always both, never an address alone, since every node may listen on a port of its own — or at those FR-025 names, and accepts whoever dials; says the IP addresses and ports it listens on; and closes.
  - **Standard**: [RFC-9000] §5 (clause not verified)
  - **Code**: `crates/cygnus-core/src/transport/endpoint.rs`
  - **Test**: `crates/cygnus-core/src/transport/tests.rs`
- **FR-002** `[implemented]` — The system MUST open every connection between peers with the TLS 1.3 handshake inside QUIC version 1, each end proving its Ed25519 key as a raw public key, with no certificate in the handshake; offer exactly the key exchanges and the cipher suites the instance is configured with, in its order of preference, and agree the first both ends support, in the dialing end's order — by default X25519MLKEM768, the session secret depending on both its halves, then X25519, and ChaCha20-Poly1305, then AES-256-GCM, then AES-128-GCM —, agreeing nothing the accepting end's lists leave out and refusing a peer that offers none of its key exchanges; and protect the Initial packets as QUIC fixes them, with AES-128-GCM, which the instance's suites therefore always hold, refusing a configuration whose suites leave it out (AD-05).
  - **Standard**: [RFC-8446] §4.2.7 · [RFC-7250] §4.1 · [RFC-9001] §5 · [RFC-8439] §2.8 · [NTRU-PRIME] · [RFC-7748] §5 (clause not verified)
  - **Code**: `crates/cygnus-core/src/tls/mod.rs`, `crates/cygnus-core/src/tls/kx.rs`, `crates/cygnus-core/src/transport/endpoint.rs`, `crates/cygnus-core/src/config/mod.rs`
  - **Test**: `crates/cygnus-core/src/tls/tests.rs`, `crates/cygnus-core/src/tls/kx/tests.rs`, `crates/cygnus-core/src/transport/tests.rs`, `crates/cygnus-core/src/config/tests.rs`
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
- **FR-010** `[implemented]` — The system MUST let either end of a connection open bidirectional streams, each beginning with a one-byte tag the opening end writes and the other end receives when accepting it; cap at the number the application gives the streams the peer keeps open at once, besides the one admission uses; and, when more than one stream has something to send, send first the one with the higher priority the application gave it.
  - **Standard**: [RFC-9000] §4.6 (clause not verified)
  - **Code**: `crates/cygnus-core/src/transport/mod.rs`, `crates/cygnus-core/src/transport/stream.rs`
  - **Test**: `crates/cygnus-core/src/transport/tests.rs`
- **FR-011** `[implemented]` — The system MUST carry whole messages on a stream, each preceded by its length; send in one write all the messages the application gives at once; hand a message to the application only when it has arrived whole, and the end when the peer finishes the stream; refuse, sending nothing, a message larger than the cap the application gives, naming the size and the cap; and end the connection that receives a message larger than that cap.
  - **Standard**: [NIST-800-53] SI-10 (clause not verified)
  - **Code**: `crates/cygnus-core/src/transport/stream.rs`
  - **Test**: `crates/cygnus-core/src/transport/tests.rs`
- **FR-012** `[implemented]` — The system MUST let either end of a connection send and receive unreliable datagrams on it once it is admitted, each delivered whole or not at all; refuse a datagram larger than the connection's current maximum, naming the maximum; tell the application that maximum as it changes; and bound what it holds of datagrams received and not yet taken.
  - **Standard**: [RFC-9221] §5 (clause not verified)
  - **Code**: `crates/cygnus-core/src/transport/mod.rs`, `crates/cygnus-core/src/transport/endpoint.rs`
  - **Test**: `crates/cygnus-core/src/transport/tests.rs`
- **FR-013** `[implemented]` — The system MUST cap the endpoint's connections at the number the application gives, counting the open ones and the ones opening; refuse the one over the cap before the handshake, telling the application of each refused dial once; give up an opening — handshake and admission — that does not end within the deadline the application gives; and bound what it holds of connections still on their way in.
  - **Standard**: [NIST-800-53] SC-5 · [RFC-9000] §8.1 (clause not verified)
  - **Code**: `crates/cygnus-core/src/transport/mod.rs`, `crates/cygnus-core/src/transport/endpoint.rs`
  - **Test**: `crates/cygnus-core/src/transport/tests.rs`
- **FR-014** `[implemented]` — The system MUST end a connection on which nothing arrives for the idle time the application gives; let the application close a connection with a code; and say how every connection ended — by silence, by a close with its code and the side that closed, by a revocation, or by a failure.
  - **Standard**: [RFC-9000] §10.1 (clause not verified)
  - **Code**: `crates/cygnus-core/src/transport/mod.rs`, `crates/cygnus-core/src/transport/endpoint.rs`
  - **Test**: `crates/cygnus-core/src/transport/tests.rs`, `crates/cygnus-core/tests/simulated.rs`
- **FR-015** `[implemented]` — The system MUST keep every connection, and each path it uses, alive with signs of life every 5 s — the transport's heartbeat, below the shortest common NAT binding timeout —, so that a connection ends as silent only when its peer is gone or unreachable.
  - **Standard**: [RFC-9000] §10.1.2 · [RFC-8085] §3.5 (clause not verified)
  - **Code**: `crates/cygnus-core/src/transport/endpoint.rs`
  - **Test**: `crates/cygnus-core/tests/simulated.rs`
- **FR-018** `[implemented]` — The system MUST draw every random value of the TLS handshake — its random fields, and the key shares and encapsulation of cygnus's own sntrup761 + X25519 group — from the randomness interface (`specs/001-keys-and-identity`); the key shares of the backend's own groups come from the backend's generator (AD-07), those of an application's own key exchange from whatever it draws from, and the transport's own random values from its generator (AD-06); and issue no address-validation token and send no Retry.
  - **Standard**: [RFC-8446] §4.1.2 · [RFC-9000] §8.1 (clause not verified)
  - **Code**: `crates/cygnus-core/src/tls/mod.rs`, `crates/cygnus-core/src/transport/endpoint.rs`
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
- **FR-031** `[implemented]` — The system MUST offer as the instance's key exchanges every TLS 1.3 group its cryptographic backend implements — X25519MLKEM768, SecP256r1MLKEM768, MLKEM768, MLKEM1024, X25519, secp256r1 and secp384r1 — and its own sntrup761 + X25519 hybrid, under the group number the instance is configured with, the private-use number 0xFE31 by default; and as its cipher suites every TLS 1.3 suite the backend implements — ChaCha20-Poly1305, AES-256-GCM and AES-128-GCM.
  - **Standard**: [RFC-8446] §4.2.7, §B.4 · [TLS-MLKEM] · [FIPS-203] (clause not verified)
  - **Code**: `crates/cygnus-core/src/tls/mod.rs`, `crates/cygnus-core/src/config/mod.rs`
  - **Test**: `crates/cygnus-core/src/tls/tests.rs`, `crates/cygnus-core/src/transport/tests.rs`
- **FR-032** `[implemented]` — The system MUST let the application plug in a key exchange of its own, through an interface cygnus declares — one that names its TLS group number, starts an exchange with a public share, completes it with the peer's share into a secret, and refuses a share that is not one —, and use it as it uses a built-in one, under the number it names, with no type of the TLS library in the interface.
  - **Standard**: [RFC-8446] §4.2.8 (clause not verified)
  - **Code**: `crates/cygnus-core/src/tls/custom.rs`, `crates/cygnus-core/src/tls/mod.rs`
  - **Test**: `crates/cygnus-core/src/tls/tests.rs`, `crates/cygnus-core/src/transport/tests.rs`
- **FR-033** `[implemented]` — The system MUST let the application plug in a cipher suite of its own, through an interface cygnus declares — one that names its TLS suite number and the hash of its key schedule, seals and opens a packet under a key and a nonce, and gives QUIC's header-protection mask from a key and a sample —, and use it as it uses a built-in one, with no type of the TLS library in the interface.
  - **Standard**: [RFC-8446] §5.2, §B.4 · [RFC-9001] §5.3, §5.4 (clause not verified)
  - **Code**: `crates/cygnus-core/src/tls/custom.rs`, `crates/cygnus-core/src/tls/mod.rs`
  - **Test**: `crates/cygnus-core/src/tls/tests.rs`, `crates/cygnus-core/src/transport/tests.rs`
- **FR-034** `[implemented]` — The system MUST speak to the transport's servers — relays, their address discovery, DNS over HTTPS — with the key exchanges and cipher suites the instance is configured with for its peers, the transport taking one set for both, and check each server's certificate under the Web PKI with every signature scheme the backend implements — or, for a relay declared by its Ed25519 key or announced by the network (`specs/013-relays`, FR-001), by that key alone: the certificate's key is it and signs the handshake, and nothing else the certificate says is read —, while a peer's proof stays Ed25519 alone; so that an endpoint works with the transport's stock relays, which agree X25519 where they have no post-quantum group.
  - **Standard**: [RFC-8446] §4.2.3, §4.2.7 · [LIT-IROH] (clause not verified)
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

- **FR-037** `[pending]` — The system MUST compile its default cryptographic backend, AWS-LC's (FR-031), only into a build that asks for it — the default build does — and build without it, compiling then no part of AWS-LC: offer, in such a build, only the key exchanges and cipher suites cygnus implements itself and those the application plugs in (FR-032, FR-033), and refuse a configuration that names a key exchange or a suite the build does not carry, naming it.
  - **Standard**: [RFC-8446] §4.2.7, §B.4 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-038** `[pending]` — The system MUST carry, in a build without the default backend, the rest of what a handshake needs, written in Rust alone: the hash, the keyed hash and the key derivation of the key schedule — SHA-256 and SHA-384, as TLS 1.3's suites fix them —, the check of a peer's Ed25519 proof, and the protection of QUIC's Initial packets with AES-128-GCM; drawing every random value it needs through the randomness interface (FR-018); so that such a build, given a key exchange and a cipher suite, completes a handshake.
  - **Standard**: [RFC-8446] §7.1 · [RFC-9001] §5.2 · [RFC-8032] §5.1.7 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-039** `[pending]` — The system MUST offer a **closed profile** — cygnus's sntrup761 + X25519 its only key exchange (FR-031), ChaCha20-Poly1305 its only cipher suite, Ed25519 its only proof —, carried by a build without the default backend [NEEDS CLARIFICATION: does the closed profile leave out only AWS-LC, or every cryptographic code not written in Rust — C and assembly too, whichever library carries it?], under which an endpoint agrees with a peer nothing outside it, whichever end dials: a peer that offers only other key exchanges, or only other cipher suites, is refused at the handshake, and AES-128-GCM protects QUIC's Initial packets and never a session.
  - **Standard**: [RFC-8446] §4.2.7, §B.4 · [RFC-8439] §2.8 · [NTRU-PRIME] · [SNTRUP-SSH] · [RFC-9001] §5.2 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-040** `[pending]` — The system MUST, in a build without the default backend, check a relay declared by its Ed25519 key or announced by its network (`specs/013-relays`, FR-001) by that key alone, as in every build (FR-034); check a relay under the Web PKI only with a verifier the application gives, refusing such a relay, naming it, when none is given; and, under the closed profile, speak to relays [NEEDS CLARIFICATION: with its own key exchange alone, so that it reaches only relays that speak sntrup761 + X25519, or also with X25519 alone toward relays — never toward a peer —, so that the transport's stock relays, which have no sntrup761 group, still serve it?].
  - **Standard**: [RFC-8446] §4.4.2 · [LIT-IROH] (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-041** `[pending]` — The system MUST keep the cryptography each endpoint is given to that endpoint — the backend's or the application's key exchanges and suites, its profile, its relays' verifier —, so that two endpoints in one process run different profiles side by side; and set no cryptographic default for the whole process.
  - **Standard**: —
  - **Code**: —
  - **Test**: —

### Key Entities

- **Endpoint**: one UDP port and one identity, from which a node dials and accepts.
- **Locator**: the IP address and port a peer is reached at — always both; never a name of the peer,
  which its key alone is (`specs/001-keys-and-identity`).
- **Network**: what a peer asks to be admitted to, named by the network's root key.
- **Connection**: a proven and admitted peer, an agreed version, streams and datagrams, until it ends.
- **Credentials**: the identity key and the chain whose leaf carries its public key.
- **Proven peer**: chain, key, network and group.
- **Cryptographic profile**: the key exchanges and the cipher suites an endpoint offers, in order —
  cygnus's default, those the application chose, the closed profile, or the application's own; the
  signature scheme is always Ed25519.
- **Cryptographic backend**: the implementation of the key exchanges and cipher suites a build
  compiles — AWS-LC's by default —, or none, when the application gives its own.
- **Closed profile**: sntrup761 + X25519, ChaCha20-Poly1305 and Ed25519, and nothing else agreed with a
  peer.
- **Admission policy**: what decides, from a proven key, its checked chain, the network it asks for,
  the use and the side, whether a peer is admitted, into which group, and whether it stays; the
  revocations and the access rules by default (`specs/003-membership`).
- **Stream**: a tagged, prioritized, bidirectional carrier of whole messages.
- **Datagram**: an unreliable packet, delivered whole or not at all.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: Two endpoints on loopback open a connection, proven and admitted, in under 100 ms on a
  small host.
- **SC-002**: A key its network's table does not hold, dialed with no locator, fails in under one
  millisecond, with no packet sent.
- **SC-003**: A connection over the cap, a chain that fits no group, a message over the cap and a
  silent peer are each handled as this specification says in 100% of the tests.
- **SC-004**: A build without the default backend holds no part of AWS-LC in its dependency graph,
  checked on every run of the contracts.
- **SC-005**: Under the closed profile, every key exchange and every cipher suite cygnus knows outside
  it, offered alone by a peer, from either end, opens no connection, in 100% of the tests.

## Accepted Deviations

### AD-01 — sntrup761 from an implementation without a public audit

- **Standard**: [NTRU-PRIME] (clause not verified)
- **What the standard asks**: nothing about audits; constitution Principle IV asks for an audited implementation first
- **What the system does**: computes the post-quantum half of cygnus's own sntrup761 + X25519 group — an option the application may choose, never the default (FR-031) — with a Rust sntrup761 implementation that states it has had no security audit and makes no constant-time guarantee
- **Concept**: the post-quantum half is kept even unaudited, because the classical half alone falls to a quantum computer
- **Reason**: no audited implementation of sntrup761 is available to the workspace; the maintainer chose to keep the hybrid as a choice beside the default, a lattice of another construction than ML-KEM's
- **Goal**: sessions that stay secret against a future quantum computer
- **How it reaches the goal**: the session secret depends on both halves, so breaking it takes breaking sntrup761 and X25519
- **Safeguard**: X25519 still protects the session if the sntrup761 implementation fails; the implementation is pinned to one reviewed version and tested against the published known answers; it lives in one module, and the migration path is an audited post-quantum backend, at the maintainer's decision

### AD-02 — The hybrid combiner and X25519 written in cygnus

- **Standard**: [SNTRUP-SSH] · [RFC-7748] §6.1 (clause not verified)
- **What the standard asks**: the hybrid model combines both secrets; X25519 refuses an all-zero shared secret
- **What the system does**: implements its sntrup761 + X25519 option in cygnus's own code — the two shares concatenated, the secret the sntrup761 secret followed by the X25519 one, X25519 on an audited curve implementation's Montgomery ladder — rather than through an audited library's group (FR-031)
- **Concept**: a small, reviewed piece of glue between two primitives, instead of an unavailable audited hybrid
- **Reason**: no audited library offers the sntrup761 + X25519 group
- **Goal**: the hybrid key exchange in TLS 1.3, under a group number only cygnus nodes speak — configurable, private-use by default, since no number is registered for this hybrid
- **How it reaches the goal**: the concatenated secret feeds TLS 1.3's key schedule, which hashes it with the transcript
- **Safeguard**: the code is short and tested with the RFC 7748 vectors, small-order keys are refused, and the migration path is an audited hybrid group, at the maintainer's decision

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
- **What the system does**: builds the transport and its TLS library from their crates.io releases unchanged (FR-002, FR-006, FR-034): the transport takes the Initial packets' AES-128-GCM from the instance's suites, so every list holds it, last by default, and two peers that share no other suite agree it; the TLS library's server agrees in the dialing end's order; one set of key exchanges and suites serves the peers and the transport's servers; and an accepting endpoint issues each peer it admits two tickets, kept by its TLS library for single use, and would take early data from a client that kept one
- **Concept**: the transport as everyone gets it from the public registry, with every setting it offers turned to the strictest
- **Reason**: the maintainer chose the transport as released: a crate on crates.io cannot carry its workspace's patches to those who build on it, and cygnus-core is built on from there; the release offers no setting for the Initial cipher, the server's order, the servers' set or the tickets an accepting end issues
- **Goal**: what each end ranks first between two nodes of the default profile, a full handshake on every connection a node dials, and the transport's stock servers usable
- **How it reaches the goal**: an endpoint keeps no ticket, so it never resumes and never sends early data; an accepting end agrees nothing its own lists leave out; the default profile ranks the post-quantum hybrid and ChaCha20-Poly1305 first, so two nodes of it agree them whichever end dials; the transport hands cygnus a connection only once its handshake is complete, and cygnus admits the peer before the application learns of it
- **Safeguard**: AES-128-GCM is agreed only when a dialing application ranks it above every suite the accepting end shares, or when two applications chose lists with nothing else in common; a ticket is single-use, issued only to a peer whose handshake proved its key, and resumes only that key, with a fresh key exchange (`psk_dhe_ke`); cygnus's own tests show on every run that two nodes of the default profile agree the post-quantum hybrid whichever end dials, that the dialing end's order decides the key exchange and the suite, that two peers sharing no other suite agree AES-128-GCM, and that no second connection of a node can start with early data; the migration path is the transport offering these settings, raised upstream at the maintainer's decision

### AD-06 — The transport's own random values and keys

- **Standard**: [RFC-9000] §10.3 (clause not verified)
- **What the standard asks**: stateless reset tokens and connection IDs unpredictable to an outsider; constitution Principle III draws every random byte through cygnus's randomness interface and keeps to its list of primitives
- **What the system does**: lets the transport draw its connection IDs, path challenges and reset and token keys from its own generator, seeded by the operating system, and build them with its own primitives (FR-018)
- **Concept**: values internal to QUIC stay with the stack that uses them
- **Reason**: the transport offers no way to supply its generator or its key constructions
- **Goal**: QUIC's own secrets unpredictable to an outsider
- **How it reaches the goal**: the transport's generator is seeded by the operating system's
- **Safeguard**: none of these values protects application data, which the TLS keys — drawn through the interface — protect; the migration path is a transport that takes its generator from the application

### AD-07 — The backend's own draws for the key shares of its groups

- **Standard**: [RFC-4086] · [RFC-8446] §4.2.8 (clause not verified)
- **What the standard asks**: key shares unpredictable to anyone; constitution Principle III draws every random byte through cygnus's randomness interface
- **What the system does**: lets the cryptographic backend generate the ephemeral keys of its own groups — X25519MLKEM768, the default, among them — from its own generator, seeded by the operating system, not from the randomness interface (FR-018)
- **Concept**: a validated implementation keeps the keys it generates inside itself, from its own generator
- **Reason**: the backend offers no way to supply the generator of its key generation, and the maintainer chose it as the default profile's implementation, formally verified and validated
- **Goal**: key shares unpredictable to anyone, from a generator inside a validated module
- **How it reaches the goal**: AWS-LC's generator, seeded by the operating system, is part of the module its FIPS 140-3 validation covers
- **Safeguard**: the handshake's random fields still come from the randomness interface; an application that wants every draw through its own generator chooses cygnus's sntrup761 + X25519 group, or plugs in a key exchange of its own (FR-032); the migration path is a backend that takes the generator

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
