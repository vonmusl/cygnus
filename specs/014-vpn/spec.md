# Specification: VPN

**Domain**: `014-vpn`

## Purpose and Scope

`cygnus-vpn` is the application this repository builds on `cygnus-core`, the command `cygnus`. It reads the
operator's configuration from files, opens one endpoint for each local member of each network, and
carries IPv6 packets between a tunnel device and the admitted peers of each network, as datagrams on
the connection between the two ends. An identity — a key file — may belong to several networks, and a
network may hold several local identities. Every packet that leaves a tunnel is checked against its
sender's proven address and the routes declared behind it; a packet to an address no rule lets the
node reach is answered at once. The configuration is one block grammar, whether it is kept in one file
or in many, and the tools check it, show it, format it and explain its verdicts. Each network's members'
records and revocation lists are replicated among its members with merkv over egregora, on connections
`cygnus-core` admitted, each network's table a merkv collection held in memory, the store
`cygnus-core`'s table lives in (`specs/007-lookup`, FR-021). A network can live on a local network
alone, with no relay and no Internet.

`cygnus-vpn` is also where a key becomes an IPv6 address. `cygnus-core` names every node by its key
alone (constitution, Principle VII); `cygnus-vpn` gives each key its names — Yggdrasil's derivation: an
identifier, an address under the network's prefix octet, a /64 subnet and a UUID —, which carry the
key's own leading bits, convert into one another without loss, and each give those bits back as a
partial key; and it finds a member's whole key from its address in the network's table.

**In scope**: the configuration files — their grammar, includes, named objects and collections, the
levels relays and rules are given at, the relay server's block —; key files; the command line —
`init`, `check`, `show`, `fmt`, `explain`, `chain inspect`, `run` —; reloading; the log of refusals;
an endpoint per member; prefix octets per network; the tunnel device; forwarding by exact match;
routes behind a peer; checking every packet's source; the packet size, the answer to a packet too big
and to one refused; the first packets of a tunnel; connections kept warm; names; batching; events; the
local-network profile; replicating each network's records and revocation lists, and the overlay that
carries them; the names a key gives — identifier, address, subnet, UUID, partial key —, their text forms
and the conversions between them, the prefix octet addresses are placed under, and finding a member's
key from its address.

**Out of scope**: the mechanisms of `cygnus-core` (`specs/001-keys-and-identity` to `specs/013-relays`);
merkv's and egregora's own mechanisms, each specified in its own repository;
filtering by port or protocol, which is the host firewall's; private keys sealed under a passphrase;
other operating systems than Linux.

## Normative References

| ID | What it governs in this domain |
|---|---|
| `RFC-8200` | The IPv6 packet the tunnel carries, and the minimum link MTU of 1 280 bytes |
| `RFC-4443` | The ICMPv6 answers to a packet too big and to a destination refused |
| `RFC-9221` | The datagrams that carry tunnelled packets |
| `RFC-4291` | The text form of addresses and routes in the configuration, and the ranges a prefix octet may not take |
| `RFC-4193` | The fd00::/8 range an address and a subnet live in by default |
| `RFC-9562` | The version 8 UUID a key gives, and its `urn:uuid:` form |
| `LIT-YGGDRASIL-ADDRESS` | The derivation of the identifier, the subnet and the partial key from a key |
| `LIT-YGGDRASIL` | Finding a node's whole key from its address |
| `RFC-5958` | The PKCS #8 key files an identity is read from |
| `RFC-7468` | The PEM text of those files |
| `NIST-800-53` | Least functionality, audit records of refusals, input validation, error handling |
| `LIT-MERKV` | The store each network's records and revocation lists are kept and replicated in |
| `LIT-EGREGORA` | The overlay that carries the replication among a network's members |

## User Scenarios & Testing *(mandatory)*

### User Story 1 - A private network from one file (Priority: P1)

An operator makes a root and a chain for each machine with the repository's tooling, runs `cygnus init`,
names the root and the key files, and starts `cygnus run` on two machines. Each reaches the other's
address; nobody else does.

**Why this priority**: it is the VPN.

**Independent Test**: in two containers on separate networks, with a relay of the network's own in a
third, write one file each from `cygnus init`; run `cygnus check`, then `cygnus run`; ping each address from
the other machine; ping from a third machine outside the root and see it refused.

**Acceptance Scenarios**:

1. **Given** two members of one root, each with a file allowing the root in, out and for control,
   **When** both run, **Then** each reaches the other's address
2. **Given** a configuration with any error, **When** `cygnus check` or `cygnus run` reads it, **Then** it
   is refused, naming the file and the line

---

### User Story 2 - One configuration in many files, the same result (Priority: P1)

An operator splits a large configuration into a file per relay, per network, per group of members and
per set of rules. `cygnus show` gives exactly what the single file gave.

**Why this priority**: small networks fit one file, large ones do not, and neither should behave
differently.

**Independent Test**: write the same configuration as one file and as eight; compare the output of
`cygnus show` for both; rename the eight files and compare again.

**Acceptance Scenarios**:

1. **Given** a configuration split over included files, **When** it is read, **Then** it is the same as
   the one file it was split from, whatever the files' names and order
2. **Given** a network defined in two files, **When** it is read, **Then** it is refused, naming both
   places

---

### User Story 3 - Packets go only where rules let them, from whom they claim (Priority: P1)

A peer sends a packet whose source is another member's address; it is dropped. An application sends a
packet to an address no rule lets the node reach; it fails at once instead of waiting.

**Why this priority**: an allowed peer must not speak as another, and a refused destination must not
cost a timeout.

**Independent Test**: from a member, inject a packet with a forged source into the tunnel; see it
dropped and logged; open a TCP connection to an address no rule allows and see it fail within one
millisecond, with an ICMPv6 answer.

**Acceptance Scenarios**:

1. **Given** a packet from a peer whose source is neither its address, its subnet, nor in its declared
   routes, **When** it arrives, **Then** it is dropped
2. **Given** a packet to an address no `out` rule allows, **When** it is sent, **Then** the sender gets
   an ICMPv6 answer that it is administratively prohibited

---

### User Story 4 - The operator sees why (Priority: P2)

A peer cannot connect. The operator runs `cygnus explain` with its key and sees that no rule allows it,
or which one does; the log already said so, once, with the reason.

**Why this priority**: a refusal no one can explain is a support call.

**Independent Test**: refuse a peer; read the log line; run `cygnus explain` for its key and direction;
see the same reason.

**Acceptance Scenarios**:

1. **Given** a refused peer, **When** the operator runs `cygnus explain` for it, **Then** it names the rule
   that allows it, or says that none does and why

---

### User Story 5 - A network on the local network alone (Priority: P2)

A network lives on one local network: no relay, members found by egregora's sealed beacon — when the
configuration turns it on; it is off by default — or named statically, every endpoint bound to an address of that network. It works with the Internet
unplugged.

**Why this priority**: some networks must never leave the premises they serve.

**Independent Test**: in two containers on one bridge with no route out, configure a network with no
relays and local discovery; see the two members connect, and no packet leave the bridge.

**Acceptance Scenarios**:

1. **Given** a network with no relay and local discovery, **When** its members run with no Internet,
   **Then** they connect
2. **Given** the same network, **When** its members run, **Then** no packet leaves the local network's
   addresses

### User Story 6 - A key gives its IPv6 names, four ways (Priority: P1)

`cygnus-vpn` gives every key — a member's, a peer's — its identifier, its IPv6 address, its subnet and
its UUID, the same on every machine; from the identifier, the address or the UUID it gets the other two
back. The names are Yggdrasil's for the same key, under the network's prefix octet; `cygnus-core`
knows none of them.

**Why this priority**: the tunnel, the routes and the operator name peers by these addresses.

**Independent Test**: derive the names of Yggdrasil's own test key and compare them with Yggdrasil's
under the octet mapping; convert each form into the others and back for many keys.

**Acceptance Scenarios**:

1. **Given** an Ed25519 public key, **When** its identifier is derived on two machines, **Then** both
   give the same 120 bits
2. **Given** the key Yggdrasil's own tests use, **When** its address and subnet are derived under the
   default prefix, **Then** they are Yggdrasil's — `200:848a:604f:bb7e:4384:65db:8db6:6895` and
   `300:848a:604f:bb7e::/64` — with the first octet `fd`, and the subnet's next bit set:
   `fd00:848a:604f:bb7e:4384:65db:8db6:6895` and `fd80:848a:604f:bb7e::/64`
3. **Given** an identifier, **When** it is turned into an address and the address back into an
   identifier, **Then** the identifier is unchanged; and likewise through the UUID
4. **Given** an address under another octet than the prefix, or in the subnets' half of the prefix,
   **When** it is read as a node's address, **Then** it is refused

---

### User Story 7 - An address gives back the key's leading bits (Priority: P1)

`cygnus-vpn`, holding only a node's address, learns the leading bits of the node's key from it, and
can tell whether a whole key it finds is the one the address names.

**Why this priority**: an address cannot hold a whole key; what it holds is what lets the key be found
and checked.

**Independent Test**: take the partial key of many keys' addresses and subnets, and see each match its
own key, match a key that differs only after the known bits, and refuse a key that differs in any
known bit.

**Acceptance Scenarios**:

1. **Given** a key's address, **When** its partial key is taken, **Then** it holds the count, a one
   bit and the 112 bits after it, and the key matches it
2. **Given** a key's address and another key that differs from it in one of the known bits, **When**
   the other key is matched against the partial key, **Then** it does not match

---

### User Story 8 - The operator chooses the prefix (Priority: P2)

An operator places a network's addresses under an octet of their choosing — `fd` unless they say
otherwise — and `cygnus-vpn` refuses an octet whose range the Internet already gives a meaning to.

**Why this priority**: the default serves most networks; another octet lets an operator separate
networks or reproduce Yggdrasil's own addresses.

**Independent Test**: derive addresses under the octet `02` and compare them with Yggdrasil's; ask for
each refused octet and see it refused with its reason.

**Acceptance Scenarios**:

1. **Given** the octet `02`, **When** the address of Yggdrasil's test key is derived under it, **Then**
   it is Yggdrasil's address
2. **Given** an octet in a range with a meaning — `ff`, `fe`, `00`, `01`, `20` to `3f` —, **When** it is
   given as the prefix, **Then** it is refused, saying which range it falls in

---

### User Story 9 - Find a member's key from its address (Priority: P1)

A packet comes to the tunnel for an address, and nothing else. `cygnus-vpn` reads its network's table,
knows at once the whole key behind the address, and `cygnus-core` dials that key.

**Why this priority**: it is what lets an address alone reach a member anywhere, which the tunnel needs
for every packet to an address it has not seen.

**Independent Test**: join eight members on loopback; once their tables hold every record, look up,
from one of them, the address of another; get its key with no message sent, then dial it by the key
alone and see the connection open directly between the two.

**Acceptance Scenarios**:

1. **Given** a network whose members' records have spread, **When** a member looks up the address of
   any other, **Then** it gets that member's whole key, which gives back the same address, with no
   message sent
2. **Given** the same network, **When** a member looks up an address in another member's subnet,
   **Then** it gets that member's whole key
3. **Given** an address no record holds, **When** a member looks it up, **Then** it gets at once an
   error naming the address

### Edge Cases

- Two networks on one host with the same prefix octet are refused: their routes would overlap.
- A private key file another user can read is refused, as ssh refuses one.
- A rule that names a root no network declares can never match, and is refused.
- A rule that allows any root, or anyone, is allowed, and warned of on every check.
- A member excluded from every relay its peers are found at cannot reach them through a relay: `cygnus
  check` warns of it.
- A reload with any error keeps the configuration in force, whole, and logs why.
- The same key in an Internet network and a local-only network runs two endpoints, and never meets
  itself at a relay.

- A UUID of another version, of another variant, or whose two spare bits are not zero is not a cygnus
  identifier, and is refused.
- An identifier whose first bit is set is a subnet's bits, not a node's: it is refused as an
  identifier, as an address and as a UUID.
- A key whose first 128 bits are all zero gives no address of its own, and is refused wherever a key
  enters `cygnus-vpn` (FR-036). Nobody can hold its private key — finding one takes about 2^128 key
  generations —, so it can only arrive as text or in a link. It is still given an identifier, its count
  taken as 127, so that an error can name it; the partial key of that name never matches it.
- Two keys share an identifier only when they agree in every bit it carries — about 2^113 key
  generations, at the least, to find one that shares a given node's —; the identifier is a name, and
  admission always checks the key (`specs/004-transport`).
- A key with many leading zero bits carries more of itself in its names, and is harder to share an
  address with: each leading zero bit doubles the work.
- A subnet that two records match fails the lookup, naming both keys, rather than choosing one: a
  member willing to make about 2^49 keys could match another's subnet.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001** `[pending]` — The system MUST read its configuration in the grammar of the section *Grammar*, from the file it is given and the files it includes; and refuse a configuration that does not parse, naming the file, the line and what was expected.
  - **Standard**: [NIST-800-53] SI-10 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-002** `[pending]` — The system MUST read a configuration split over any number of files as it reads the same configuration in one: an `include` takes a path or a pattern of paths; a named object — a network, a member, a peer, a relay, a relay server, a definition — is defined once, and one defined twice is refused, naming both places; members, peers and rules add up from wherever they are written; the order files are read in changes nothing but the order of messages; and a file's name carries no meaning.
  - **Standard**: —
  - **Code**: —
  - **Test**: —
- **FR-003** `[pending]` — The system MUST read a member or a peer written inside a network's block as the same member or peer written anywhere with `in` and the network's name.
  - **Standard**: —
  - **Code**: —
  - **Test**: —
- **FR-004** `[pending]` — The system MUST take private keys and chains only from the files the configuration names by path, never from the configuration's own text; read a private key only as an Ed25519 key in PKCS #8, DER or PEM; and refuse a private key file that a user other than its owner may read or write, or whose owner is not the user the command runs as.
  - **Standard**: [RFC-5958] §2 · [RFC-7468] §10 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-005** `[pending]` — The system MUST take every key a rule or a definition names whole — 64 hexadecimal digits — and refuse a shorter one.
  - **Standard**: —
  - **Code**: —
  - **Test**: —
- **FR-006** `[pending]` — The system MUST resolve a member's home and dial relays from the levels they are written at — the whole configuration, the network, the member —, each level inheriting what it does not name, replacing the list it names, removing the relays it excludes, or naming none; and a member's rules as the union of its network's and its own, unless the member says it inherits none.
  - **Standard**: —
  - **Code**: —
  - **Test**: —
- **FR-007** `[pending]` — The system MUST refuse a rule that names a root no network declares, and two networks on one host under the same prefix octet; and warn, on every check, of a rule that allows any root or anyone, and of a member whose dial relays share none with the home relays of the peers its rules allow it to reach.
  - **Standard**: —
  - **Code**: —
  - **Test**: —
- **FR-008** `[pending]` — The system MUST offer the commands of the table *Commands*, each doing what the table says, and none of them making a key or signing a link.
  - **Standard**: —
  - **Code**: —
  - **Test**: —
- **FR-009** `[pending]` — The system MUST reload its configuration atomically: one with any error leaves the configuration in force untouched and logs why; one without error replaces it whole, every open connection then judged again under the new rules.
  - **Standard**: [NIST-800-53] CM-3 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-010** `[pending]` — The system MUST log every refusal — of a peer, a packet or a relay — with the identity, the direction and the reason — no rule, a chain that does not validate, a revocation, a relay not declared —, at most once a second for the same identity, direction and reason, saying how many it left out.
  - **Standard**: [NIST-800-53] AU-3 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-011** `[pending]` — The system MUST open one endpoint for each member — a local identity in one network — on the address and port the member names; admit on it only peers of that network, the network named inside the admission (`specs/004-transport`, FR-004); and let the same key serve several members, each on its own endpoint.
  - **Standard**: —
  - **Code**: —
  - **Test**: —
- **FR-012** `[pending]` — The system MUST put each network's addresses and subnets under its own prefix octet, the octet a network names or `fd`, never two networks of the host under the same one.
  - **Standard**: [RFC-4291] §2.4 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-013** `[pending]` — The system MUST run, for a `relay-server` block, the relay server of `specs/013-relays` with the identity, the chain, the address, the rules and the limits the block gives.
  - **Standard**: —
  - **Code**: —
  - **Test**: —
- **FR-014** `[pending]` — The system MUST carry the tunnelled packets of every network through one tunnel device, holding each member's address and subnet, with an inner MTU of 1 280 bytes unless the configuration names another.
  - **Standard**: [RFC-8200] §5 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-015** `[pending]` — The system MUST carry every tunnelled packet as one datagram on the connection between its two ends, never on a stream; answer a packet larger than the connection's datagram maximum with an ICMPv6 Packet Too Big that names the maximum; and clamp the maximum segment size of the TCP connections it carries to what fits.
  - **Standard**: [RFC-9221] §5 · [RFC-4443] §3.2 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-016** `[pending]` — The system MUST forward a packet to the member whose address or subnet is its destination by an exact lookup, and only to the routes peers declare by the longest prefix that holds it; the member's key coming from the network's membership table (`specs/007-lookup`) or from the peers the configuration names.
  - **Standard**: —
  - **Code**: —
  - **Test**: —
- **FR-017** `[pending]` — The system MUST drop every packet that leaves a tunnel unless its source is its sender's proven address, lies in its sender's subnet, or lies in a route the configuration declares behind that sender, logging the drop as FR-010 says.
  - **Standard**: [NIST-800-53] SC-7 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-018** `[pending]` — The system MUST answer a packet to an address no rule lets the node open a tunnel to with an ICMPv6 Destination Unreachable, administratively prohibited — or drop it silently where the configuration asks —, at once.
  - **Standard**: [RFC-4443] §3.1 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-019** `[pending]` — The system MUST hold the first packets to a peer while the tunnel to it opens, within the bounds of the table *Limits*, and send them once it is open, dropping those that outlive the bound.
  - **Standard**: —
  - **Code**: —
  - **Test**: —
- **FR-020** `[pending]` — The system MUST keep open the connections to its network's relays and to the peers it reached most recently, within the bound of the table *Limits*.
  - **Standard**: —
  - **Code**: —
  - **Test**: —
- **FR-021** `[pending]` — The system MUST answer the names the configuration gives its peers with their addresses, on the host, with no question sent to any server of names.
  - **Standard**: —
  - **Code**: —
  - **Test**: —
- **FR-022** `[pending]` — The system MUST read and write packets in batches where the host offers it — on the tunnel device and on the UDP socket —, and keep the queue of datagrams waiting to be sent within the bound of the table *Limits*.
  - **Standard**: —
  - **Code**: —
  - **Test**: —
- **FR-023** `[pending]` — The system MUST publish, as they happen, a peer connected or gone, a path that became direct or relayed, and a peer revoked.
  - **Standard**: —
  - **Code**: —
  - **Test**: —
- **FR-024** `[pending]` — The system MUST run a network that names no relay and finds its members only on the local network — by egregora's sealed beacon, which the configuration turns on and which is off by default — or by the peers it names, its endpoints bound to an address of that local network, sending no packet outside that network's addresses.
  - **Standard**: [NIST-800-53] CM-7 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-025** `[pending]` — The system MUST report every failure of this domain as a typed error that says the operation — read, check, run, carry —, the file and line or the peer, the cause, and the limit involved.
  - **Standard**: [NIST-800-53] SI-11 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-026** `[pending]` — The system MUST replicate each network's members' records and its revocation list among the network's members — every member coming to hold every record, a member that joins getting the whole table from its first connection, each new record or list reaching every member at once — as merkv collections carried by egregora through its cygnus adapter, on connections of the members' protocol alone (`specs/007-lookup`, FR-001), so that no connection outside `cygnus-core`'s admission carries a record; have `cygnus-core` judge every record and list (`specs/007-lookup`, FR-015) before merkv keeps it or egregora passes it on; keep the records' collection, held in memory, as the store of `cygnus-core`'s table (`specs/007-lookup`, FR-021), one copy of each record; and take out of the collection, on the event that ends it, each record `cygnus-core` drops (`specs/007-lookup`, FR-018) — never for its age —, every member ending it on the same revocation or rule, and refusing it if it comes back.
  - **Standard**: [LIT-MERKV] · [LIT-EGREGORA] (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-027** `[pending]` — The system MUST give each network's overlay the peers the configuration names for that network as the members it links to first, each by its key with the locators to dial it at when known, and at most 32 overlay links unless the configuration gives another cap; and run no overlay for a network that does not turn on the members' protocol.
  - **Standard**: [NIST-800-53] CM-7 (clause not verified)
  - **Code**: —
  - **Test**: —

- **FR-028** `[implemented]` — The system MUST give, from every Ed25519 public key read as 256 bits — its first byte first, each byte's most significant bit first —, a 120-bit identifier: a zero bit; then the count of the key's leading zero bits, at most 127, in seven bits; then the 112 bits that follow the key's first one bit, each inverted — for a key with 128 leading zero bits or more, the count is 127 and the bits are those after its 128th —; computable by whoever holds only the public key, the same on every machine, and equal, for every key with fewer than 128 leading zero bits, to the last 120 bits of the address Yggdrasil gives the same key.
  - **Standard**: [LIT-YGGDRASIL-ADDRESS] `AddrForKey` (clause not verified)
  - **Code**: `crates/cygnus-vpn/src/address/mod.rs`
  - **Test**: `crates/cygnus-vpn/src/address/tests.rs`
- **FR-029** `[implemented]` — The system MUST give, from every identifier, its IPv6 address: the prefix octet followed by the 120 bits of the identifier, in order; and from every address under the prefix whose ninth bit is zero, the identifier it carries; refusing an address under another octet, or whose ninth bit is set, which lies in the subnets' half of the prefix.
  - **Standard**: [RFC-4193] §3.1 · [RFC-4291] §2.2 · [LIT-YGGDRASIL-ADDRESS] `AddrForKey` (clause not verified)
  - **Code**: `crates/cygnus-vpn/src/address/mod.rs`
  - **Test**: `crates/cygnus-vpn/src/address/tests.rs`
- **FR-030** `[implemented]` — The system MUST give, from every identifier, its UUID: a version 8, RFC 9562 variant UUID whose 122 free bits hold the 120 bits of the identifier, in order, around the version and variant bits, followed by two bits of zero; and from every such UUID, the identifier it carries; refusing a UUID of another version or variant, whose two last free bits are not zero, or whose first identifier bit is set.
  - **Standard**: [RFC-9562] §5.8 (clause not verified)
  - **Code**: `crates/cygnus-vpn/src/address/mod.rs`
  - **Test**: `crates/cygnus-vpn/src/address/tests.rs`
- **FR-031** `[implemented]` — The system MUST write and read each name in its text form — the address as RFC 4291 text, the subnet as the RFC 4291 text of its first address followed by `/64`, the UUID as lowercase hyphenated text and as `urn:uuid:` followed by it, the identifier as 30 lowercase hexadecimal digits, the first of them below 8 —, and convert between the identifier, the address and the UUID without loss in every direction.
  - **Standard**: [RFC-4291] §2.2, §2.3 · [RFC-9562] §4 (clause not verified)
  - **Code**: `crates/cygnus-vpn/src/address/mod.rs`
  - **Test**: `crates/cygnus-vpn/src/address/tests.rs`
- **FR-032** `[implemented]` — The system MUST give, from every identifier, its subnet: the /64 whose first 64 bits are the prefix octet, a one bit, then the identifier's bits 1 to 55 — its count and the 48 bits after it —; and from every address under the prefix whose ninth bit is set, the subnet it lies in; equal, for every key with fewer than 128 leading zero bits, to the subnet Yggdrasil gives the same key, after its first octet and the bit that tells its subnets apart.
  - **Standard**: [LIT-YGGDRASIL-ADDRESS] `SubnetForKey` · [RFC-4291] §2.3 (clause not verified)
  - **Code**: `crates/cygnus-vpn/src/address/mod.rs`
  - **Test**: `crates/cygnus-vpn/src/address/tests.rs`
- **FR-033** `[implemented]` — The system MUST give, from every identifier and every subnet, the partial key it carries — the count's zero bits, a one bit, then the bits it holds, each inverted back: the count and 113 bits for an identifier, the count and 49 for a subnet — with the number of bits known; and tell whether a public key matches it, that is whether the key's leading bits are exactly those, every other bit of the key left free.
  - **Standard**: [LIT-YGGDRASIL-ADDRESS] `GetKey` (clause not verified)
  - **Code**: `crates/cygnus-vpn/src/address/mod.rs`
  - **Test**: `crates/cygnus-vpn/src/address/tests.rs`
- **FR-034** `[implemented]` — The system MUST take as a network's prefix octet `fd` by default, or another octet the configuration names; refusing an octet whose /8 holds addresses the Internet already gives a meaning to, saying which: `00` (the unspecified, loopback and IPv4-mapped addresses), `01` (the discard prefix), `20` to `3f` (global unicast), `fe` (link-local) and `ff` (multicast).
  - **Standard**: [RFC-4193] §3.1 · [RFC-4291] §2.4 (clause not verified)
  - **Code**: `crates/cygnus-vpn/src/address/mod.rs`
  - **Test**: `crates/cygnus-vpn/src/address/tests.rs`
- **FR-035** `[implemented]` — The system MUST report every failure of the names of a key as a typed error of their module that says the operation — derive, read, convert —, on what, the cause, and the value involved.
  - **Standard**: [NIST-800-53] SI-11 (clause not verified)
  - **Code**: `crates/cygnus-vpn/src/address/mod.rs`
  - **Test**: `crates/cygnus-vpn/src/address/tests.rs`
- **FR-036** `[pending]` — The system MUST refuse, wherever a public key enters `cygnus-vpn` — in its configuration, or as the key of a peer or of a member —, a key whose first 128 bits are all zero, which gives no address of its own, saying so.
  - **Standard**: [LIT-YGGDRASIL-ADDRESS] `AddrForKey` (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-037** `[pending]` — The system MUST find a member's key from its address, or from an address in its subnet, in its network's table alone — giving the member whose key gives back the address, or whose subnet holds it, with no message sent to any node for it —; fail at once, naming the address, when no record matches; and fail when two records match a subnet, naming both keys.
  - **Standard**: [LIT-YGGDRASIL] (clause not verified)
  - **Code**: —
  - **Test**: —

### Commands

| Command | What it does |
|---|---|
| `cygnus init` | Writes a commented starting configuration that already holds every explicit line a working network needs — its root, `allow control`, `allow in`, `allow out`, and a relay of the owner's own to fill in, never a third party's — and how to filter ports in the host's firewall |
| `cygnus check` | Reads the whole configuration and the files it names, and gives every error and every warning with its file and line |
| `cygnus show` | Gives the configuration in force, merged, each item with the file and line it came from |
| `cygnus fmt` | Writes a configuration file in its canonical form |
| `cygnus explain <key> <direction>` | Names the rule that allows that key in that direction, or says that none does and why |
| `cygnus chain inspect <file>` | Shows a chain in readable form: every link's issuer, subject, time, identifier, roles, groups and grants |
| `cygnus run` | Runs the endpoints, the relay server when one is configured, and the tunnel |

### Grammar

The words a person types. A statement ends at the end of its line or at `;`; `#` begins a comment.

```text
file          = { statement } ;
statement     = include | define | relay | relay-server | network | member | peer | rules ;
include       = "include" string ;
define        = "define" name "=" sel ;
relay         = "relay" name "{" { relay-prop } "}" ;
relay-server  = "relay-server" name "{" { server-prop | server-rule | limit } "}" ;
network       = "network" name "{" { network-prop | member | peer | rule } "}" ;
member        = "member" name [ "in" name ] "{" { member-prop | rule } "}" ;
peer          = "peer" name [ "in" name ] "{" { peer-prop } "}" ;
rules         = "rules" name "{" { rule } "}" ;

rule          = "allow" ( "control" "from" sel | "in" "from" sel | "out" "to" sel
                        | "relay" "from" sel ) { qualifier } ;
server-rule   = "allow" ( "register" "from" sel | "forward" "from" sel "to" sel
                        | "forward" "between" "same-root" "in" set ) ;
qualifier     = "via" ( "direct" | "relay" ) | "underlay" cidr ;
limit         = "limit" "per-key" ( "bandwidth" rate [ "burst" size ] | "new-pairs" count "/" unit ) ;

sel           = "$" name | selector | set | "any-root" | "anyone" ;
selector      = "root:" hex64 | "key:" hex64 | "authority:" hex64 "depth" digit | "group:" name ;
set           = "{" sel { "," sel } "}" ;

network-prop  = "root" sel | "prefix" octet | "home-relays" names | "dial-relays" names
              | "exclude-relays" names | "discovery" { "static" | "members" | "beacon" }
              | "portmap" ( "on" | "off" ) | "refused" ( "answer" | "drop" ) ;
member-prop   = "identity" path | "chain" path | "listen" sockaddr | "home-relays" names
              | "dial-relays" names | "exclude-relays" names | "inherit-rules" ( "yes" | "no" ) ;
peer-prop     = "key" sel | "endpoint" sockaddr | "routes" cidr { cidr } ;
relay-prop    = "url" string | "key" hex64 | "webpki" ;
server-prop   = "identity" path | "chain" path | "listen" sockaddr ;
names         = name { name } | "none" ;
```

The selectors and qualifiers mean what `specs/003-membership` says; a `discovery` names every way a
network's members are found, and those it does not name stay off (`specs/004-transport`, FR-035).

### Limits

| Limit | Value |
|---|---|
| Packets held for a peer while its tunnel opens | 16, for at most 2 s |
| Peers kept warm besides the relays | 32, the least recently used leaving first |
| Datagrams waiting to be sent, per connection | 128 |
| Refusals logged for one identity, direction and reason | 1 per second |

### The names of a node

| Form | Bits | Layout |
|---|---|---|
| Identifier | 120 | `0` · the count of the key's leading zero bits (7 bits, at most 127) · the 112 bits after the key's first one bit, inverted |
| IPv6 address | 128 | the prefix octet (8 bits, `fd` by default) · the identifier |
| Subnet | /64 | the prefix octet · `1` · the identifier's bits 1–55 (the count and 48 bits) · the 64 bits of a host inside it |
| UUID | 128 | identifier bits 0–47 · version `1000` · bits 48–59 · variant `10` · bits 60–119 · `00` |
| Partial key | 256 | the count's zero bits · `1` · the identifier's or the subnet's bits after the count, inverted back · every other bit unknown |

A `cygnus-vpn` address is the address Yggdrasil gives the same key with its first octet, `02`, replaced
by the prefix octet; a `cygnus-vpn` subnet is Yggdrasil's with its first octet, `03`, replaced by the
prefix octet and the top bit of the next octet set. The bits of the key a name carries are exactly
Yggdrasil's: 112 after the count in an address, 48 in a subnet.

### Key Entities

- **Network**: a root, a prefix octet, relays, ways of being found, members, peers and rules.
- **Member**: a local identity in one network — its key file, its chain, its address and port — and
  its own relays and rules.
- **Peer**: a node of a network named in the configuration — its key, where it is reached, and the
  routes behind it.
- **Relay**: a relay the configuration declares, by its URL and its key or the Web PKI.
- **Relay server**: the relay a host runs, its identity, its rules and its limits.
- **Definition**: a name for a selector or a set of them.
- **Replicated table**: a network's members' records and its revocation list, kept as merkv
  collections and carried among its members by egregora; the records' collection is the store
  `cygnus-core`'s table lives in.
- **Identifier**: 120 bits taken from a public key; the canonical name `cygnus-vpn` gives a node.
- **Prefix**: the octet a network's addresses and subnets begin with; `fd` by default.
- **Address**: the identifier under the prefix, as an IPv6 address.
- **Subnet**: the /64 a node's address opens under the prefix, with the next bit set.
- **UUID**: the identifier as a version 8 UUID.
- **Partial key**: the leading bits of a key that a name carries, and how many; a key matches it when
  its leading bits are exactly those.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: Two members in containers behind separate NAT, with their network's relay in a third,
  ping each other's addresses within five seconds of starting.
- **SC-002**: The same configuration as one file and as eight gives the same `cygnus show`, in 100% of
  the tests, whatever the files' names.
- **SC-003**: Every forged source in the tests is dropped, and every refused destination answered
  within one millisecond.
- **SC-004**: A local-only network connects with no route out of its local network, and no packet of it
  leaves.
- **SC-005**: A bulk transfer through a tunnel on loopback reaches at least half of what the same host
  carries over the same connection without the tunnel.
- **SC-006**: In a line of eight members on loopback, a member's new record is held by the member at the
  other end in under one second.
- **SC-007**: A member that joins a network of 1 000 records on loopback holds them all within five
  seconds of its first connection of the members' protocol opening.

- **SC-008**: For every one of a hundred thousand keys, converting the identifier to the address and
  the UUID and back gives the same identifier, and the partial keys of its address and its subnet
  match the key.
- **SC-009**: The address and the subnet of Yggdrasil's own test key are Yggdrasil's under the octet
  mapping, and the partial keys Yggdrasil gives back from them agree with `cygnus-vpn`'s in every bit
  it knows.
- **SC-010**: For every count from 0 to 127, a key with that many leading zero bits gives an identifier
  with that count, and its partial key matches it.
- **SC-011**: A lookup by address or by subnet answers from the table in under one millisecond, with no
  message sent.

## Accepted Deviations

### AD-01 — A prefix outside the Unique Local range, at the operator's choice

- **Standard**: [RFC-4193] §3.1 · [RFC-4291] §2.4 (clause not verified)
- **What the standard asks**: local addresses in `fd00::/8`; every other range is either assigned a meaning or reserved by the IETF for future assignment
- **What the system does**: places addresses under `fd` by default, and under another octet when the configuration names one — such as `02`, which reproduces Yggdrasil's own addresses — refusing only the octets whose ranges are assigned a meaning (FR-034)
- **Concept**: the prefix is the operator's to choose, as Yggdrasil's design allows; the default complies
- **Reason**: the maintainer chose a configurable prefix, so that networks can be told apart and subnets laid out as each needs
- **Goal**: separate networks, and addresses identical to Yggdrasil's where an operator wants them
- **How it reaches the goal**: one octet, read from the configuration and validated; the key bits a name carries do not change with it
- **Safeguard**: an octet with an assigned meaning is refused; a range reserved for the future is used only on an operator's explicit choice, never by default, and only inside the tunnels `cygnus-vpn` carries

## Assumptions

- Linux, with a tunnel device and the right to open one.
- The host's firewall filters ports, over the addresses cygnus proves; allowing a peer opens every port
  of the host to it until the firewall says otherwise, and `cygnus init` says so.
- Keys and chains are made with the repository's tooling or any tool that writes the same files; cygnus
  never makes one.
- The configuration holds no private key, so it can be kept in version control; the key files it names
  cannot.
- A key's bits are as random as the key: the count is 0 for half of all keys, 1 for a quarter, and so
  on.
- merkv and egregora are used as published crates, and behave as their repositories specify; `cygnus-core`
  depends on neither, so the replication is `cygnus-vpn`'s alone.

## Related Documentation

- [`docs/config.md`](../../docs/config.md) — the configuration structures `cygnus-vpn` fills from its files
- [`docs/address.md`](../../docs/address.md) — the IPv6 names `cygnus-vpn` gives a key, and why they are derived this way
- [`docs/membership.md`](../../docs/membership.md) — how peers are judged
