# Specification: Membership and Access

**Domain**: `003-membership`

## Purpose and Scope

Who may connect is decided by the admission policy the application plugs in (`specs/004-transport`).
cygnus ships its default, made of two parts. The **revocations** come first and always win: a blacklist
of keys and link identifiers, fed by the application and by the network's **revocation lists**, which
a key the network's root granted the role `lists` signs. Then the **access rules**, which only allow:
each names, through a selector over the proven chain, who may hold the links that carry the network's
records, who may open a tunnel to the node, to whom the node may open one, and which announced relays
it accepts; with no rule, nothing connects. Rules speak of identities and of the underlay's IP addresses
only — ports and protocols are the application's to filter, inside the tunnels it carries, as
`cygnus-vpn`'s firewall does (`specs/014-vpn`). Revocations and rules can change while connections are open,
and every open connection is judged again at once. cygnus also offers, as a policy of its own, the
**whitelist** of groups — an authority and a depth each — a peer is admitted into the first of.

**In scope**: the whitelist and its groups; the blacklist; the revocation lists, their bytes, their
check and, in `cygnus-chain`, their making; the access rules — directions, selectors, qualifiers —; the default policy that joins the
revocations and the rules; judging open connections again when any of them changes.

**Out of scope**: validating a chain (`specs/002-chains`); the handshake that proves a peer and
the closing of a connection (`specs/004-transport`); how the lists and rules are given
(`specs/005-configuration`, and `specs/014-vpn` for the files an operator writes); carrying revocation
lists among a network's members (`specs/007-lookup`); filtering by port or protocol, which belongs to
the application — `cygnus-vpn`'s firewall (`specs/014-vpn`).

## Normative References

| ID | What it governs in this domain |
|---|---|
| `NIST-800-53` | Account and access management, error handling |
| `RFC-9052` | The COSE_Sign1 envelope of a revocation list |
| `RFC-8949` | The CBOR encoding of a revocation list |
| `RFC-8032` | The Ed25519 signature of a revocation list |
| `RFC-4291` | The text of an IPv6 network in `underlay` |
| `RFC-4632` | The text of an IPv4 network in `underlay` |

## User Scenarios & Testing *(mandatory)*

### User Story 1 - A private network in three rules (Priority: P1)

An operator names the network's root and writes three rules: its members may hold the network's
links, open a tunnel to this node, and be dialed by it. Members of the root connect; anyone else is
refused, and with no rule at all, no one connects.

**Why this priority**: deny by default, allow by rule, is the access model of every cygnus network.

**Independent Test**: give a node the three rules over a root; connect a member of the root and a
stranger with a chain to another root; see the member admitted and the stranger refused with code 1;
remove every rule and see the member refused too.

**Acceptance Scenarios**:

1. **Given** a rule allowing incoming tunnels from a root, **When** a member of that root dials,
   **Then** it is admitted
2. **Given** no rule for outgoing tunnels, **When** the node dials a member, **Then** the node refuses
   the connection itself, with code 1
3. **Given** no rule at all, **When** any peer dials, **Then** it is refused

---

### User Story 2 - Revoking a key or a link ends it everywhere, at once (Priority: P1)

The network's list key signs a revocation list naming a node's key, or the identifier of an anchor's
link; every open connection whose proven path holds it is closed with the reason, and every new one is
refused, whatever the rules allow.

**Why this priority**: revocation that waits for a reconnection is no revocation, and a rule must never
outweigh it.

**Independent Test**: connect two peers issued by one anchor; hand the node a revocation list naming
the anchor's link; see both connections closed as revoked, and a new dial refused with code 2.

**Acceptance Scenarios**:

1. **Given** open connections, **When** a valid revocation list names a key or link on a peer's proven
   path, **Then** that connection is closed at once and reported as revoked
2. **Given** a revocation list whose signature does not verify, or that a key without the role `lists`
   signed, **When** it is handed to the node, **Then** nothing changes
3. **Given** a revocation list whose order is not greater than that of the list its signer signed
   before, **When** it arrives, **Then** it is refused and nothing changes
4. **Given** a revocation list that names its own signer, a key that issued on its signer's chain, a
   link of that chain, or the network's root, **When** it arrives, **Then** it is refused whole,
   saying which, and nothing changes

---

### User Story 3 - The whitelist still sorts peers into groups (Priority: P2)

An application that prefers ordered groups plugs in the whitelist and the blacklist: a peer is
admitted into the first group whose authority its chain reaches within the group's depth.

**Why this priority**: an application may want groups by authority and depth rather than rules.

**Independent Test**: declare three groups; connect a peer of each; see each admitted into its own,
and a peer of no group refused.

**Acceptance Scenarios**:

1. **Given** a whitelist of groups, **When** a peer's chain fits the second group and not the first,
   **Then** it is admitted into the second
2. **Given** an open connection, **When** the whitelist changes so the peer fits another group, **Then**
   the application is told the peer's new group

### Edge Cases

- A peer that a rule allows but whose path holds a revoked key or link is refused: revocation always
  wins.
- An empty set of rules admits no one; so does an empty whitelist.
- A rule that names a root no chain reaches never matches; one that allows any root or anyone matches
  widely, and the tooling that writes rules warns of it (`specs/014-vpn`).
- A revoked key that is on no open connection's path changes nothing until such a peer dials.
- A connection allowed only over a direct path is judged again when its path moves to a relay.
- A path cygnus cannot place matches neither `via` nor `underlay`: a rule with a qualifier fails
  closed.
- A root's or an authority's own key holds no link and so no role: only `key:` and `anyone` match it.
- A list key whose key or link is revoked — by the application or by another list — signs lists that
  count for nothing until it is no longer revoked; two list keys that revoke each other both count for
  nothing.
- A candidate that asks for a network other than the node's is refused with code 1.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001** `[implemented]` — The system MUST take as a whitelist an ordered list of groups, each an authority's public key, the depth below it within which a chain fits it, and the group's name, and admit a proven peer into the first group whose authority its chain reaches within that depth; and refuse a peer whose chain fits no group.
  - **Standard**: —
  - **Code**: `crates/cygnus-core/src/lists/mod.rs`
  - **Test**: `crates/cygnus-core/src/lists/tests.rs`
- **FR-002** `[implemented]` — The system MUST take as a blacklist a plain list of Ed25519 public keys and link identifiers (`specs/002-chains`) and refuse a proven peer whose path holds one of them — its own key, the key of an authority that actually signed on its path, found by signature and not by the order presented, or the identifier of a link on it —, so that blocking an authority or its link refuses everything it issued and blocking a group's authority refuses the whole group.
  - **Standard**: [NIST-800-53] AC-2 (clause not verified)
  - **Code**: `crates/cygnus-core/src/lists/mod.rs`, `crates/cygnus-core/src/access/revocation.rs`
  - **Test**: `crates/cygnus-core/src/lists/tests.rs`, `crates/cygnus-core/src/access/tests.rs`
- **FR-003** `[implemented]` — The system MUST accept a whitelist and a blacklist changed while connections are open and, on every change, judge again at once every open connection under them: close the one no longer admitted, giving the application the typed reason, and tell the application of every peer whose group changed.
  - **Standard**: [NIST-800-53] AC-2 (clause not verified)
  - **Code**: `crates/cygnus-core/src/lists/mod.rs`, `crates/cygnus-core/src/transport/mod.rs`
  - **Test**: `crates/cygnus-core/src/lists/tests.rs`, `crates/cygnus-core/src/transport/tests.rs`
- **FR-004** `[implemented]` — The system MUST NOT sign or order the lists and rules it is given: the whitelist, the blacklist and the access rules are taken as the application hands them, and their provenance is the application's to secure; but an entry of a revocation list is taken only once the list verifies as FR-010 says.
  - **Standard**: —
  - **Code**: `crates/cygnus-core/src/access/mod.rs`, `crates/cygnus-core/src/access/revocation.rs`
  - **Test**: `crates/cygnus-core/src/access/tests.rs`
- **FR-005** `[implemented]` — The system MUST report every failure of this domain as a typed error of its module that says the operation — judge, change —, the peer and the reason, with the cause underneath.
  - **Standard**: [NIST-800-53] SI-11 (clause not verified)
  - **Code**: `crates/cygnus-core/src/lists/mod.rs`
  - **Test**: `crates/cygnus-core/src/lists/tests.rs`
- **FR-006** `[implemented]` — The system MUST offer the whitelist and the blacklist together as an admission policy (`specs/004-transport`, FR-028): judging a candidate as FR-001 and FR-002 say, whatever its use, refusing with code 1 a chain that fits no group and with code 2 a peer whose path holds a blocked key; and revoking or moving the peer of an open connection as FR-003 says.
  - **Standard**: —
  - **Code**: `crates/cygnus-core/src/lists/mod.rs`
  - **Test**: `crates/cygnus-core/src/lists/tests.rs`
- **FR-007** `[implemented]` — The system MUST offer access rules as an admission policy: each rule allows, for one direction (FR-008), the candidates its selector matches (FR-009), under its qualifiers when it has any (FR-011); a candidate is admitted when any rule allows it, into the first group its leaf's link grants as its chain validates to the network's root (`specs/002-chains`), or into none when it grants none or does not validate to it; and refused with code 1 when no rule does. No rule denies, the order of the rules never changes a verdict, the rules given from any number of places are judged as one union, and with no rule no one is admitted.
  - **Standard**: [NIST-800-53] AC-3 (clause not verified)
  - **Code**: `crates/cygnus-core/src/access/rules.rs`, `crates/cygnus-core/src/access/mod.rs`
  - **Test**: `crates/cygnus-core/src/access/tests.rs`, `crates/cygnus-core/src/transport/tests.rs`
- **FR-008** `[implemented]` — The system MUST judge a candidate only by the rules of the direction its use and side name, as the table *Directions* says — `control` for a connection of the members' protocol, which carries the network's records and revocation lists, on either side; `in` for the application's connection on the accepting side; `out` for the application's connection on the dialing side —; and offer the direction `relay` to the judgement of which announced relays the node accepts (`specs/013-relays`). A rule of one direction never allows another.
  - **Standard**: [NIST-800-53] AC-4 (clause not verified)
  - **Code**: `crates/cygnus-core/src/access/rules.rs`, `crates/cygnus-core/src/access/mod.rs`
  - **Test**: `crates/cygnus-core/src/access/tests.rs`, `crates/cygnus-core/src/transport/tests.rs`
- **FR-009** `[implemented]` — The system MUST match candidates by the selectors of the table *Selectors*, each naming a key by all its 32 bytes and never by a prefix, and match a set of selectors when any one of them matches; match a chain selector — `root:`, `authority:`, `group:`, `any-root` — only when the leaf's link, on the path validated, grants the role the rule's direction calls for — `member` for `control`, `in` and `out`, `relay` for `relay` —, whatever other roles it grants, a key holding one role or several.
  - **Standard**: —
  - **Code**: `crates/cygnus-core/src/access/rules.rs`
  - **Test**: `crates/cygnus-core/src/access/tests.rs`
- **FR-010** `[implemented]` — The system MUST take a network's revocation list — in the bytes of the table *The bytes of a revocation list*, bounded before any signature is checked — only when its signature verifies strictly under the key of its signer, whose chain validates to the network's root (`specs/002-chains`) and whose leaf's link grants the role `lists`; refuse a list for another network, one that does not verify, one whose order is not greater than that of the list its signer signed before, or one from a seventeenth signer; hold the newest list of each signer, at most 16 per network, a newer list replacing its signer's older one whole, whether or not its signer is revoked; take as revoked the keys and link identifiers of the application's blacklist and of every list held whose signer's path holds no key or link that the blacklist revokes, or that a list held revokes whose own signer's path the blacklist leaves alone — so that every node holding the same lists counts them alike, whatever order they arrived in; and judge every open connection again at once, as FR-012 says.
  - **Standard**: [RFC-9052] §4.4 · [RFC-8032] §5.1.7 · [NIST-800-53] AC-2 (clause not verified)
  - **Code**: `crates/cygnus-core/src/access/revocation.rs`, `crates/cygnus-core/src/access/mod.rs`
  - **Test**: `crates/cygnus-core/src/access/tests.rs`, `crates/cygnus-core/src/transport/tests.rs`
- **FR-011** `[implemented]` — The system MUST apply the qualifiers of the table *Qualifiers* — the path a connection takes now, direct or through a relay, and the network the peer's outer IP address lies in —, every qualifier a rule gives holding, any one network of its `underlay`; match neither on a path it cannot place; judge a connection again when its path or its outer address changes, as the transport reports it; and ask no qualifier of a member's record judged for the members' table, which no path carries — the connections of the members' protocol are asked them (`specs/007-lookup`, FR-016).
  - **Standard**: —
  - **Code**: `crates/cygnus-core/src/access/rules.rs`, `crates/cygnus-core/src/access/mod.rs`, `crates/cygnus-core/src/admission/mod.rs`, `crates/cygnus-core/src/transport/mod.rs`, `crates/cygnus-core/src/transport/endpoint.rs`
  - **Test**: `crates/cygnus-core/src/access/tests.rs`, `crates/cygnus-core/src/members/tests.rs`, `crates/cygnus-core/tests/simulated.rs`
- **FR-012** `[implemented]` — The system MUST accept rules and revocations changed while connections are open and, on every change, judge again at once every open connection under them: close the one no longer allowed, as revoked, giving the application the typed reason; and publish every change of verdict as an event when it happens.
  - **Standard**: [NIST-800-53] AC-2 (clause not verified)
  - **Code**: `crates/cygnus-core/src/access/mod.rs`, `crates/cygnus-core/src/transport/mod.rs`
  - **Test**: `crates/cygnus-core/src/access/tests.rs`, `crates/cygnus-core/src/transport/tests.rs`
- **FR-013** `[implemented]` — The system MUST judge only by identities — keys, the chains that reach them, the roles and groups those grant — and by IP addresses: no rule names a protocol or a port.
  - **Standard**: —
  - **Code**: `crates/cygnus-core/src/access/rules.rs`
  - **Test**: `crates/cygnus-core/src/access/tests.rs`
- **FR-014** `[implemented]` — The system MUST offer the revocations and the access rules together as its default admission policy, for one network: refuse with code 2 a candidate whose proven path holds a revoked key — its own, or one that signed on its path — or a revoked link identifier, before any rule is read; refuse with code 1 a candidate that asks for another network; then judge it by the rules, as FR-007 says; and revoke the peer of an open connection as FR-012 says.
  - **Standard**: [NIST-800-53] AC-2 (clause not verified)
  - **Code**: `crates/cygnus-core/src/access/mod.rs`
  - **Test**: `crates/cygnus-core/src/access/tests.rs`, `crates/cygnus-core/src/transport/tests.rs`
- **FR-015** `[implemented]` — The system MUST refuse whole, before it is held, a revocation list that names a key or a link identifier on its own signer's path — the signer's key, the key of every issuer on its chain up to the network's root, the root's key, or the identifier of a link of that chain —, saying which entry and why: nothing a list's authority comes from can be revoked by that list; a key above a list key is revoked by a list of another signer, or by the application's blacklist.
  - **Standard**: [NIST-800-53] AC-2 (clause not verified)
  - **Code**: `crates/cygnus-core/src/access/revocation.rs`
  - **Test**: `crates/cygnus-core/src/access/tests.rs`
- **FR-016** `[implemented]` — The system MUST make, in `cygnus-chain` (`specs/002-chains`, FR-014), a revocation list: a signer's key pair and its chain signing, for a network's root key, an order and the keys and link identifiers it revokes — in the bytes of the table *The bytes of a revocation list*, in CBOR's deterministic encoding, its entries in the order given and a claim of no entry left out, so that a list of none — which ends what its signer revoked before — is made too. It MUST refuse, before it signs, a list `cygnus-core` would refuse — an entry twice, a key `cygnus-core` refuses, an entry on the signer's own path (FR-015), more than 1 024 entries or 40 KiB, a signer whose chain does not reach the network's root or whose leaf's link does not grant it the role `lists` —, each as a typed error that says what was refused; and give the list only once `cygnus-core` judges it as a list of that network it would take (FR-010).
  - **Standard**: [RFC-9052] §4.2, §4.4 · [RFC-8949] §4.2.1 · [RFC-8032] §5.1.6 (clause not verified)
  - **Code**: `crates/cygnus-chain/src/list.rs`, `crates/cygnus-chain/src/cbor.rs`
  - **Test**: `crates/cygnus-chain/src/tests.rs`
- **FR-017** `[implemented]` — The system MUST take, in every later release, a revocation list in the bytes of the table *The bytes of a revocation list* — the type `cygnus-revocations-v1` — as the stable profile `cygnus-stable-v1` fixes them (`specs/004-transport`, FR-050): the profile's vector list is taken as a list of its network, of its signer and order, revoking exactly its entries, and gives back its bytes unchanged; a change of them MUST come as a new type beside, never in its place.
  - **Standard**: [RFC-9052] §4.2 · [RFC-8949] §4.2.1 (clause not verified)
  - **Code**: `crates/cygnus-core/src/access/revocation.rs`, `crates/cygnus-core/vectors/stable-v1/revocations.hex`
  - **Test**: `crates/cygnus-core/src/access/tests.rs`
- **FR-018** `[implemented]` — The system MUST judge a connection of the introduction protocol (`specs/013-relays`, FR-020) by the rules of the direction `introduce`, on either side, as it judges one of the members' protocol by `control`; with no such rule, refuse every one.
  - **Standard**: [NIST-800-53] AC-3 (clause not verified)
  - **Code**: `crates/cygnus-core/src/access/rules.rs`, `crates/cygnus-core/src/access/mod.rs`, `crates/cygnus-core/src/admission/mod.rs`, `crates/cygnus-core/src/transport/introductions.rs`
  - **Test**: `crates/cygnus-core/src/access/tests.rs`, `crates/cygnus-core/src/transport/introduced.rs`
- **FR-019** `[implemented]` — The system MUST judge, on the dialing end, a peer of another network the dial names (`specs/004-transport`, FR-052) as a candidate of that network: admitted only when the network is a root the policy declares and a rule of its direction allows the peer; refuse a peer that presents a network other than the one the dial named; and, on the accepting end, judge a candidate only as asking for the node's own network, as before.
  - **Standard**: [NIST-800-53] AC-3 (clause not verified)
  - **Code**: `crates/cygnus-core/src/access/mod.rs`, `crates/cygnus-core/src/transport/admit.rs`
  - **Test**: `crates/cygnus-core/src/access/tests.rs`, `crates/cygnus-core/src/transport/introduced.rs`
- **FR-020** `[implemented]` — The system MUST tell the policy, of a candidate a member admits while an introduction of that key holds (`specs/013-relays`, FR-023), the key of the introducer that introduced it.
  - **Standard**: —
  - **Code**: `crates/cygnus-core/src/admission/mod.rs`, `crates/cygnus-core/src/transport/admit.rs`, `crates/cygnus-core/src/transport/introductions.rs`
  - **Test**: `crates/cygnus-core/src/transport/introduced.rs`

### Directions

| Direction | What it allows | The connection it judges |
|---|---|---|
| `control` | The peer may hold a connection of the members' protocol with the node, carrying the network's records and revocation lists | A connection of the members' protocol (`specs/007-lookup`), on either side |
| `in` | The peer may open a tunnel to the node | The application's connection, on the accepting side |
| `out` | The node may open a tunnel to the peer | The application's connection, on the dialing side |
| `relay` | The node accepts to go through a relay the network announces | No connection: the relay client's choice (`specs/013-relays`) |
| `introduce` | The peer may ask the node for an introduction, or introduce peers to it: an introducer's askers and the members it introduces them to, a member's introducers, an asker's introducers | A connection of the introduction protocol (`specs/013-relays`), on either side |

Once a tunnel is open, its packets flow both ways; what passes inside it is the application's to
filter — in `cygnus-vpn`, a firewall that lets a peer open nothing of its own inside a tunnel the node
opened unless one of its rules allows it (`specs/014-vpn`).

### Selectors

| Selector | Matches a candidate when |
|---|---|
| `root:K` | Its chain validates to `K`, within what every issuer on the path may grant (`specs/002-chains`), and its leaf holds the direction's role |
| `authority:K depth n` | Its chain validates to `K` within `n` links, `n` from 1 to 4, and its leaf holds the direction's role |
| `group:G` | Its chain validates to the network's root, its leaf holds the direction's role, and its leaf's link grants the group `G` |
| `key:K` | Its proven key is `K`, whatever roles it holds |
| `any-root` | Its chain validates to any root a network of the node declares, the network's own included, and its leaf holds the direction's role |
| `anyone` | Any proven key, with a chain or without one |

The direction's role is `member` for `control`, `in`, `out` and `introduce`, and `relay` for `relay`. A root's or an
authority's own key holds no link, so no role: only `key:` and `anyone` match it.

### Qualifiers

| Qualifier | Matches when |
|---|---|
| `via direct` | The connection's path is direct now |
| `via relay` | The connection's path goes through a relay now |
| `underlay C, …` | The peer's outer IP address, on a direct path, lies in one of the networks `C` — an address and a prefix length, no bit set past the length ([RFC-4291] §2.3, [RFC-4632] §3.1) |

### The bytes of a revocation list

| Part | Bytes |
|---|---|
| List | a COSE_Sign1 message as a link's (`specs/002-chains`), its protected header's type the text `cygnus-revocations-v1` |
| Network | the claim `cy-network`: the network's root key, 32 bytes |
| Order | the claim `cy-order`: two unsigned integers; a list is newer than another of its signer when its first is greater, or its first is equal and its second greater. cygnus gives them no meaning: an epoch and a count, a time and a count, as the signer's tooling chooses |
| Revoked keys | the claim `cy-keys`: a list of Ed25519 public keys, 32 bytes each; left out when empty |
| Revoked links | the claim `cy-links`: a list of link identifiers, 16 bytes each; left out when empty |
| Signer's chain | the claim `cy-chain`: the bytes of the chain of the key that signs the list (`specs/002-chains`), to the network's root, its leaf's link granting the role `lists` |
| Refused | any other claim; an entry twice; a key cygnus refuses (`specs/001-keys-and-identity`) |
| Bounds | at most 1 024 entries in all; at most 40 KiB; at most 16 signers held per network |

### Key Entities

- **Group**: an authority's public key, a depth and a name; what the whitelist admits a peer as.
- **Whitelist**: the ordered groups; a peer takes the first it fits.
- **Blacklist**: the keys and link identifiers the application revokes.
- **Revocation list**: a network's signed list of revoked keys and links, with an order its signer
  states; the newest of each signer is held.
- **Revocations**: the blacklist and the entries of every list held whose signer is not itself revoked
  — by the blacklist, or by a list whose own signer the blacklist leaves alone.
- **Access rule**: a direction, one or more selectors and optional qualifiers; it only allows.
- **Selector**: what a rule matches in a candidate's proven chain or key.
- **Qualifier**: a condition on a connection's path or its peer's outer address.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: A revoked key closes every open connection whose path holds it in under one second, on
  a node with 64 connections.
- **SC-002**: Every peer of the tests is admitted into exactly the group its chain fits first, or
  refused, in 100% of the cases.
- **SC-003**: Every candidate of the tests is allowed or refused exactly as the tables *Directions*,
  *Selectors* and *Qualifiers* say, whatever the order its rules are given in.
- **SC-004**: A change of rules closes, in under one second, every open connection it no longer
  allows, on a node with 64 connections.
- **SC-005**: Every revocation list of the repository's test set that `cygnus-core` reads, made again
  by `cygnus-chain` from its signer's key and chain, its network, its order and its entries, has the
  same bytes; and every list `cygnus-chain` makes in the tests is one `cygnus-core` takes.
- **SC-006**: The stable profile's vector list is taken by `cygnus-core` and made again, byte for byte,
  by `cygnus-chain`.

## Assumptions

- The application sources the whitelist, the blacklist and the rules, and secures how it does so;
  cygnus enforces what it is given.
- A network's revocation lists reach its members through the replication (`specs/007-lookup`) or from the
  application; cygnus checks each one, wherever it came from.
- Allowing a peer lets it open a tunnel, and decides nothing about what passes inside one: that is the
  application's — `cygnus-vpn` filters every packet by protocol, port and the identity a chain proves
  (`specs/014-vpn`).

## Related Documentation

- [`docs/membership.md`](../../docs/membership.md) — the whitelist, the blacklist and how a peer is judged
