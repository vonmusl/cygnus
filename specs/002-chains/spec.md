# Specification: Chains

**Domain**: `002-chains`

## Purpose and Scope

A peer proves it belongs to a network with a chain of links that ends at an authority the network's
operator holds. Each link is a statement the key above signs about the key below it: that key, the
roles and groups the key holds, what it may grant and how deep — for a key that may
issue links in turn —, and a claim of the application's own, which `cygnus-core` carries and never
reads — `cygnus-vpn`'s grants of addresses and routes (`specs/014-vpn`), as
Nebula's certificates carry a host's networks. A link is built from public standards: a COSE_Sign1 message
whose payload is a CBOR Web Token, its subject's key bound by a proof-of-possession claim, every key
and every signature Ed25519. A link names both ends of what it signs, under a type of its own, so it
cannot be forged, moved under another key, or made by accident by a signature meant for anything
else; and a chain bounds delegation by itself: only a key granted the issuer role signs a link below
it, and nothing a key grants exceeds what it holds. This domain says the bytes of a link and of a
chain, the bytes a link's signature covers, how a chain is validated against an authority, and how a
key, a link and a chain are made. `cygnus-core` validates, and never makes a key or signs a link;
`cygnus-chain`, a crate of its own that `cygnus-core` never depends on, makes them.

**In scope**: reading a key, a link and a chain, in bytes and in text; validating a chain against a
given authority, within a depth when one is given; the issuer role, the depth an issuer grants, and
the attenuation of what each link grants; the path, the link identifiers,
the roles and the groups a validated chain gives, and the application's claim of each link on its path; in `cygnus-chain`, making an Ed25519 key pair from
the backend's random bytes, reading and writing it as PKCS #8, and making a link and the chain it
completes.

**Out of scope**: making roots, anchors, leaves, their keys and their links in `cygnus-core` — they are
made outside it, with `cygnus-chain`, `scripts/chain.sh` or any tool (constitution, Principle V);
keeping a private key, which is the application's (constitution, Principle I); what an application's
claim says, and whether each link's lies within the one above it, which is the application's to judge; which authorities, roles and groups a node trusts, and which keys and
links are revoked (`specs/003-membership`); proving that the peer holds the leaf's key, which the
handshake does (`specs/004-transport`).

## Normative References

| ID | What it governs in this domain |
|---|---|
| `RFC-8032` | The Ed25519 signatures a chain is made of, and their strict verification |
| `DJB-ED25519` | Ed25519 |
| `RFC-9052` | The COSE_Sign1 envelope of a link, its headers, and the bytes its signature covers |
| `RFC-9053` | EdDSA in COSE, and the Ed25519 COSE key a link carries |
| `RFC-8392` | The CBOR Web Token claims of a link: its identifier |
| `RFC-8747` | The confirmation claim that binds a link to its subject's key |
| `RFC-8949` | CBOR, and the deterministic encoding a link is read in |
| `RFC-9596` | The type in a link's protected header |
| `RFC-4648` | The base64 of a chain's text armour |
| `RFC-7468` | The lines of a chain's text armour, and the PEM text of a private key |
| `RFC-5958` | The PKCS #8 structure of a private key, as openssl writes it |
| `RFC-8410` | The algorithm identifier and the private key's form of an Ed25519 key in PKCS #8 |
| `RFC-5280` | The path validation of X.509, whose recorded failures each rule of cygnus's validation answers |
| `NIST-800-53` | Bounds on what a chain can make a node do, error handling |

## User Scenarios & Testing *(mandatory)*

### User Story 1 - A chain is checked against an authority, and only that one (Priority: P1)

An application gives cygnus an authority's public key; a peer presents its chain; cygnus says whether the
chain reaches that authority by valid links, and gives the keys it passes through, the identifiers of
their links, and the roles and groups its leaf holds.

**Why this priority**: admission rests entirely on this check.

**Independent Test**: make a root, an anchor and a leaf externally; validate the leaf's chain against
the root; validate it against another root and see it refused.

**Acceptance Scenarios**:

1. **Given** a leaf signed by an anchor signed by the root, **When** the chain is validated against
   the root, **Then** it passes, giving the leaf's key and the anchor's, their links' identifiers, and
   the leaf's roles and groups
2. **Given** the same chain, **When** it is validated against another root, **Then** it is refused
3. **Given** the same chain, **When** it is validated against the anchor, **Then** it passes at depth 1,
   the link above ignored

---

### User Story 2 - A chain made by any tool is read the same way (Priority: P1)

An operator writes a link's claims, has openssl sign the bytes the link's signature covers, or any other
tool that signs the same bytes; cygnus reads and validates the link without caring which tool made it.

**Why this priority**: cygnus makes no key and signs nothing, so it must accept what external tools make.

**Independent Test**: sign the same link's bytes with openssl and with another Ed25519 implementation,
and validate both; read the chain from its text armour and from its bytes, and get the same chain.

**Acceptance Scenarios**:

1. **Given** a chain in its text armour, **When** cygnus reads it, **Then** it gives every link's issuer,
   subject, identifier, roles, groups and grants
2. **Given** text that is not a chain's armour, bytes that are not in CBOR's deterministic encoding, or
   a link with a claim cygnus does not know, **When** cygnus reads it, **Then** it is refused, saying where

---

### User Story 3 - A member cannot mint members (Priority: P1)

The root grants an anchor the issuer role, the group `staff` and a depth of one; the anchor signs
members. A member, holding no issuer role, signs a key of its own; the anchor signs a key into the
group `admins`, which it was never granted. Both links are refused.

**Why this priority**: without it, any key one level below an authority could issue keys of its own,
the mistake X.509's missing issuer constraints let happen.

**Independent Test**: make the chains above with the repository's tooling; validate each against the
root; see the member's own link and the anchor's grant of `admins` refused, naming the rule.

**Acceptance Scenarios**:

1. **Given** a link signed by a key that holds no issuer role, **When** its chain is validated, **Then**
   it is refused
2. **Given** a link that grants a role, a group or a depth beyond its issuer's, **When** its
   chain is validated, **Then** it is refused
3. **Given** an issuer granted a depth of one, **When** a chain holds two links below it, **Then** it is
   refused

---

### User Story 4 - An application makes its network's chains (Priority: P2)

An application that runs its network's authority takes `cygnus-chain`: it makes the root's key pair
from its backend's random bytes, has the root issue an anchor and the anchor issue members, and hands
each member its chain as text. Every chain it is given, `cygnus-core` validates; a link the issuer may
not sign is refused before it is signed; and for the same keys, identifier and claims, the bytes are
those `scripts/chain.sh` makes with openssl.

**Why this priority**: the format is cygnus's own, so an application should not have to write it, nor
run a script to make its members' chains.

**Independent Test**: make a root, an anchor and a member with `cygnus-chain` and validate the member's
chain in `cygnus-core`; re-make every link of the repository's test set from its issuer's key, its
identifier and its claims, and compare the bytes.

**Acceptance Scenarios**:

1. **Given** a root's key pair made from the backend's random bytes, **When** it issues an anchor of
   the role `issuer` and the anchor a member of the group `staff`, **Then** the member's chain validates
   against the root, giving its key, the two identifiers and the group `staff`
2. **Given** a link `scripts/chain.sh` made, **When** `cygnus-chain` makes a link from its issuer's key,
   its identifier, subject and claims, **Then** the bytes are the same
3. **Given** an anchor granted the group `staff` alone, **When** it is asked to issue a key into the
   group `admins`, **Then** nothing is signed and the refusal names the rule
4. **Given** a key pair `cygnus-chain` made, **When** it is written as PKCS #8 in PEM, **Then**
   `cygnus-core` and openssl read the same key; and a key openssl wrote reads and writes back the same
   text
5. **Given** an application's claim, **When** `cygnus-chain` and `scripts/chain.sh` each make a link
   carrying it, **Then** the bytes are the same, and `cygnus-core` gives the claim back unchanged with
   the validated chain, having read none of it

---

### Edge Cases

- A chain of more than four links is refused before any signature is checked.
- A link whose issuer is its own subject, or whose issuer is not the subject of the link after it, is
  refused before any signature is checked.
- A link whose protected header names another algorithm or another type, or holds anything else, is
  refused; the unprotected header is never read for a decision.
- A signature over anything but the exact bytes this specification fixes — another type, another
  payload, another protected header — does not verify.
- A key of small order, or a signature that is not canonical, does not verify.
- The same link encoded otherwise than in CBOR's deterministic encoding is refused, so a link has one
  form only.
- `cygnus-chain` writes a link's roles in one order whatever order it is given them, so it makes the
  bytes of a link `scripts/chain.sh` wrote with its roles in that order; a link with its roles in
  another order reads the same in `cygnus-core`, and is not made again byte for byte.
- An application's claim is bytes to `cygnus-core`: whatever they hold, the link is validated by the
  rest of its claims, and a link too large for its bound with them is refused.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001** `[implemented]` — The system MUST read a public key from its 32 bytes or its text of 64 hexadecimal digits, upper or lower case; and refuse bytes or text of another length, a character that is not a hexadecimal digit, or a key that is not a point Ed25519 accepts or is of small order, naming the length, the position or the reason — and refuse no key for what an application might derive from it (constitution, Principle VII).
  - **Standard**: [RFC-8032] §5.1.3 (clause not verified)
  - **Code**: `crates/cygnus-core/src/chain/mod.rs`, `crates/cygnus-core/src/identity/key.rs`
  - **Test**: `crates/cygnus-core/src/chain/tests.rs`, `crates/cygnus-core/src/identity/key.rs`
- **FR-002** `[implemented]` — The system MUST validate a chain — its links, leaf first, each link's issuer the subject of the link after it — against an authority key it is given: refuse a chain whose links do not follow on so; verify each link's signature with Ed25519, strictly, under its issuer's key, over the bytes the table *The bytes of a link* gives, from the leaf up to the link whose issuer is the authority; apply to every link on that path the rules of FR-012 and FR-013; and give, when it passes, the path — every key from the leaf to the authority, each with its link's identifier — and the roles and groups the leaf's link grants. The links after that one are not read.
  - **Standard**: [RFC-8032] §5.1.7 · [RFC-9052] §4.4 · [RFC-5280] §6.1 (clause not verified)
  - **Code**: `crates/cygnus-core/src/chain/mod.rs`, `crates/cygnus-core/src/cose/mod.rs`, `crates/cygnus-core/src/cose/cbor.rs`
  - **Test**: `crates/cygnus-core/src/chain/tests.rs`
- **FR-003** `[implemented]` — The system MUST validate a chain against an authority within a depth when it is given one — 0 the authority's own key, the chain then empty or its leaf's key the authority's; 1 a key the authority signed; 2 a key signed by one of those; and so on — and refuse a chain that reaches the authority only deeper than that.
  - **Standard**: —
  - **Code**: `crates/cygnus-core/src/chain/mod.rs`
  - **Test**: `crates/cygnus-core/src/chain/tests.rs`
- **FR-004** `[implemented]` — The system MUST refuse a chain of more than four links, before checking any signature.
  - **Standard**: [NIST-800-53] SC-5 (clause not verified)
  - **Code**: `crates/cygnus-core/src/chain/mod.rs`
  - **Test**: `crates/cygnus-core/src/chain/tests.rs`
- **FR-005** `[implemented]` — The system MUST validate a chain against the authority it is given and only against it — NEVER against a trust store of the operating system or anything else it was not given.
  - **Standard**: —
  - **Code**: `crates/cygnus-core/src/chain/mod.rs`, `crates/cygnus-core/src/lists/mod.rs`
  - **Test**: `crates/cygnus-core/src/chain/tests.rs`
- **FR-007** `[implemented]` — The system MUST decide identity only by the key the handshake proved: a chain grants that key, under the authority it reaches, the roles and groups its leaf's link states, within what every issuer above it could grant, and nothing more — never a name or an identity of its own.
  - **Standard**: [RFC-8747] §3 (clause not verified)
  - **Code**: `crates/cygnus-core/src/chain/mod.rs`, `crates/cygnus-core/src/transport/admit.rs`
  - **Test**: `crates/cygnus-core/src/chain/tests.rs`, `crates/cygnus-core/src/transport/tests.rs`
- **FR-008** `[implemented]` — `cygnus-core` MUST NOT generate a key pair nor sign a link: every key and link it reads is made outside it.
  - **Standard**: —
  - **Code**: `crates/cygnus-core/src/chain/mod.rs`, `scripts/chain.sh`
  - **Test**: no test
- **FR-009** `[implemented]` — The system MUST report every failure of this domain as a typed error of its module that says the operation — read, validate —, the link and its place in the chain, the cause, and the limit involved.
  - **Standard**: [NIST-800-53] SI-11 (clause not verified)
  - **Code**: `crates/cygnus-core/src/chain/mod.rs`
  - **Test**: `crates/cygnus-core/src/chain/tests.rs`
- **FR-010** `[implemented]` — The system MUST check every link of a chain on its own — read whole (FR-011), the links following on, each link's signature verified strictly under its issuer's key over the bytes the table *The bytes of a link* gives — with no authority given, so that a chain is known sound before any admission policy judges whom it reaches.
  - **Standard**: [RFC-8032] §5.1.7 · [RFC-9052] §4.4 (clause not verified)
  - **Code**: `crates/cygnus-core/src/chain/mod.rs`, `crates/cygnus-core/src/transport/admit.rs`
  - **Test**: `crates/cygnus-core/src/chain/tests.rs`, `crates/cygnus-core/src/transport/admit.rs`
- **FR-011** `[implemented]` — The system MUST read a link as the COSE_Sign1 message of the table *The bytes of a link*, its payload the claims of the table *The claims of a link*, and a chain as a CBOR array of up to four links, leaf first — none for a node whose own key is an authority —, or as that array's text armour; decode each whole, within the bounds of those tables, in CBOR's deterministic encoding; read the algorithm from the protected header alone; and refuse bytes or text that do not form exactly that — another algorithm, another type, a protected header with anything more, a claim the table does not name, a value of the wrong type or size, a key whose first 128 bits are all zero, a link whose issuer is its own subject, an encoding that is not the deterministic one — naming the link, the place and the reason.
  - **Standard**: [RFC-9052] §4.2 · [RFC-9053] §2.2 · [RFC-8392] §3 · [RFC-8747] §3 · [RFC-8949] §4.2 · [RFC-9596] §2 · [RFC-4648] §4 · [RFC-7468] §3 (clause not verified)
  - **Code**: `crates/cygnus-core/src/chain/mod.rs`, `crates/cygnus-core/src/cose/mod.rs`, `crates/cygnus-core/src/cose/cbor.rs`, `crates/cygnus-core/src/chain/armour.rs`
  - **Test**: `crates/cygnus-core/src/chain/tests.rs`, `crates/cygnus-core/src/cose/cbor.rs`, `crates/cygnus-core/src/chain/armour.rs`
- **FR-012** `[implemented]` — The system MUST refuse a link signed by a key that may not issue: every key above the leaf on the validated path — but the authority, which is trusted as an issuer by being given — must hold the role `issuer` in its own link; and the links below an issuer on the path must number no more than the depth its link grants.
  - **Standard**: [RFC-5280] §4.2.1.9 (clause not verified)
  - **Code**: `crates/cygnus-core/src/chain/mod.rs`
  - **Test**: `crates/cygnus-core/src/chain/tests.rs`
- **FR-013** `[implemented]` — The system MUST refuse a link that grants more than its issuer holds: its roles and groups, and those it lets its subject grant in turn, must be among those its issuer's link lets it grant, and the depth it grants must be less than its issuer's; what the authority itself grants is bounded only by this specification's tables.
  - **Standard**: [RFC-5280] §4.2.1.10 (clause not verified)
  - **Code**: `crates/cygnus-core/src/chain/mod.rs`
  - **Test**: `crates/cygnus-core/src/chain/tests.rs`
- **FR-014** `[implemented]` — The system MUST offer, in `cygnus-chain` — a crate apart from `cygnus-core`, which never depends on it —, Ed25519 key pairs: made from 32 random bytes of the application's backend (constitution, Principle III), refused when `cygnus-core` would refuse their public key (FR-001); read and written as PKCS #8 in PEM, in the form openssl writes — the algorithm identifier of Ed25519 and the 32-byte private key, no attribute and no public key —, the same text read and written back; and taken from or given as their 32-byte seed. The private half is wiped from memory when dropped and never shown by debug formatting.
  - **Standard**: [RFC-8032] §5.1.5 · [RFC-5958] §2 · [RFC-8410] §7 · [RFC-7468] §10 (clause not verified)
  - **Code**: `crates/cygnus-chain/src/key.rs`
  - **Test**: `crates/cygnus-chain/src/key.rs`, `crates/cygnus-chain/src/tests.rs`
- **FR-015** `[implemented]` — The system MUST make, in `cygnus-chain`, a link: an issuer's key pair, with the chain it presents (empty for an authority), signing a subject's public key with the roles, groups, depth and grants it is given, and an identifier of 16 random bytes from the application's backend or one it is given — in the bytes of the tables *The bytes of a link* and *The claims of a link*, in CBOR's deterministic encoding, the roles in the order member, relay, issuer, lists and the groups in the order given. It MUST refuse, before it signs, a link `cygnus-core` would refuse — a role or group twice, a group of no byte or of more than 64, more than 16 groups, a depth outside 1 to 3 or without the role `issuer`, grants without it, an issuer that is its own subject, a link of more than 1 024 bytes or a chain of more than four links or 4 096 bytes, a grant beyond what the issuer's own link lets it grant (FR-012, FR-013) —, each as a typed error that says what was refused; and give the subject's chain — the new link, then the issuer's chain — only once `cygnus-core` validates it against the key at its top (FR-002).
  - **Standard**: [RFC-9052] §4.2, §4.4 · [RFC-8949] §4.2.1 · [RFC-8032] §5.1.6 (clause not verified)
  - **Code**: `crates/cygnus-chain/src/link.rs`, `crates/cygnus-chain/src/cbor.rs`, `crates/cygnus-chain/src/lib.rs`
  - **Test**: `crates/cygnus-chain/src/cbor.rs`, `crates/cygnus-chain/src/tests.rs`
- **FR-016** `[implemented]` — The system MUST read a link's application claim — the byte string under the claim `cy-app` of the table *The claims of a link* — as bytes it carries and never reads, signed with the link and held within its bound; and give, with a validated chain, the application claim of each link on its path, leaf first, unchanged, so that the application judges them, whether each lies within the one above it included.
  - **Standard**: [RFC-8392] §4 · [RFC-8949] §4.2.1 (clause not verified)
  - **Code**: `crates/cygnus-core/src/chain/mod.rs`
  - **Test**: `crates/cygnus-core/src/chain/tests.rs`
- **FR-017** `[implemented]` — The system MUST write, in `cygnus-chain`, the application claim it is given into the link it makes, as the claim `cy-app`, refusing before it signs a link it makes too large; and `scripts/chain.sh` MUST write the same bytes for the same claim, so that the two makers stay proven against each other.
  - **Standard**: [RFC-8949] §4.2.1 (clause not verified)
  - **Code**: `crates/cygnus-chain/src/link.rs`, `scripts/chain.sh`
  - **Test**: `crates/cygnus-chain/src/tests.rs`
- **FR-018** `[implemented]` — The system MUST read, in every later release, a link and a chain in the bytes of the tables *The bytes of a link* and *The claims of a link* — the type `cygnus-link-v2` — as the stable profile `cygnus-stable-v1` fixes them (`specs/004-transport`, FR-050): every link and chain of the profile's vectors, made from fixed keys, validates against its root with the same path, roles, groups, grants and application claims, and gives back its bytes unchanged; a change of them MUST come as a new type beside, never in its place.
  - **Standard**: [RFC-9052] §4.2 · [RFC-8949] §4.2.1 (clause not verified)
  - **Code**: `crates/cygnus-core/src/chain/mod.rs`, `crates/cygnus-core/vectors/stable-v1/links.hex`, `crates/cygnus-core/vectors/stable-v1/keys.hex`
  - **Test**: `crates/cygnus-core/src/chain/tests.rs`, `crates/cygnus-core/src/vectors.rs`
- **FR-019** `[implemented]` — The system MUST make, in `cygnus-chain`, from the stable profile's fixed keys, identifiers and statements, every link and chain of its vectors and its revocation list (`specs/003-membership`, FR-017), byte for byte, so that the profile's signed bytes have two makers proven against each other.
  - **Standard**: [RFC-9052] §4.2, §4.4 · [RFC-8949] §4.2.1 · [RFC-8032] §5.1.6 (clause not verified)
  - **Code**: `crates/cygnus-chain/src/link.rs`, `crates/cygnus-chain/src/list.rs`
  - **Test**: `crates/cygnus-chain/src/tests.rs`
### The bytes of a link

| Part | Bytes |
|---|---|
| Link | a COSE_Sign1 message, CBOR tag 18: an array of the protected header, the unprotected header, the payload and the signature |
| Protected header | a byte string holding a CBOR map of exactly two entries: `1` (algorithm) = `-8`, EdDSA; `16` (type) = the text `cygnus-link-v2` |
| Unprotected header | an empty map, never read for a decision |
| Payload | a byte string holding the claims of the next table, as one CBOR map |
| Signature | 64 bytes: Ed25519, by the private key of the link's issuer, over the signature structure |
| Signature structure | the CBOR array of the text `Signature1`, the protected header's byte string, an empty byte string, and the payload's byte string, in CBOR's deterministic encoding |
| Chain | a CBOR array of up to four links, leaf first; a node whose own key is an authority presents the empty array |
| Text armour | the chain's bytes in base64, padded, between the lines `-----BEGIN CYGNUS CHAIN-----` and `-----END CYGNUS CHAIN-----`, as PEM's text is; a chain of at least one link |
| Bounds | a link of at most 1 024 bytes; a chain of at most 4 096 bytes |

### The claims of a link

| Claim | Key | Value | Present |
|---|---|---|---|
| Identifier | `7` | 16 bytes that name the link, which a revocation names | always |
| Subject | `8` | a map `{1: key}`, the key a COSE key of type OKP (`1` = `1`), curve Ed25519 (`-1` = `6`) and its 32 bytes (`-2`) | always |
| Issuer | the text `cy-issuer` | 32 bytes: the issuer's Ed25519 public key | always |
| Roles | the text `cy-roles` | the roles the subject holds, each once, of `member`, `relay`, `issuer` and `lists` | when it holds any |
| Groups | the text `cy-groups` | the groups the subject holds, each once, at most 16, each 1 to 64 bytes of UTF-8 | when it holds any |
| Depth | the text `cy-depth` | how many links may follow below the subject, from 1 to 3 | with the role `issuer` only |
| Grants | the text `cy-grants` | a map of `roles` and `groups`, each a list as above: what the subject may grant below it | with the role `issuer` only |
| Application | the text `cy-app` | a byte string, the application's own, which `cygnus-core` carries and never reads | when the application gives one |

Every claim the table does not name refuses the link: a claim of cygnus's is always critical.

### The rules of validation

Each rule answers a failure X.509 implementations have had; each has its requirement and, among the
tests, a chain that breaks it.

| # | A chain is refused when | Requirement |
|---|---|---|
| 1 | A key above the leaf, other than the authority, does not hold the role `issuer`, or more links follow it than its depth | FR-012 |
| 2 | A link grants a role, a group or a depth beyond what its issuer may grant | FR-013 |
| 3 | A protected header names an algorithm other than EdDSA, or a type other than `cygnus-link-v2` | FR-011 |
| 4 | A signature does not verify strictly, or a key is of small order | FR-001, FR-002, FR-010 |
| 5 | The leaf's subject is not the key the handshake proved | `specs/004-transport`, FR-004 |
| 6 | A link holds a claim this specification does not name | FR-011 |
| 7 | A key or link on the path is revoked | `specs/003-membership` |
| 8 | A signature made for anything else is presented as a link's: the type and the signature structure make it fail | FR-002, FR-011 |

### Key Entities

- **Key**: an Ed25519 public key.
- **Link**: a statement an issuer's key signs about a subject's key — its identifier, the roles and groups the subject holds, and, for an issuer, what it may grant and how deep.
- **Chain**: the links a peer presents, leaf first; empty for a node whose own key is an authority.
- **Role**: what a key may do in its network — be a member, relay, issue links, sign revocation lists.
- **Group**: a name a chain grants its leaf, which access rules may select (`specs/003-membership`).
- **Validated path**: the keys from the leaf to the trusted authority, each with its link's
  identifier and its application claim, and the roles and groups the leaf holds.
- **Application claim**: bytes an application signs into a link — `cygnus-vpn`'s grants among them —,
  carried by `cygnus-core` and judged by the application alone.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: Every chain made by the repository's openssl tooling validates, and every one of the
  broken variants in the tests — wrong authority, too deep, a link signed by a key that may not issue,
  a grant beyond the issuer's, another algorithm or type, an unknown
  claim, an encoding that is not the deterministic one, a signature by another key, a link moved under
  another key, links that do not follow on, a link above itself, too long, garbled text — is refused
  with its reason.
- **SC-002**: Validating a chain of four links takes under two milliseconds on a small host.
- **SC-003**: Every rule of the table *The rules of validation* has, among the tests, at least one chain
  that breaks it and is refused with that rule's reason.
- **SC-004**: No input makes the decoder of links and chains panic, loop, or hold more than the bounds
  of the table *The bytes of a link*, under a fuzzer fed with the tests' chains.
- **SC-005**: Every link of the repository's test set that `cygnus-core` reads, made again by
  `cygnus-chain` from its issuer's key, its identifier, its subject and its claims, has the same bytes;
  every key of the test set, read and written again, has the same text; and every chain `cygnus-chain`
  makes in the tests validates in `cygnus-core`.
- **SC-006**: Every link and chain of the stable profile's vectors validates in `cygnus-core` and is
  made again, byte for byte, by `cygnus-chain`, in 100% of the vectors.

## Assumptions

- Keys and links are made outside `cygnus-core`: `cygnus-chain` makes them in Rust; this repository's
  script writes a link's claims and signature structure as CBOR in POSIX `sh` and has openssl sign
  them; each is proven against the other, and an implementor may use any tool that signs the same
  bytes.
- `cygnus-chain` keeps no key: the application stores the PEM text or the seed it is given, as it
  chooses (constitution, Principle I).
- A link states no time and does not expire: ending trust in a key or a link is a revocation's job
  (`specs/003-membership`), so a chain is validated without reading any clock.

## Related Documentation

- [`docs/chain.md`](../../docs/chain.md) — reading keys and links, and validating chains
