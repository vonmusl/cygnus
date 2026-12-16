# Specification: Chains

**Domain**: `002-chains`

## Purpose and Scope

A peer proves it belongs to a network with a chain of links that ends at an authority the network's
operator holds. Each link is a statement the key above signs about the key below it: that key, the
time the link is valid, the roles and groups the key holds, and — for a key that may issue links in
turn — what it may grant and how deep. A link is built from public standards: a COSE_Sign1 message
whose payload is a CBOR Web Token, its subject's key bound by a proof-of-possession claim, every key
and every signature Ed25519. A link names both ends of what it signs, under a type of its own, so it
cannot be forged, moved under another key, or made by accident by a signature meant for anything
else; and a chain bounds delegation by itself: only a key granted the issuer role signs a link below
it, and nothing a key grants exceeds what it holds. This domain says the bytes of a link and of a
chain, the bytes a link's signature covers, and how a chain is validated against an authority. cygnus
validates; it never makes a key or signs a link.

**In scope**: reading a key, a link and a chain, in bytes and in text; validating a chain against a
given authority, within a depth when one is given; the issuer role, the depth an issuer grants, and
the attenuation of what each link grants; a link's time of validity; the path, the link identifiers,
the roles and the groups a validated chain gives.

**Out of scope**: making roots, anchors, leaves, their keys and their links — done externally, with any
tool (constitution, Principle V); which authorities, roles and groups a node trusts, and which keys and
links are revoked (`specs/003-membership`); proving that the peer holds the leaf's key, which the
handshake does (`specs/004-transport`).

## Normative References

| ID | What it governs in this domain |
|---|---|
| `RFC-8032` | The Ed25519 signatures a chain is made of, and their strict verification |
| `DJB-ED25519` | Ed25519 |
| `RFC-9052` | The COSE_Sign1 envelope of a link, its headers, and the bytes its signature covers |
| `RFC-9053` | EdDSA in COSE, and the Ed25519 COSE key a link carries |
| `RFC-8392` | The CBOR Web Token claims of a link: its time of validity, its time of making, its identifier |
| `RFC-8747` | The confirmation claim that binds a link to its subject's key |
| `RFC-8949` | CBOR, and the deterministic encoding a link is read in |
| `RFC-9596` | The type in a link's protected header |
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
   subject, time of validity, identifier, roles, groups and grants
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
2. **Given** a link that grants a role, a group, a time or a depth beyond its issuer's, **When** its
   chain is validated, **Then** it is refused
3. **Given** an issuer granted a depth of one, **When** a chain holds two links below it, **Then** it is
   refused

---

### User Story 4 - A link expires (Priority: P2)

A link states the time it is valid from and until. Before that time, or after it, the link grants
nothing; within a few minutes of either edge, a host whose clock drifts still accepts it.

**Why this priority**: a key that leaks or a device that is lost stops being trusted at a known time,
even if no one revokes it.

**Independent Test**: validate a chain whose leaf's link ended an hour ago, one that starts in an hour,
and one that ended a minute ago; see the first two refused and the third accepted.

**Acceptance Scenarios**:

1. **Given** a link past its end, beyond the tolerance, **When** its chain is validated, **Then** it is
   refused, naming the link and its end
2. **Given** a host whose clock cannot be read, **When** a chain is validated, **Then** it is refused

### Edge Cases

- A chain of more than four links is refused before any signature is checked.
- A link whose issuer is its own subject, or whose issuer is not the subject of the link after it, is
  refused before any signature is checked.
- A link whose protected header names another algorithm or another type, or holds anything else, is
  refused; the unprotected header is never read for a decision.
- A signature over anything but the exact bytes this specification fixes — another type, another
  payload, another protected header — does not verify.
- A key of small order, a key whose first 128 bits are all zero, or a signature that is not canonical,
  does not verify.
- The same link encoded otherwise than in CBOR's deterministic encoding is refused, so a link has one
  form only.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001** `[implemented]` — The system MUST read a public key from its 32 bytes or its text of 64 hexadecimal digits, upper or lower case; and refuse bytes or text of another length, a character that is not a hexadecimal digit, a key that is not a point Ed25519 accepts, or a key whose first 128 bits are all zero, which names no node (`specs/001-keys-and-identity`, FR-013), naming the length, the position or the reason.
  - **Standard**: [RFC-8032] §5.1.3 (clause not verified)
  - **Code**: `crates/cygnus-core/src/chain/mod.rs`, `crates/cygnus-core/src/identity/key.rs`
  - **Test**: `crates/cygnus-core/src/chain/tests.rs`, `crates/cygnus-core/src/identity/key.rs`
- **FR-002** `[pending]` — The system MUST validate a chain — its links, leaf first, each link's issuer the subject of the link after it — against an authority key it is given: refuse a chain whose links do not follow on so; verify each link's signature with Ed25519, strictly, under its issuer's key, over the bytes the table *The bytes of a link* gives, from the leaf up to the link whose issuer is the authority; apply to every link on that path the rules of FR-012 to FR-014; and give, when it passes, the path — every key from the leaf to the authority, each with its link's identifier — and the roles and groups the leaf's link grants. The links after that one are not read.
  - **Standard**: [RFC-8032] §5.1.7 · [RFC-9052] §4.4 · [RFC-5280] §6.1 (clause not verified)
  - **Code**: —
  - **Test**: —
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
- **FR-007** `[pending]` — The system MUST decide identity only by the key the handshake proved: a chain grants that key, under the authority it reaches, the roles and groups its leaf's link states, within what every issuer above it could grant, and nothing more — never a name or an identity of its own.
  - **Standard**: [RFC-8747] §3 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-008** `[implemented]` — The system MUST NOT generate a key pair nor sign a link: every key and link it reads is made externally.
  - **Standard**: —
  - **Code**: `crates/cygnus-core/src/chain/mod.rs`, `scripts/chain.sh`
  - **Test**: no test
- **FR-009** `[implemented]` — The system MUST report every failure of this domain as a typed error of its module that says the operation — read, validate —, the link and its place in the chain, the cause, and the limit involved.
  - **Standard**: [NIST-800-53] SI-11 (clause not verified)
  - **Code**: `crates/cygnus-core/src/chain/mod.rs`
  - **Test**: `crates/cygnus-core/src/chain/tests.rs`
- **FR-010** `[pending]` — The system MUST check every link of a chain on its own — read whole (FR-011), the links following on, each link's signature verified strictly under its issuer's key over the bytes the table *The bytes of a link* gives — with no authority given, so that a chain is known sound before any admission policy judges whom it reaches.
  - **Standard**: [RFC-8032] §5.1.7 · [RFC-9052] §4.4 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-011** `[pending]` — The system MUST read a link as the COSE_Sign1 message of the table *The bytes of a link*, its payload the claims of the table *The claims of a link*, and a chain as a CBOR array of one to four links, leaf first, or as that array's text armour; decode each whole, within the bounds of those tables, in CBOR's deterministic encoding; read the algorithm from the protected header alone; and refuse bytes or text that do not form exactly that — another algorithm, another type, a protected header with anything more, a claim the table does not name, a value of the wrong type or size, a key whose first 128 bits are all zero, a link whose issuer is its own subject, an encoding that is not the deterministic one — naming the link, the place and the reason.
  - **Standard**: [RFC-9052] §4.2 · [RFC-9053] §2.2 · [RFC-8392] §3 · [RFC-8747] §3 · [RFC-8949] §4.2 · [RFC-9596] §2 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-012** `[pending]` — The system MUST refuse a link signed by a key that may not issue: every key above the leaf on the validated path — but the authority, which is trusted as an issuer by being given — must hold the role `issuer` in its own link; and the links below an issuer on the path must number no more than the depth its link grants.
  - **Standard**: [RFC-5280] §4.2.1.9 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-013** `[pending]` — The system MUST refuse a link that grants more than its issuer holds: its roles and groups must be among those its issuer's link lets it grant, its time of validity must lie within its issuer's, and the depth it grants must be less than its issuer's; what the authority itself grants is bounded only by this specification's tables.
  - **Standard**: [RFC-5280] §4.2.1.10 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-014** `[pending]` — The system MUST refuse a link whose time of validity does not hold the current time — read from the host's clock, with a tolerance of five minutes on either edge — and refuse the chain when the clock cannot be read.
  - **Standard**: [RFC-8392] §3.1.4, §3.1.5 (clause not verified)
  - **Code**: —
  - **Test**: —

### The bytes of a link

| Part | Bytes |
|---|---|
| Link | a COSE_Sign1 message, CBOR tag 18: an array of the protected header, the unprotected header, the payload and the signature |
| Protected header | a byte string holding a CBOR map of exactly two entries: `1` (algorithm) = `-8`, EdDSA; `16` (type) = the text `cygnus-link-v2` |
| Unprotected header | an empty map, never read for a decision |
| Payload | a byte string holding the claims of the next table, as one CBOR map |
| Signature | 64 bytes: Ed25519, by the private key of the link's issuer, over the signature structure |
| Signature structure | the CBOR array of the text `Signature1`, the protected header's byte string, an empty byte string, and the payload's byte string, in CBOR's deterministic encoding |
| Chain | a CBOR array of one to four links, leaf first; a node whose own key is an authority presents an empty chain |
| Text armour | the chain's bytes in base64, between the lines `-----BEGIN CYGNUS CHAIN-----` and `-----END CYGNUS CHAIN-----` |
| Bounds | a link of at most 1 024 bytes; a chain of at most 4 096 bytes |

### The claims of a link

| Claim | Key | Value | Present |
|---|---|---|---|
| End of validity | `4` | the time, in seconds since 1970 in UTC, after which the link grants nothing | always |
| Start of validity | `5` | the time before which it grants nothing | always |
| Made | `6` | the time it was made | always |
| Identifier | `7` | 16 bytes that name the link, which a revocation names | always |
| Subject | `8` | a map `{1: key}`, the key a COSE key of type OKP (`1` = `1`), curve Ed25519 (`-1` = `6`) and its 32 bytes (`-2`) | always |
| Issuer | the text `lx-issuer` | 32 bytes: the issuer's Ed25519 public key | always |
| Roles | the text `lx-roles` | the roles the subject holds, each once, of `member`, `relay`, `issuer` and `lists` | when it holds any |
| Groups | the text `lx-groups` | the groups the subject holds, each once, at most 16, each 1 to 64 bytes of UTF-8 | when it holds any |
| Depth | the text `lx-depth` | how many links may follow below the subject, from 1 to 3 | with the role `issuer` only |
| Grants | the text `lx-grants` | a map of `roles` and `groups`, each a list as above: what the subject may grant below it | with the role `issuer` only |

Every claim the table does not name refuses the link: a claim of cygnus's is always critical.

### The rules of validation

Each rule answers a failure X.509 implementations have had; each has its requirement and, among the
tests, a chain that breaks it.

| # | A chain is refused when | Requirement |
|---|---|---|
| 1 | A key above the leaf, other than the authority, does not hold the role `issuer`, or more links follow it than its depth | FR-012 |
| 2 | A link grants a role, a group, a time or a depth beyond what its issuer may grant | FR-013 |
| 3 | A protected header names an algorithm other than EdDSA, or a type other than `cygnus-link-v2` | FR-011 |
| 4 | A signature does not verify strictly, or a key is of small order or names no node | FR-001, FR-002, FR-010 |
| 5 | The leaf's subject is not the key the handshake proved | `specs/004-transport`, FR-004 |
| 6 | A link holds a claim this specification does not name | FR-011 |
| 7 | A link's time of validity does not hold the current time, or the clock cannot be read; a key or link on the path is revoked | FR-014, `specs/003-membership` |
| 8 | A signature made for anything else is presented as a link's: the type and the signature structure make it fail | FR-002, FR-011 |

### Key Entities

- **Key**: an Ed25519 public key.
- **Link**: a statement an issuer's key signs about a subject's key — its time of validity, its
  identifier, the roles and groups the subject holds, and, for an issuer, what it may grant and how deep.
- **Chain**: the links a peer presents, leaf first; empty for a node whose own key is an authority.
- **Role**: what a key may do in its network — be a member, relay, issue links, sign revocation lists.
- **Group**: a name a chain grants its leaf, which access rules may select (`specs/003-membership`).
- **Validated path**: the keys from the leaf to the trusted authority, each with its link's
  identifier, and the roles and groups the leaf holds.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: Every chain made by the repository's openssl tooling validates, and every one of the
  broken variants in the tests — wrong authority, too deep, a link signed by a key that may not issue,
  a grant beyond the issuer's, a link expired or not yet valid, another algorithm or type, an unknown
  claim, an encoding that is not the deterministic one, a signature by another key, a link moved under
  another key, links that do not follow on, a link above itself, too long, garbled text — is refused
  with its reason.
- **SC-002**: Validating a chain of four links takes under two milliseconds on a small host.
- **SC-003**: Every rule of the table *The rules of validation* has, among the tests, at least one chain
  that breaks it and is refused with that rule's reason.
- **SC-004**: No input makes the decoder of links and chains panic, loop, or hold more than the bounds
  of the table *The bytes of a link*, under a fuzzer fed with the tests' chains.

## Assumptions

- Keys and links are made externally; this repository's tooling writes a link's claims and signature
  structure as CBOR in POSIX `sh` and has openssl sign them, and an implementor may use any tool that
  signs the same bytes.
- A host's clock is within the tolerance of the true time when it validates; a host with no clock it
  can read refuses every chain until it has one.
- Ending trust in a key or a link before its time is a revocation's job (`specs/003-membership`).

## Related Documentation

- [`docs/chain.md`](../../docs/chain.md) — reading keys and links, and validating chains
