# Specification: Keys and Identity

**Domain**: `001-keys-and-identity`

## Purpose and Scope

A cygnus node is its key: an Ed25519 public key, 32 bytes, held, compared and carried as those bytes —
the one name `cygnus-core` gives a node (constitution, Principle VII). This domain says where every
random byte cygnus draws comes from, how cygnus takes the private key of an identity from the
application and keeps it while it lives, and what a public key is to `cygnus-core`: its 32 bytes, and
nothing derived from them.

**In scope**: the randomness interface, through which the backend's generator is drawn from; the identity's Ed25519, `cygnus-core`'s own; accepting and wiping an
identity's private key; the public key as a node's one name, and its text form.

**Out of scope**: reading and refusing a public key (`specs/002-chains`, FR-001); chains
(`specs/002-chains`); who is admitted (`specs/003-membership`); connections (`specs/004-transport`);
how configuration is given (`specs/005-configuration`); every other name of a node — the identifier,
the IPv6 address, the /64 subnet and the UUID `cygnus-vpn` derives from a key, and finding a key from
an address —, an application's layer that `cygnus-core` leaves to it (`specs/014-vpn`). cygnus makes
no key pair for an identity: the application gives it one, made externally (constitution,
Principle I).

## Normative References

| ID | What it governs in this domain |
|---|---|
| `RFC-4086` | Where random bytes come from |
| `RFC-8032` | The Ed25519 keys an identity is |
| `RFC-5958` | The PKCS #8 form a private key is given in |
| `RFC-7468` | The PEM text form of a private key |
| `NIST-800-57` | Wiping keys, one key per purpose |

## User Scenarios & Testing *(mandatory)*

### User Story 1 - A key is a node's one name (Priority: P1)

An application builds on `cygnus-core` and names every node it meets — a peer, a member, the signer of
a record or of a list — by its public key's 32 bytes, and by nothing else: `cygnus-core` derives no
identifier, address or UUID from a key, and keeps or shows none. A person reads and writes a key as 64
hexadecimal digits.

**Why this priority**: a key is the one name that proves itself; every application names its nodes its
own way above it — `cygnus-vpn` by IPv6 addresses (`specs/014-vpn`) — at no cost to those that need
no other name.

**Independent Test**: open a connection, take a record and refuse a peer; see that every node the
connection, the table, the events and the errors name is named by its key's 32 bytes, and by no other
name.

**Acceptance Scenarios**:

1. **Given** a connection, **When** the application asks who the peer is, **Then** it gets the peer's
   key, its chain, its network and its group, and no name derived from the key
2. **Given** a refusal, **When** its error is written for a person, **Then** it names the node by its
   key's 64 hexadecimal digits

---

### User Story 2 - The application chooses the randomness (Priority: P1)

An application hands cygnus the generator it trusts — its cryptographic backend's, the operating
system's or one of its own — and every random byte cygnus draws, in every module, comes from it.

**Why this priority**: the randomness under the keys and the connections is the root of their
secrecy; the application, not cygnus, decides where it comes from.

**Independent Test**: give cygnus a generator that counts its draws, open a connection, and see every
draw counted; give it one that fails, and see the operation that needed the bytes fail.

**Acceptance Scenarios**:

1. **Given** a generator supplied by the application, **When** cygnus needs random bytes, **Then** it
   draws them from that generator and from no other source
2. **Given** a generator that fails, **When** cygnus needs random bytes, **Then** the operation fails
   with an error and no bytes are invented

---

### User Story 3 - A private key lives only as long as it is used (Priority: P2)

An application gives cygnus the private key of its node; cygnus checks it, uses it, and wipes it from
memory when it is dropped, never printing it.

**Why this priority**: a key cygnus holds is only as safe as cygnus's handling of it in memory.

**Independent Test**: load a key, drop it, and check the memory it held is zero; format it for
display and debug, and see no key bytes.

**Acceptance Scenarios**:

1. **Given** a PKCS #8 Ed25519 private key, **When** cygnus reads it, **Then** it accepts it and gives
   its public key
2. **Given** a key of another algorithm or a malformed one, **When** cygnus reads it, **Then** it is
   refused with the reason

### Edge Cases

- A key whose first 128 bits are all zero is a key like any other to `cygnus-core`, which derives
  nothing from it. Nobody can hold its private key — finding one takes about 2^128 key generations —,
  and `cygnus-vpn`, which can give it no address, refuses it (`specs/014-vpn`).
- A key that is not a point Ed25519 accepts, or that is of small order, is refused wherever a key
  enters (`specs/002-chains`, FR-001).
- One key in two networks is the same key in both: the handshake shows both the same public key, so
  the two networks can tell it is one node. A node that must not be linked across networks takes one
  identity per network.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001** `[implemented]` — The system MUST draw every random byte its own modules and its TLS handshake use from the generator of the cryptographic backend the application plugs in (`specs/004-transport`, FR-037), and from no other source — the transport's internal draws being the written exception of `specs/004-transport` (AD-06) —; and ship no generator of its own.
  - **Standard**: [RFC-4086] §3 (clause not verified)
  - **Code**: `crates/cygnus-core/src/random/mod.rs`, `crates/cygnus-core/src/backend/mod.rs`, `crates/cygnus-core/src/tls/adapt.rs`, `crates/cygnus-core/src/tls/mod.rs`
  - **Test**: `crates/cygnus-core/src/tls/tests.rs`, `crates/cygnus-core/src/transport/tests.rs`
- **FR-002** `[implemented]` — The system MUST fail the operation that needed random bytes, with an error, when the generator fails to provide them, and NEVER fall back to another source or invent bytes.
  - **Standard**: [RFC-4086] §3 (clause not verified)
  - **Code**: `crates/cygnus-core/src/random/mod.rs`, `crates/cygnus-core/src/tls/adapt.rs`, `crates/cygnus-sntrup761/src/lib.rs`
  - **Test**: `crates/cygnus-core/src/random/mod.rs`, `crates/cygnus-core/src/tls/tests.rs`, `crates/cygnus-sntrup761/src/tests.rs`
- **FR-003** `[implemented]` — The system MUST accept the private key of an identity from the application as an Ed25519 key in PKCS #8, in DER or in PEM, or as its 32-byte seed; refuse a key of any other algorithm, of another length or malformed, saying why; and give its public key.
  - **Standard**: [RFC-8032] §5.1.5 · [RFC-5958] §2 · [RFC-7468] §10 (clause not verified)
  - **Code**: `crates/cygnus-core/src/identity/key.rs`, `crates/cygnus-core/src/tls/mod.rs`
  - **Test**: `crates/cygnus-core/src/identity/key.rs`
- **FR-004** `[implemented]` — The system MUST wipe from memory every private key and every seed it holds when they cease to exist, every copy included, and NEVER write them through display or debug formatting.
  - **Standard**: [NIST-800-57] §8.3.4 (clause not verified)
  - **Code**: `crates/cygnus-core/src/identity/key.rs`, `crates/cygnus-core/src/tls/mod.rs`
  - **Test**: `crates/cygnus-core/src/identity/key.rs`
- **FR-009** `[implemented]` — The system MUST report every failure of this domain as a typed error of its module that says the operation — draw, read —, on what, the cause, and the limit or value involved.
  - **Standard**: [NIST-800-53] SI-11 (clause not verified)
  - **Code**: `crates/cygnus-core/src/identity/mod.rs`
  - **Test**: `crates/cygnus-core/src/identity/key.rs`
- **FR-014** `[implemented]` — The system MUST name every node by its Ed25519 public key alone — its 32 bytes, held, compared and carried as those bytes in every structure, event and error it gives —, derive no other name from a key and map no key to an address; and write a key as text — 64 lowercase hexadecimal digits — only where a person reads or writes it.
  - **Standard**: [RFC-8032] §5.1.5 (clause not verified)
  - **Code**: `crates/cygnus-core/src/identity/key.rs`, `crates/cygnus-core/src/identity/mod.rs`, `crates/cygnus-core/src/transport/error.rs`, `crates/cygnus-core/src/members/mod.rs`
  - **Test**: `crates/cygnus-core/src/identity/key.rs`, `crates/cygnus-core/src/transport/tests.rs`, `crates/cygnus-core/src/members/tests.rs`
- **FR-015** `[implemented]` — The system MUST make every Ed25519 operation — deriving an identity's public key from its private key, checking that 32 bytes are a public key, signing what the node signs, checking every signature: a peer's proof, a chain's links, a revocation list, a record — with its own Ed25519 implementation, in one module, built with no standard library, and take none from the cryptographic backend (`specs/004-transport`, FR-037): Ed25519 is the one signature scheme, never a choice, and the one cryptographic implementation `cygnus-core` compiles (`specs/004-transport`, FR-038).
  - **Standard**: [RFC-8032] §5.1 (clause not verified)
  - **Code**: `crates/cygnus-core/src/identity/key.rs`, `crates/cygnus-core/src/tls/mod.rs`
  - **Test**: `crates/cygnus-core/src/identity/key.rs`, `crates/cygnus-core/src/tls/tests.rs`

### Key Entities

- **Randomness interface**: what cygnus draws random bytes from; implemented by the application's
  cryptographic backend, with no implementation shipped by cygnus.
- **Identity key**: an Ed25519 private key the application gives cygnus; wiped when dropped.
- **Public key**: an Ed25519 public key, 32 bytes: the one name of a node.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-002**: With a counting generator supplied, 100% of the random bytes drawn while opening a
  connection are drawn from it.
- **SC-003**: After a key is dropped, none of the memory it occupied holds a byte of it.
- **SC-006**: In 100% of the tests, every node `cygnus-core` names to the application — the peer of a
  connection, a member of the table, the subject of an event, the node an error is about — is named by
  the 32 bytes of its key, and by no other name.

## Assumptions

- The application supplies a generator whose output is unpredictable; cygnus cannot tell a weak
  generator from a strong one, and says so.
- Keys are made externally (constitution, Principle V); cygnus only reads them.

## Related Documentation

- [`docs/random.md`](../../docs/random.md) — the randomness interface, which the backend implements
- [`docs/identity.md`](../../docs/identity.md) — the key, a node's one name, and how a private key is held
