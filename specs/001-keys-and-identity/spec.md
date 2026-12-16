# Specification: Keys and Identity

**Domain**: `001-keys-and-identity`

## Purpose and Scope

A cygnus node is its key. This domain says where every random byte cygnus draws comes from, how cygnus
takes the private key of an identity from the application and keeps it while it lives, and how a
public key gives the names of a node — a 120-bit identifier, an IPv6 address, a /64 subnet and a
UUID — that carry the key's own leading bits, as Yggdrasil's addresses do, convert into one another
without loss, and each give those bits back as a partial key.

**In scope**: the randomness interface and the generator cygnus ships; accepting and wiping an
identity's private key; the identifier, the address, the subnet and the UUID a public key gives, the
prefix octet addresses are placed under, their text forms and the conversions between them; the
partial key each name gives back, and whether a key matches it.

**Out of scope**: chains (`specs/002-chains`); who is admitted (`specs/003-membership`);
connections (`specs/004-transport`); how configuration is given (`specs/005-configuration`); finding
the whole key an address names — through the peers a node knows, or a lookup — which belongs to
whoever resolves addresses. cygnus makes no key pair for an identity: the application gives it one,
made externally (constitution, Principle I).

## Normative References

| ID | What it governs in this domain |
|---|---|
| `RFC-4086` | Where random bytes come from |
| `RFC-8032` | The Ed25519 keys an identity is |
| `RFC-5958` | The PKCS #8 form a private key is given in |
| `RFC-7468` | The PEM text form of a private key |
| `LIT-YGGDRASIL-ADDRESS` | The derivation of the identifier, the subnet and the partial key from a key |
| `RFC-4193` | The fd00::/8 range an address and a subnet live in by default |
| `RFC-4291` | The text form of an address, and the ranges a configured prefix may not take |
| `RFC-9562` | The version 8 UUID and its `urn:uuid:` form |
| `NIST-800-57` | Wiping keys, one key per purpose |

## User Scenarios & Testing *(mandatory)*

### User Story 1 - A key names a node, four ways (Priority: P1)

An application holding a node's public key asks cygnus for the node's identifier, its IPv6 address, its
subnet and its UUID, and gets the same on every machine; from the identifier, the address or the UUID
it gets the other two back. The names are Yggdrasil's for the same key, under cygnus's prefix.

**Why this priority**: every other part of cygnus — dialing, admission, the tunnel — names peers this
way.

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

### User Story 2 - An address gives back the key's leading bits (Priority: P1)

An application holding only a node's address learns the leading bits of the node's key from it, and
can tell whether a whole key it finds — from a peer it knows, or a lookup — is the one the address
names.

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

### User Story 3 - The operator chooses the prefix (Priority: P2)

An operator places a network's addresses under an octet of their choosing — `fd` unless they say
otherwise — and cygnus refuses an octet whose range the Internet already gives a meaning to.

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

### User Story 4 - The application chooses the randomness (Priority: P1)

An application hands cygnus the generator it trusts — the operating system's, or one of its own — and
every random byte cygnus draws, in every module, comes from it.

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

### User Story 5 - A private key lives only as long as it is used (Priority: P2)

An application gives cygnus the private key of its node; cygnus checks it, uses it, and wipes it from
memory when it is dropped, never printing it.

**Why this priority**: a key cygnus holds is only as safe as cygnus's handling of it in memory.

**Independent Test**: load a key, drop it, and check the memory it held is zero; format it for
display and debug, and see no key bytes.

**Acceptance Scenarios**:

1. **Given** a PKCS #8 Ed25519 private key, **When** cygnus reads it, **Then** it accepts it and gives
   its public key and identifier
2. **Given** a key of another algorithm or a malformed one, **When** cygnus reads it, **Then** it is
   refused with the reason

### Edge Cases

- A UUID of another version, of another variant, or whose two spare bits are not zero is not a cygnus
  identifier, and is refused.
- An identifier whose first bit is set is a subnet's bits, not a node's: it is refused as an
  identifier, as an address and as a UUID.
- A key whose first 128 bits are all zero names no node and is refused wherever a key enters cygnus.
  Nobody can hold its private key — finding one takes about 2^128 key generations — so it can only
  arrive as text or in a link. It is still given a name, its count taken as 127, so that an error can
  name it; the partial key of that name never matches it.
- Two keys share an identifier only when they agree in every bit it carries — about 2^113 key
  generations, at the least, to find one that shares a given node's —; the identifier is a name, and
  admission always checks the key (`specs/004-transport`).
- A key with many leading zero bits carries more of itself in its names, and is harder to share an
  address with: each leading zero bit doubles the work.
- One key in two networks is the same key in both: whatever prefix octet each network uses, the
  handshake shows both the same public key, so the two networks can tell it is one node. A node that
  must not be linked across networks takes one identity per network.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001** `[implemented]` — The system MUST draw every random byte its own modules and its TLS handshake use from the generator the application supplies through cygnus's randomness interface, and from no other source — the transport's internal draws and the key shares of the cryptographic backend's own groups being the written exceptions of `specs/004-transport` (AD-06, AD-07), and an application's own key exchange or cipher suite drawing from whatever it chooses —; and MUST ship an implementation of that interface over the operating system's generator.
  - **Standard**: [RFC-4086] §3 (clause not verified)
  - **Code**: `crates/cygnus-core/src/random/mod.rs`, `crates/cygnus-core/src/tls/mod.rs`, `crates/cygnus-core/src/tls/kx.rs`
  - **Test**: `crates/cygnus-core/src/random/mod.rs`, `crates/cygnus-core/src/tls/tests.rs`, `crates/cygnus-core/src/tls/kx/tests.rs`
- **FR-002** `[implemented]` — The system MUST fail the operation that needed random bytes, with an error, when the generator fails to provide them, and NEVER fall back to another source or invent bytes.
  - **Standard**: [RFC-4086] §3 (clause not verified)
  - **Code**: `crates/cygnus-core/src/random/mod.rs`, `crates/cygnus-core/src/tls/kx.rs`
  - **Test**: `crates/cygnus-core/src/random/mod.rs`, `crates/cygnus-core/src/tls/kx/tests.rs`
- **FR-003** `[implemented]` — The system MUST accept the private key of an identity from the application as an Ed25519 key in PKCS #8, in DER or in PEM, or as its 32-byte seed; refuse a key of any other algorithm, of another length or malformed, saying why; and give its public key.
  - **Standard**: [RFC-8032] §5.1.5 · [RFC-5958] §2 · [RFC-7468] §10 (clause not verified)
  - **Code**: `crates/cygnus-core/src/identity/key.rs`, `crates/cygnus-core/src/tls/mod.rs`
  - **Test**: `crates/cygnus-core/src/identity/key.rs`
- **FR-004** `[implemented]` — The system MUST wipe from memory every private key and every seed it holds when they cease to exist, every copy included, and NEVER write them through display or debug formatting.
  - **Standard**: [NIST-800-57] §8.3.4 (clause not verified)
  - **Code**: `crates/cygnus-core/src/identity/key.rs`, `crates/cygnus-core/src/tls/mod.rs`
  - **Test**: `crates/cygnus-core/src/identity/key.rs`
- **FR-005** `[implemented]` — The system MUST give, from every Ed25519 public key read as 256 bits — its first byte first, each byte's most significant bit first —, a 120-bit identifier: a zero bit; then the count of the key's leading zero bits, at most 127, in seven bits; then the 112 bits that follow the key's first one bit, each inverted — for a key with 128 leading zero bits or more, the count is 127 and the bits are those after its 128th —; computable by whoever holds only the public key, the same on every machine, and equal, for every key with fewer than 128 leading zero bits, to the last 120 bits of the address Yggdrasil gives the same key.
  - **Standard**: [LIT-YGGDRASIL-ADDRESS] `AddrForKey` (clause not verified)
  - **Code**: `crates/cygnus-core/src/identity/mod.rs`
  - **Test**: `crates/cygnus-core/src/identity/tests.rs`
- **FR-006** `[implemented]` — The system MUST give, from every identifier, its IPv6 address: the prefix octet followed by the 120 bits of the identifier, in order; and from every address under the prefix whose ninth bit is zero, the identifier it carries; refusing an address under another octet, or whose ninth bit is set, which lies in the subnets' half of the prefix.
  - **Standard**: [RFC-4193] §3.1 · [RFC-4291] §2.2 · [LIT-YGGDRASIL-ADDRESS] `AddrForKey` (clause not verified)
  - **Code**: `crates/cygnus-core/src/identity/mod.rs`
  - **Test**: `crates/cygnus-core/src/identity/tests.rs`
- **FR-007** `[implemented]` — The system MUST give, from every identifier, its UUID: a version 8, RFC 9562 variant UUID whose 122 free bits hold the 120 bits of the identifier, in order, around the version and variant bits, followed by two bits of zero; and from every such UUID, the identifier it carries; refusing a UUID of another version or variant, whose two last free bits are not zero, or whose first identifier bit is set.
  - **Standard**: [RFC-9562] §5.8 (clause not verified)
  - **Code**: `crates/cygnus-core/src/identity/mod.rs`
  - **Test**: `crates/cygnus-core/src/identity/tests.rs`
- **FR-008** `[implemented]` — The system MUST write and read each name in its text form — the address as RFC 4291 text, the subnet as the RFC 4291 text of its first address followed by `/64`, the UUID as lowercase hyphenated text and as `urn:uuid:` followed by it, the identifier as 30 lowercase hexadecimal digits, the first of them below 8 —, and convert between the identifier, the address and the UUID without loss in every direction.
  - **Standard**: [RFC-4291] §2.2, §2.3 · [RFC-9562] §4 (clause not verified)
  - **Code**: `crates/cygnus-core/src/identity/mod.rs`
  - **Test**: `crates/cygnus-core/src/identity/tests.rs`
- **FR-009** `[implemented]` — The system MUST report every failure of this domain as a typed error of its module that says the operation — draw, read, derive, convert —, on what, the cause, and the limit or value involved.
  - **Standard**: [NIST-800-53] SI-11 (clause not verified)
  - **Code**: `crates/cygnus-core/src/identity/mod.rs`
  - **Test**: `crates/cygnus-core/src/identity/tests.rs`, `crates/cygnus-core/src/identity/key.rs`
- **FR-010** `[implemented]` — The system MUST give, from every identifier, its subnet: the /64 whose first 64 bits are the prefix octet, a one bit, then the identifier's bits 1 to 55 — its count and the 48 bits after it —; and from every address under the prefix whose ninth bit is set, the subnet it lies in; equal, for every key with fewer than 128 leading zero bits, to the subnet Yggdrasil gives the same key, after its first octet and the bit that tells its subnets apart.
  - **Standard**: [LIT-YGGDRASIL-ADDRESS] `SubnetForKey` · [RFC-4291] §2.3 (clause not verified)
  - **Code**: `crates/cygnus-core/src/identity/mod.rs`
  - **Test**: `crates/cygnus-core/src/identity/tests.rs`
- **FR-011** `[implemented]` — The system MUST give, from every identifier and every subnet, the partial key it carries — the count's zero bits, a one bit, then the bits it holds, each inverted back: the count and 113 bits for an identifier, the count and 49 for a subnet — with the number of bits known; and tell whether a public key matches it, that is whether the key's leading bits are exactly those, every other bit of the key left free.
  - **Standard**: [LIT-YGGDRASIL-ADDRESS] `GetKey` (clause not verified)
  - **Code**: `crates/cygnus-core/src/identity/mod.rs`
  - **Test**: `crates/cygnus-core/src/identity/tests.rs`
- **FR-012** `[implemented]` — The system MUST place addresses and subnets under the octet `fd` by default, and under another octet when the configuration names one; refusing an octet whose /8 holds addresses the Internet already gives a meaning to, saying which: `00` (the unspecified, loopback and IPv4-mapped addresses), `01` (the discard prefix), `20` to `3f` (global unicast), `fe` (link-local) and `ff` (multicast).
  - **Standard**: [RFC-4193] §3.1 · [RFC-4291] §2.4 (clause not verified)
  - **Code**: `crates/cygnus-core/src/identity/mod.rs`, `crates/cygnus-core/src/config/mod.rs`, `crates/cygnus-core/src/config/toml.rs`
  - **Test**: `crates/cygnus-core/src/identity/tests.rs`, `crates/cygnus-core/src/config/tests.rs`
- **FR-013** `[implemented]` — The system MUST refuse, wherever a public key enters cygnus from outside — as text, or in a link —, a key whose first 128 bits are all zero, which names no node, saying so.
  - **Standard**: [LIT-YGGDRASIL-ADDRESS] `AddrForKey` (clause not verified)
  - **Code**: `crates/cygnus-core/src/identity/key.rs`, `crates/cygnus-core/src/chain/mod.rs`
  - **Test**: `crates/cygnus-core/src/identity/key.rs`, `crates/cygnus-core/src/chain/tests.rs`

### The names of a node

| Form | Bits | Layout |
|---|---|---|
| Identifier | 120 | `0` · the count of the key's leading zero bits (7 bits, at most 127) · the 112 bits after the key's first one bit, inverted |
| IPv6 address | 128 | the prefix octet (8 bits, `fd` by default) · the identifier |
| Subnet | /64 | the prefix octet · `1` · the identifier's bits 1–55 (the count and 48 bits) · the 64 bits of a host inside it |
| UUID | 128 | identifier bits 0–47 · version `1000` · bits 48–59 · variant `10` · bits 60–119 · `00` |
| Partial key | 256 | the count's zero bits · `1` · the identifier's or the subnet's bits after the count, inverted back · every other bit unknown |

A cygnus address is the address Yggdrasil gives the same key with its first octet, `02`, replaced by the
prefix octet; a cygnus subnet is Yggdrasil's with its first octet, `03`, replaced by the prefix octet and
the top bit of the next octet set. The bits of the key a name carries are exactly Yggdrasil's: 112
after the count in an address, 48 in a subnet.

### Key Entities

- **Randomness interface**: what cygnus draws random bytes from; implemented by the application, with
  an implementation over the operating system's generator shipped by cygnus.
- **Identity key**: an Ed25519 private key the application gives cygnus; wiped when dropped.
- **Identifier**: 120 bits taken from a public key; the canonical name of a node.
- **Prefix**: the octet a network's addresses and subnets begin with; `fd` by default.
- **Address**: the identifier under the prefix, as an IPv6 address.
- **Subnet**: the /64 a node's address opens under the prefix, with the next bit set.
- **UUID**: the identifier as a version 8 UUID.
- **Partial key**: the leading bits of a key that a name carries, and how many; a key matches it when
  its leading bits are exactly those.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: For every one of a hundred thousand keys, converting the identifier to the address and
  the UUID and back gives the same identifier, and the partial keys of its address and its subnet
  match the key.
- **SC-002**: With a counting generator supplied, 100% of the random bytes drawn while opening a
  connection are drawn from it.
- **SC-003**: After a key is dropped, none of the memory it occupied holds a byte of it.
- **SC-004**: The address and the subnet of Yggdrasil's own test key are Yggdrasil's under the octet
  mapping, and the partial keys Yggdrasil gives back from them agree with cygnus's in every bit cygnus
  knows.
- **SC-005**: For every count from 0 to 127, a key with that many leading zero bits gives an identifier
  with that count, and its partial key matches it.

## Accepted Deviations

### AD-02 — A prefix outside the Unique Local range, at the operator's choice

- **Standard**: [RFC-4193] §3.1 · [RFC-4291] §2.4 (clause not verified)
- **What the standard asks**: local addresses in `fd00::/8`; every other range is either assigned a meaning or reserved by the IETF for future assignment
- **What the system does**: places addresses under `fd` by default, and under another octet when the configuration names one — such as `02`, which reproduces Yggdrasil's own addresses — refusing only the octets whose ranges are assigned a meaning (FR-012)
- **Concept**: the prefix is the operator's to choose, as Yggdrasil's design allows; the default complies
- **Reason**: the maintainer chose a configurable prefix, so that networks can be told apart and subnets laid out as each needs
- **Goal**: separate networks, and addresses identical to Yggdrasil's where an operator wants them
- **How it reaches the goal**: one octet, read from the configuration and validated; the key bits a name carries do not change with it
- **Safeguard**: an octet with an assigned meaning is refused; a range reserved for the future is used only on an operator's explicit choice, never by default, and only inside the tunnels cygnus carries

## Assumptions

- The application supplies a generator whose output is unpredictable; cygnus cannot tell a weak
  generator from a strong one, and says so.
- Keys are made externally (constitution, Principle V); cygnus only reads them.
- A key's bits are as random as the key: the count is 0 for half of all keys, 1 for a quarter, and so
  on.

## Related Documentation

- [`docs/random.md`](../../docs/random.md) — the randomness interface and the generator cygnus ships
- [`docs/identity.md`](../../docs/identity.md) — keys, identifiers, addresses, subnets and UUIDs, and why they are derived this way
