# Specification: Configuration

**Domain**: `005-configuration`

## Purpose and Scope

cygnus persists nothing and reads no configuration on its own: an application hands it filled-in
structures that cygnus declares. This domain says what those structures hold, how they are validated,
and how cygnus reads them from TOML text — the format it suggests for configuration kept in files —
without ever opening a file itself.

**In scope**: the configuration structures — endpoint options, credentials, access rules, whitelist,
blacklist —; their defaults, which contact nothing unasked; their validation; the TOML reader; secrets
inside configuration.

**Out of scope**: where configuration is kept, whether it is encrypted at rest, and how it reaches the
application — the application's decisions (constitution, Principle I), and the files and grammar
`cygnus-vpn` reads (`specs/014-vpn`); what each option does (`specs/001-keys-and-identity` to
`specs/013-relays`).

## Normative References

| ID | What it governs in this domain |
|---|---|
| `RFC-7468` | The identity key written as PEM text inside configuration |
| `NIST-800-53` | Input validation, error handling |
| `ETSI-303-645` | Validation of input data |

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Configuration as typed values (Priority: P1)

An application builds cygnus's configuration in code — from its own store, an encrypted file, a request —
and hands it to cygnus, which validates every value before using any.

**Why this priority**: cygnus is a library; each application keeps configuration its own way.

**Independent Test**: build a configuration in code and open an endpoint with it; build one with a
value out of bounds and see it refused, naming the value.

**Acceptance Scenarios**:

1. **Given** a configuration built in code, **When** it is handed to cygnus, **Then** cygnus validates it
   whole and uses it
2. **Given** a value out of its bounds, **When** the configuration is validated, **Then** it is refused,
   naming the option, the value and the bound

---

### User Story 2 - The same configuration from TOML text (Priority: P1)

An application that keeps configuration in files reads the file itself and hands cygnus the text; cygnus
parses it into the same structures and validates them the same way.

**Why this priority**: TOML is the format cygnus suggests for files, so applications need not each write
a parser.

**Independent Test**: write a configuration as TOML; parse it; compare with the same configuration built
in code.

**Acceptance Scenarios**:

1. **Given** valid TOML text, **When** cygnus parses it, **Then** it gives the same structures as the
   equivalent configuration built in code
2. **Given** TOML with an unknown key, **When** cygnus parses it, **Then** it is refused, naming the key
   and where it is

### Edge Cases

- The identity key is given as PEM text inside the configuration, keys as hexadecimal text and the
  chain as its text armour; cygnus never reads a path.
- A configuration with no access rule is valid, and admits no one.
- A configuration that cannot be read is refused whole: no part of it is used and nothing is guessed.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001** `[implemented]` — The system MUST declare its configuration as typed structures — the endpoint's options (listen address, application protocol, versions, limits, deadlines, the network the endpoint asks to be admitted to — its root key —, which ways of being found it uses — its members' records, the peers it names —, whether to ask the router for a port mapping, the relays it is found at and those it may reach others through, whether it only measures the former (`specs/013-relays`, FR-019), and the URL of the relay server it runs, which its record announces (`specs/013-relays`)), whether the endpoint serves the members' protocol (`specs/007-lookup`), the credentials (the identity key and its chain), the access rules, the whitelist and the blacklist — that an application can build in code and hand to cygnus.
  - **Standard**: —
  - **Code**: `crates/cygnus-core/src/config/mod.rs`, `crates/cygnus-core/src/config/toml.rs`, `crates/cygnus-core/src/relay/mod.rs`
  - **Test**: `crates/cygnus-core/src/config/tests.rs`, `crates/cygnus-core/src/relay/tests.rs`
- **FR-002** `[implemented]` — The system MUST validate a configuration whole before using any of it — every value within its bounds, every required value present, the key matching the chain's leaf — and refuse it, naming the option, the value and the bound or the reason, without using any part of it.
  - **Standard**: [ETSI-303-645] §5.13-1 · [NIST-800-53] SI-10 (clause not verified)
  - **Code**: `crates/cygnus-core/src/config/mod.rs`, `crates/cygnus-core/src/config/toml.rs`
  - **Test**: `crates/cygnus-core/src/config/tests.rs`
- **FR-003** `[implemented]` — The system MUST give every option a good, recommended default wherever one exists — limits, deadlines, intervals, versions, the application protocol —, documented with the option and overridable by the application, and none for the cryptography, which is the backend's the application plugs in (`specs/004-transport`, FR-037); leave off by default everything that contacts another host unasked — the port mapping, the members' protocol, every relay (`specs/004-transport`, FR-035) —; take the revocations and the access rules as the default admission policy, with no rule given, so that nothing is admitted until a rule allows it; and require only what has no safe default: the identity key and its chain, and the cryptographic backend.
  - **Standard**: —
  - **Code**: `crates/cygnus-core/src/config/mod.rs`, `crates/cygnus-core/src/config/toml.rs`, `crates/cygnus-core/src/access/mod.rs`, `crates/cygnus-core/src/transport/endpoint.rs`
  - **Test**: `crates/cygnus-core/src/config/tests.rs`, `crates/cygnus-core/src/transport/tests.rs`
- **FR-004** `[implemented]` — The system MUST parse TOML text the application gives into the configuration structures, with the identity key as PEM text, keys as hexadecimal text and the chain as its text armour (`specs/002-chains`) inside it; refuse an unknown key, a value of the wrong type and malformed text, naming the key's path and its line; and open no file, read no environment variable and resolve no path.
  - **Standard**: [RFC-7468] §2 · [NIST-800-53] SI-10 (clause not verified)
  - **Code**: `crates/cygnus-core/src/config/toml.rs`
  - **Test**: `crates/cygnus-core/src/config/tests.rs`
- **FR-005** `[implemented]` — The system MUST wipe from memory the secrets a configuration holds — the identity key and its text — when the configuration ceases to exist, and NEVER write them through display or debug formatting.
  - **Standard**: [NIST-800-57] §8.3.4 (clause not verified)
  - **Code**: `crates/cygnus-core/src/config/toml.rs`, `crates/cygnus-core/src/identity/key.rs`, `crates/cygnus-core/src/tls/mod.rs`
  - **Test**: `crates/cygnus-core/src/config/tests.rs`
- **FR-006** `[implemented]` — The system MUST report every failure of this domain as a typed error of its module that says the operation — parse, validate —, the option's path, the value, and the bound or the reason.
  - **Standard**: [NIST-800-53] SI-11 (clause not verified)
  - **Code**: `crates/cygnus-core/src/config/mod.rs`, `crates/cygnus-core/src/config/toml.rs`
  - **Test**: `crates/cygnus-core/src/config/tests.rs`
- **FR-007** `[implemented]` — The system MUST declare, in the endpoint's options, whether it speaks the introduction protocol (`specs/013-relays`, FR-020) and its name — `cygnus-introduce` by default, 1 to 255 bytes, apart from the application protocol's and the members' —, for a member that takes introductions, the relays it may go to for them — at most 4 —, how long an introduction waits for its answer and its dial — 30 seconds by default, from 1 second to 5 minutes —, and how many it holds at once — 16 by default, from 1 to 64 —; refuse, before anything binds, relays for introductions on an endpoint that declares home relays of its own or only measures; and read them from TOML as the rest (FR-004), all off by default.
  - **Standard**: [NIST-800-53] SI-10 (clause not verified)
  - **Code**: `crates/cygnus-core/src/config/mod.rs`, `crates/cygnus-core/src/config/toml.rs`
  - **Test**: `crates/cygnus-core/src/config/tests.rs`

### Key Entities

- **Configuration**: the endpoint's options, the credentials, the access rules, the whitelist and the
  blacklist.
- **Options**: the endpoint's address, protocol, versions, limits, deadlines and intervals, the
  network it asks for, how it is found, its relays, and whether it serves the members' protocol.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: Every configuration built in code has a TOML form that parses back to an equal
  configuration.
- **SC-002**: Every malformed configuration in the tests is refused with the option's path named.

## Assumptions

- The application reads files, decrypts stores or asks a service as it sees fit, and hands cygnus the
  result.

## Related Documentation

- [`docs/config.md`](../../docs/config.md) — the configuration structures and the TOML form
