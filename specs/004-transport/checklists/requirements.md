# Specification Quality Checklist: Transport

**Purpose**: Validate specification completeness and quality before proceeding to planning
**Feature**: [spec.md](../spec.md)

## Content Quality

- [x] No implementation details (languages, frameworks, APIs) — beyond the declared exceptions below
- [x] Focused on user value and business needs
- [x] Written for non-technical stakeholders, as far as a transfer layer allows
- [x] All mandatory sections completed

## Requirement Completeness

- [x] No [NEEDS CLARIFICATION] markers remain
- [x] Requirements are testable and unambiguous
- [x] Success criteria are measurable
- [x] Success criteria are technology-agnostic (no implementation details)
- [x] All acceptance scenarios are defined
- [x] Edge cases are identified
- [x] Scope is clearly bounded
- [x] Dependencies and assumptions identified

## Feature Readiness

- [x] All functional requirements have clear acceptance criteria
- [x] User scenarios cover primary flows
- [x] Feature meets measurable outcomes defined in Success Criteria
- [x] No implementation details leak into specification

## Declared exceptions — where technology is named, and why

The constitution lets a specification name technology only where the name is the rule. This list is
meant to shrink.

- iroh's protocol (Purpose and Scope, AD-03): the peer-to-peer transport other nodes speak — the wire that crosses the boundary
- QUIC version 1, TLS 1.3, raw public keys, QUIC datagrams (FR-001, FR-002, FR-012): the wire protocols that cross the boundary
- QUIC's streams both ways and one way, and their flow control (FR-010, FR-011): what the transport gives an application, as QUIC gives it
- Ed25519 as the one proof, TLS 1.3 in QUIC version 1, AES-128-GCM for the Initial packets (FR-002): what cygnus fixes, the protocol — the rest is the backend's
- The interfaces of the backend's key exchanges and cipher suites (FR-032, FR-033): the TLS group and suite numbers, the shares, the seal, the open and the header mask they name
- sntrup761 and X25519, `cygnus-sntrup761` (FR-042): the construction the crate is, a key exchange any backend may take
- AWS-LC, X25519MLKEM768, X25519, ChaCha20-Poly1305, AES-256-GCM, `cygnus-aws-lc` (FR-043): the backend the crate is, and the primitives the constitution recommends — the requirement is that it offers those and nothing else
- RustCrypto's ML-KEM-768, X25519, ChaCha20-Poly1305, AES-GCM, SHA-2, HMAC and HKDF, X25519MLKEM768's layout, `cygnus-rustcrypto` (FR-045, SC-008): the backend the crate is — the requirement is that it offers FR-043's picks and draws every secret from the generator it is handed
- The transport's random-number library and its hook (FR-046, SC-009, AD-06): the one place the transport as released lets a program choose where its randomness comes from
- The Web PKI and its signature schemes (FR-034): what the transport's servers prove themselves by
- The cryptographic backend and what it gives — key exchanges, cipher suites, the hash, keyed hash and key derivation of their key schedules, AES-128-GCM for QUIC's Initial packets, a Web PKI verifier, a generator (FR-037, FR-038, FR-040, SC-004, SC-005): what the backend must give is the interface's contract, and that cygnus compiles none of it is the requirement itself
- Application-layer protocol negotiation with the version in the name, session resumption, early data, server name (FR-005, FR-006): TLS security parameters
- UDP (FR-001): the carrier that crosses the network
- The network named by its root key inside the admission message (FR-004): what crosses the boundary encrypted
- Router port mapping (FR-027): the protocols spoken to the local router
- Keep-alive interval 5 s (FR-015): a reliability parameter, the transport's own
- The initial round trip, 333 ms, and its bounds, 1 ms and 333 ms (FR-048, SC-011): RFC 9002's default and timer granularity, the values the requirement is about
- ICMP and ICMPv6 destination unreachable (FR-049, AD-13): the reports the requirement says end nothing
- The stable profile's bytes — the ALPN's form, the admission message and its verdict, the close codes, a stream's framing (FR-050, SC-013): the bytes on the wire the requirement freezes
- The QUIC fixed bit and its grease (FR-051, SC-013): the bit on the wire the requirement keeps set

## Notes

- Items marked incomplete require spec updates before `/speckit-clarify` or `/speckit-plan`
