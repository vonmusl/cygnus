# Specification Quality Checklist: Transport

**Purpose**: Validate specification completeness and quality before proceeding to planning
**Feature**: [spec.md](../spec.md)

## Content Quality

- [x] No implementation details (languages, frameworks, APIs) — beyond the declared exceptions below
- [x] Focused on user value and business needs
- [x] Written for non-technical stakeholders, as far as a transfer layer allows
- [x] All mandatory sections completed

## Requirement Completeness

- [ ] No [NEEDS CLARIFICATION] markers remain — two in FR-039 and FR-040, for `/speckit-clarify`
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
- ChaCha20-Poly1305 and X25519MLKEM768 by default, Ed25519, AES-128-GCM for the Initial packets and last in every list (FR-002); the TLS 1.3 groups and suites an instance may choose — X25519MLKEM768, SecP256r1MLKEM768, MLKEM768, MLKEM1024, X25519, secp256r1, secp384r1, sntrup761 + X25519 under the private-use number 0xFE31, ChaCha20-Poly1305, AES-256-GCM, AES-128-GCM (FR-031): the cryptographic primitives, the one QUIC fixes, the numbers on the wire
- The interfaces of an application's own key exchange and cipher suite (FR-032, FR-033): the TLS group and suite numbers, the shares, the seal, the open and the header mask they name
- The Web PKI and its signature schemes (FR-034): what the transport's servers prove themselves by
- AWS-LC as the default backend a build may leave out (FR-037, SC-004): what the build compiles is the requirement itself — an application may have to show that it is absent
- Rust alone, SHA-256 and SHA-384, AES-128-GCM for the Initial packets (FR-038): the language of the code is the requirement — a build that carries no cryptography written in another language —, and the hashes and the Initial cipher are those TLS 1.3 and QUIC fix
- The closed profile's primitives, sntrup761 + X25519, ChaCha20-Poly1305, Ed25519 (FR-039, SC-005): a closed list is named or it is not closed
- Application-layer protocol negotiation with the version in the name, session resumption, early data, server name (FR-005, FR-006): TLS security parameters
- UDP (FR-001): the carrier that crosses the network
- The network named by its root key inside the admission message (FR-004): what crosses the boundary encrypted
- Router port mapping (FR-027): the protocols spoken to the local router
- Keep-alive interval 5 s (FR-015): a reliability parameter, the transport's own

## Notes

- Items marked incomplete require spec updates before `/speckit-clarify` or `/speckit-plan`
