# Specification Quality Checklist: Certificates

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

- Ed25519 and EdDSA (FR-001, FR-002, FR-010, FR-011): the signature primitive of the constitution's closed list, and its name in COSE
- COSE_Sign1, CBOR Web Token claims, the confirmation claim and CBOR's deterministic encoding (FR-011, the tables *The bytes of a link* and *The claims of a link*): the public standards the bytes external tools sign are built from
- The type `cygnus-link-v2`, the claim names `cy-*`, the roles `member`, `relay`, `issuer` and `lists`, and the text armour (FR-011, FR-012, FR-013, FR-016): the words on the wire and in a chain's file
- PKCS #8 in PEM, in the form openssl writes (FR-014, User Story 4): the file a private key lives in, which `cygnus-core`, openssl and `cygnus-chain` must all read
- `cygnus-chain` and `scripts/chain.sh` (FR-014, FR-015, FR-017, User Story 4, SC-005): the two makers the constitution names (Principle V), each proven against the other

## Notes

- Items marked incomplete require spec updates before `/speckit-clarify` or `/speckit-plan`
