# Specification Quality Checklist: Membership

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

- Ed25519 (FR-002, FR-010): the key type of the blacklist and of a revocation list's signature, from the constitution's closed list
- COSE_Sign1 and CBOR (FR-010, the table *The bytes of a revocation list*): the public standards a revocation list is built from, as a link is
- The directions `control`, `in`, `out`, `relay`, the selectors `root:`, `authority:`, `group:`, `key:`, `any-root`, `anyone`, the qualifiers `via direct`, `via relay`, `underlay`, and the role `lists` (FR-008 to FR-011): the words a person writes in a rule
- The refusal codes 1 and 2 (FR-006, FR-007, FR-014): the numbers the other end reads

## Notes

- Items marked incomplete require spec updates before `/speckit-clarify` or `/speckit-plan`
