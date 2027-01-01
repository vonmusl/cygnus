# Specification Quality Checklist: Relays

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

- iroh's relay protocol, and the search for a direct path coordinated over it (FR-003, FR-006): the protocol relays and their clients speak — the wire that crosses the boundary
- TLS over TCP where UDP is refused (FR-003): the carrier a relay falls back to, and the one exception to one cipher on traffic
- Ed25519, the Web PKI and URLs (FR-001, FR-011): how a relay proves itself
- UDP on IPv4 and on IPv6, and HTTPS (FR-018): the carriers over which the transport's probes reach a relay, which its report tells apart — whether a network refuses UDP is what the report shows
- The rule words `register`, `forward`, `same-root`, and the limits (FR-007 to FR-010, the table *Limits*): the words a person writes, and the bounds every relay keeps

## Notes

- Items marked incomplete require spec updates before `/speckit-clarify` or `/speckit-plan`
