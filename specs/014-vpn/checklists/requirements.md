# Specification Quality Checklist: VPN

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

- The command `cygnus`, its subcommands and the grammar (FR-001 to FR-010, the tables *Commands* and *Grammar*): the words a person types
- PKCS #8, DER and PEM (FR-004): the key files openssl writes and cygnus reads
- The tunnel device, IPv6, ICMPv6 Packet Too Big and Destination Unreachable, TCP's maximum segment size, QUIC datagrams, UDP (FR-014 to FR-018, FR-022): the packets that cross the host's boundary and the answers the standards fix
- TCP, UDP, ICMP, ports, fragments, a TCP reset, IPv4 and its ICMP answers (FR-038 to FR-041, FR-044, the grammar's `pass`, the table *Limits*): what a firewall reads in the packets that cross the host's boundary, and the answers and idle times the standards fix
- Nebula (Purpose and Scope, FR-008, FR-022, FR-038 to FR-042): the design the constitution names as `cygnus-vpn`'s model
- CBOR in its deterministic encoding (FR-042, the table *The grant*): the bytes a link carries a grant in, which every maker writes the same
- egregora's sealed beacon (FR-024, the grammar's `beacon`): finding members on the local network, signed and encrypted under the network's key, off by default
- merkv and egregora (FR-026, FR-027, SC-006, SC-007): the replicated store and the overlay whose protocols cross the boundary between members
- The MTU of 1 280 bytes and the limits (FR-014, the table *Limits*): IPv6's minimum link MTU and the bounds of the tunnel
- Yggdrasil's derivation (FR-028, FR-032, FR-033, FR-037): the bit layout is the rule, since it makes `cygnus-vpn`'s names Yggdrasil's for the same key
- IPv6, the fd00::/8 range by default, a /64 subnet and RFC 4291 text (FR-029, FR-031, FR-032, FR-034): the address format that crosses the boundary to the network
- UUID version 8 (FR-030, FR-031): the name format other systems read

## Notes

- Items marked incomplete require spec updates before `/speckit-clarify` or `/speckit-plan`
