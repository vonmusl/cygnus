# Specification Deviations

**Every requirement the specification demands and the code does not meet yet — one row each. The list is empty before any new feature starts.**

---

## 📐 How this list is used

🧭 A **specification deviation** is a functional requirement in the `[pending]` state: the specification says the system MUST do it, and the code does not do it yet. It is written in two places that move together — the requirement's state in its domain's `spec.md`, and its row here — and `tests/contracts/spec-format.sh` refuses one without the other.

🚦 **This list MUST be empty before any new feature starts**, and before any specification is extended (constitution, "Specification deviations come first"). A deviation closes in one of two ways: the code comes to meet the requirement, or the maintainer changes the requirement and the code meets the new text on the same branch. **The row leaves in the same commit that changes the requirement's state.**

🔍 Code found breaking an `[implemented]` requirement is a deviation found: the requirement goes back to `[pending]`, gets its row here, and is fixed first. Only the maintainer opens a deviation on purpose.

---

## 📋 Open deviations

| Specification | Requirement | What the specification requires | What the code does today | Why it is open |
|---|---|---|---|---|
| `003-membership` | FR-015 | A revocation list naming its own signer, an issuer on its signer's chain, a link of that chain or the root refused whole | Such a list is held: its entries on its own signer's path silence every list whose signer's path holds them, its own among them, and revoke no member (`crates/cygnus-core/src/access/revocation.rs`) | The maintainer's decision (2026-12-18): a root or its own issuers cannot revoke themselves; closes in the relays work, before `cygnus-core` is published |
| `005-configuration` | FR-001 | The structures hold the relays the endpoint is found at and those it may reach others through, and no prefix octet of addresses | They hold everything else — the network, the ways of being found, the members' protocol, the access rules —, not the relays (`crates/cygnus-core/src/config/mod.rs`) | Design review D02, D12, D15, D18, approved by the maintainer; all but the relays closed in the access-rules, membership-records and keys-only work; the relays close in the relays work |
| `007-lookup` | FR-010 | The dial takes the home relays from the table, beside its locators | The dial takes the table's locators; no record names a relay (`crates/cygnus-core/src/transport/endpoint.rs`) | Design review D05, approved by the maintainer; the locators closed in the membership-records work, the relays close in the relays work |
| `007-lookup` | FR-011 | The record's home relays and distances to relays, and a new record when they change | The record holds the network, key, order, locators and chain, signed anew when the locators change or past its own key's record brought back; no relay or distance (`crates/cygnus-core/src/record/mod.rs`) | Design review D05, D10, approved by the maintainer; all but the relays closed in the membership-records work, the relays close in the relays work |
| `007-lookup` | FR-013 | Each member's home relays in the subscription; the lookup by key alone | The subscription gives every member's key, locators and order, and the members' connections; no record names a relay (`crates/cygnus-core/src/members/mod.rs`) | Design review D05, approved by the maintainer; the lookup by key alone closed in the keys-only work; the relays close in the relays work |
| `013-relays` | FR-001 | Only declared relays, or announced ones a `relay` rule allows; none by default | No relay is used | Design review D09, approved by the maintainer; closes in the relays work |
| `013-relays` | FR-002 | Home and dial relays, a peer reached through a relay in both | No relay is used | Design review D12, approved by the maintainer; closes in the relays work |
| `013-relays` | FR-003 | First packets through a relay at once, the direct path sought beside them | No relay is used | Design review D11, approved by the maintainer; closes in the relays work |
| `013-relays` | FR-004 | The relay with the smallest sum of round trips, smoothed, with a margin | No relay is used | Design review D08, D10, approved by the maintainer; closes in the relays work |
| `013-relays` | FR-005 | Round trips to relays measured and published in the record | No relay is used | Design review D10, approved by the maintainer; closes in the relays work |
| `013-relays` | FR-006 | A relay server run on a member, carrying the ends' cipher untouched | No relay server; `cygnus-relay` does not exist | Design review D09, approved by the maintainer; closes in the relays work, in `cygnus-relay` (the maintainer, 2026-12-18: the relay server is a crate of its own) |
| `013-relays` | FR-007 | Clients register with their chain, kept only under a `register` rule | No relay server; `cygnus-relay` does not exist | Design review D13, approved by the maintainer; closes in the relays work, in `cygnus-relay` (the maintainer, 2026-12-18: the relay server is a crate of its own) |
| `013-relays` | FR-008 | Pairs carried only under a `forward` rule, same-root among declared roots | No relay server; `cygnus-relay` does not exist | Design review D13, approved by the maintainer; closes in the relays work, in `cygnus-relay` (the maintainer, 2026-12-18: the relay server is a crate of its own) |
| `013-relays` | FR-009 | Clients and pairs re-judged at once on a change of rules or revocations | No relay server; `cygnus-relay` does not exist | Design review D13, approved by the maintainer; closes in the relays work, in `cygnus-relay` (the maintainer, 2026-12-18: the relay server is a crate of its own) |
| `013-relays` | FR-010 | Bandwidth and new pairs bounded per key; clients and pairs capped | No relay server; `cygnus-relay` does not exist | Design review D13, approved by the maintainer; closes in the relays work, in `cygnus-relay` (the maintainer, 2026-12-18: the relay server is a crate of its own) |
| `013-relays` | FR-011 | Stock relays spoken to with the peers' suites, checked under the Web PKI, and marked as checking no chain | No relay is used | Design review D09, approved by the maintainer; closes in the relays work |
| `013-relays` | FR-012 | Each network's relays kept apart; one key never twice at one relay | No relay is used | Design review D12, D30, approved by the maintainer; closes in the relays work |
| `013-relays` | FR-013 | Each connection's path, direct or relayed, published | No relay is used | Design review D29, approved by the maintainer; closes in the relays work |
| `013-relays` | FR-014 | Typed errors of registering, choosing, carrying and judging | No relay is used | Design review D09, approved by the maintainer; closes in the relays work |
| `013-relays` | FR-015 | iroh's relay protocol, unchanged, to and as every relay: stock iroh relays as hops when configured; `cygnus-relay` iroh's stock relay with an application layer above it | Stock relays are reached as the transport reaches them (spec 004, FR-034), with no hop chosen; no relay server; `cygnus-relay` does not exist | The maintainer's decision (2026-12-18): cygnus stays wire-compatible with stock iroh, and `cygnus-relay` adds only an application layer above iroh's relay; closes in the relays work |
| `013-relays` | FR-016 | The relay server's configuration in files of its own, apart from any application's | No relay server; `cygnus-relay` does not exist | The maintainer's decision (2026-12-18): the relay daemon's configuration moves from `cygnus-vpn`'s `relay-server` block to `cygnus-relay`'s own files; closes with `cygnus-relay` |
| `014-vpn` | FR-001 | The configuration read in the block grammar | `cygnus-vpn` does not exist | Design review D26, approved by the maintainer; closes in the vpn-config work |
| `014-vpn` | FR-002 | One file or many, the same result; named objects once; collections add up | `cygnus-vpn` does not exist | Design review D26, approved by the maintainer; closes in the vpn-config work |
| `014-vpn` | FR-003 | Nesting as shorthand for `in` | `cygnus-vpn` does not exist | Design review D26, approved by the maintainer; closes in the vpn-config work |
| `014-vpn` | FR-004 | Keys and chains by path; PKCS #8 only; key files no one else can read | `cygnus-vpn` does not exist | Design review D17, D26, approved by the maintainer; closes in the vpn-config work |
| `014-vpn` | FR-005 | Keys named whole in rules and definitions | `cygnus-vpn` does not exist | Design review D22, approved by the maintainer; closes in the vpn-config work |
| `014-vpn` | FR-006 | Relays and rules resolved across levels | `cygnus-vpn` does not exist | Design review D12, D22, approved by the maintainer; closes in the vpn-config work |
| `014-vpn` | FR-007 | Errors and warnings of `cygnus check` | `cygnus-vpn` does not exist | Design review D12, D16, D22, approved by the maintainer; closes in the vpn-config work |
| `014-vpn` | FR-008 | The commands `init`, `check`, `show`, `fmt`, `explain`, `chain inspect`, `run` | `cygnus-vpn` does not exist | Design review D27, approved by the maintainer; closes in the vpn-config work |
| `014-vpn` | FR-009 | Atomic reload | `cygnus-vpn` does not exist | Design review D03, D27, approved by the maintainer; closes in the vpn-config work |
| `014-vpn` | FR-010 | A rate-limited log of refusals | `cygnus-vpn` does not exist | Design review D27, approved by the maintainer; closes in the vpn-config work |
| `014-vpn` | FR-011 | One endpoint per member | `cygnus-vpn` does not exist | Design review D15, approved by the maintainer; closes in the vpn-config work |
| `014-vpn` | FR-012 | A prefix octet per network | `cygnus-vpn` does not exist | Design review D16, approved by the maintainer; closes in the vpn-tunnel work |
| `014-vpn` | FR-013 | No relay server in `cygnus-vpn`: a relaying host runs `cygnus-relay`; the VPN's files name only the relays its nodes use | `cygnus-vpn` does not exist | Design review D28, approved by the maintainer; the maintainer's decision (2026-12-18): the relay server's configuration is `cygnus-relay`'s own; closes in the vpn-config work |
| `014-vpn` | FR-014 | One tunnel device, MTU 1 280 | `cygnus-vpn` does not exist | Design review D29, approved by the maintainer; closes in the vpn-tunnel work |
| `014-vpn` | FR-015 | Packets as datagrams; Packet Too Big; MSS clamping | `cygnus-vpn` does not exist | Design review D29, approved by the maintainer; closes in the vpn-tunnel work |
| `014-vpn` | FR-016 | Forwarding by exact match; longest prefix only for declared routes | `cygnus-vpn` does not exist | Design review D06, approved by the maintainer; closes in the vpn-tunnel work |
| `014-vpn` | FR-017 | Every packet's source checked against its sender and routes | `cygnus-vpn` does not exist | Design review D23, approved by the maintainer; closes in the vpn-tunnel work |
| `014-vpn` | FR-018 | Refused destinations answered as administratively prohibited | `cygnus-vpn` does not exist | Design review D29, approved by the maintainer; closes in the vpn-tunnel work |
| `014-vpn` | FR-019 | First packets held while a tunnel opens | `cygnus-vpn` does not exist | Design review D29, approved by the maintainer; closes in the vpn-tunnel work |
| `014-vpn` | FR-020 | Connections to relays and recent peers kept warm | `cygnus-vpn` does not exist | Design review D29, approved by the maintainer; closes in the vpn-tunnel work |
| `014-vpn` | FR-021 | Peers' names answered on the host | `cygnus-vpn` does not exist | Design review D29, approved by the maintainer; closes in the vpn-tunnel work |
| `014-vpn` | FR-022 | Batched reads and writes, a bounded send queue | `cygnus-vpn` does not exist | Design review D29, approved by the maintainer; closes in the vpn-performance work |
| `014-vpn` | FR-023 | Events of peers, paths and revocations | `cygnus-vpn` does not exist | Design review D29, approved by the maintainer; closes in the vpn-tunnel work |
| `014-vpn` | FR-024 | A network on the local network alone | `cygnus-vpn` does not exist | Design review D30, approved by the maintainer; closes in the vpn-tunnel work |
| `014-vpn` | FR-025 | Typed errors with file and line | `cygnus-vpn` does not exist | Design review D26, approved by the maintainer; closes in the vpn-config work |
| `014-vpn` | FR-026 | Each network's records and revocation list replicated as merkv collections over egregora's cygnus adapter, on admitted connections alone, judged by `cygnus-core` before kept or relayed, and taken out on the event that ends them | `cygnus-vpn` does not exist | Maintainer's decision of 2026-12-16, the members' table replicated by merkv over egregora, above `cygnus-core`; closes in the membership-records work |
| `014-vpn` | FR-027 | Each network's overlay seeded by its named peers, at most 32 links by default, off when the members' protocol is | `cygnus-vpn` does not exist | Maintainer's decision of 2026-12-16, the members' table replicated by merkv over egregora, above `cygnus-core`; closes in the membership-records work |
| `014-vpn` | FR-036 | A key whose first 128 bits are zero refused wherever a key enters `cygnus-vpn` | `cygnus-vpn` holds the names of a key and nothing that takes a key in yet: no configuration, no peer, no member (`crates/cygnus-vpn/src/lib.rs`) | The maintainer's decision (2026-12-17): the IPv6 address is `cygnus-vpn`'s alone (constitution 10.0.0, Principle VII); closes in the vpn-config work |
| `014-vpn` | FR-037 | A member's key found from its address or subnet in the table | `cygnus-vpn` holds no table yet; `cygnus-core` looks a member up by key alone (`crates/cygnus-core/src/members/mod.rs`) | The maintainer's decision (2026-12-17): finding a key from an address left `cygnus-core` for `cygnus-vpn` (constitution 10.0.0, Principle VII); closes in the vpn-tunnel work, over `cygnus-vpn`'s table |
