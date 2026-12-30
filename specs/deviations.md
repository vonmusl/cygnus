# Specification Deviations

**Every requirement the specification demands and the code does not meet yet — one row each, naming its crate. A crate's rows are gone before any new feature of that crate starts.**

---

## 📐 How this list is used

🧭 A **specification deviation** is a functional requirement in the `[pending]` state: the specification says the system MUST do it, and the code does not do it yet. It is written in two places that move together — the requirement's state in its domain's `spec.md`, and its row here — and `tests/contracts/spec-format.sh` refuses one without the other.

🧩 **Every row belongs to one crate**: the crate whose code must meet the requirement, one the constitution names. A domain may hold requirements of several crates — `013-relays` holds the peer's side, `cygnus-core`'s, and the relay daemon's, `cygnus-relay`'s —, so the row says which.

🚦 **A crate's rows MUST all be gone before any new feature of that crate starts**, and before any specification is extended for it (constitution, "Specification deviations come first"); another crate's rows do not hold it back. A deviation closes in one of two ways: the code comes to meet the requirement, or the maintainer changes the requirement and the code meets the new text on the same branch. **The row leaves in the same commit that changes the requirement's state.**

🔍 Code found breaking an `[implemented]` requirement is a deviation found: the requirement goes back to `[pending]`, gets its row here, and is fixed first. Only the maintainer opens a deviation on purpose.

---

## 📋 Open deviations

| Specification | Requirement | Crate | What the specification requires | What the code does today | Why it is open |
|---|---|---|---|---|---|
| `002-chains` | FR-014 | `cygnus-chain` | Ed25519 key pairs from the backend's random bytes, read and written as PKCS #8 in PEM as openssl writes them, and as their seed | No crate makes a key: an application runs `scripts/chain.sh` or a tool of its own | Born with the cygnus-chain feature (032), closes on its branch |
| `002-chains` | FR-015 | `cygnus-chain` | A link made in the bytes of spec 002, refused before it is signed when `cygnus-core` would refuse it, and the subject's chain given once validated | No crate signs a link: an application runs `scripts/chain.sh` or writes the format itself | Born with the cygnus-chain feature (032), closes on its branch |
| `003-membership` | FR-016 | `cygnus-chain` | A revocation list made in the bytes of spec 003, refused before it is signed when `cygnus-core` would refuse it, and given once `cygnus-core` would take it | No crate signs a list: an application runs `scripts/chain.sh` or writes the format itself | Born with the cygnus-chain feature (032), closes on its branch |
| `013-relays` | FR-006 | `cygnus-relay` | A relay server run on a member, carrying the ends' cipher untouched | No relay server; `cygnus-relay` does not exist | Design review D09, approved by the maintainer; closes in the relays work, in `cygnus-relay` (the maintainer, 2026-12-18: the relay server is a crate of its own) |
| `013-relays` | FR-007 | `cygnus-relay` | Clients register with their chain, kept only under a `register` rule | No relay server; `cygnus-relay` does not exist | Design review D13, approved by the maintainer; closes in the relays work, in `cygnus-relay` (the maintainer, 2026-12-18: the relay server is a crate of its own) |
| `013-relays` | FR-008 | `cygnus-relay` | Pairs carried only under a `forward` rule, same-root among declared roots | No relay server; `cygnus-relay` does not exist | Design review D13, approved by the maintainer; closes in the relays work, in `cygnus-relay` (the maintainer, 2026-12-18: the relay server is a crate of its own) |
| `013-relays` | FR-009 | `cygnus-relay` | Clients and pairs re-judged at once on a change of rules or revocations | No relay server; `cygnus-relay` does not exist | Design review D13, approved by the maintainer; closes in the relays work, in `cygnus-relay` (the maintainer, 2026-12-18: the relay server is a crate of its own) |
| `013-relays` | FR-010 | `cygnus-relay` | Bandwidth and new pairs bounded per key; clients and pairs capped | No relay server; `cygnus-relay` does not exist | Design review D13, approved by the maintainer; closes in the relays work, in `cygnus-relay` (the maintainer, 2026-12-18: the relay server is a crate of its own) |
| `013-relays` | FR-015 | `cygnus-relay` | `cygnus-relay` iroh's stock relay with an application layer above it | A peer reaches stock iroh relays as hops, unchanged, proven against iroh's relay server in the tests (`crates/cygnus-core/src/transport/relayed.rs`); no relay server; `cygnus-relay` does not exist | The maintainer's decision (2026-12-18): cygnus stays wire-compatible with stock iroh, and `cygnus-relay` adds only an application layer above iroh's relay; the peer's side closed in the relays work, the relay's closes with `cygnus-relay` |
| `013-relays` | FR-016 | `cygnus-relay` | The relay server's configuration in files of its own, apart from any application's | No relay server; `cygnus-relay` does not exist | The maintainer's decision (2026-12-18): the relay daemon's configuration moves from `cygnus-vpn`'s `relay-server` block to `cygnus-relay`'s own files; closes with `cygnus-relay` |
| `014-vpn` | FR-001 | `cygnus-vpn` | The configuration read in the block grammar | `cygnus-vpn` does not exist | Design review D26, approved by the maintainer; closes in the vpn-config work |
| `014-vpn` | FR-002 | `cygnus-vpn` | One file or many, the same result; named objects once; collections add up | `cygnus-vpn` does not exist | Design review D26, approved by the maintainer; closes in the vpn-config work |
| `014-vpn` | FR-003 | `cygnus-vpn` | Nesting as shorthand for `in` | `cygnus-vpn` does not exist | Design review D26, approved by the maintainer; closes in the vpn-config work |
| `014-vpn` | FR-004 | `cygnus-vpn` | Keys and chains by path; PKCS #8 only; key files no one else can read | `cygnus-vpn` does not exist | Design review D17, D26, approved by the maintainer; closes in the vpn-config work |
| `014-vpn` | FR-005 | `cygnus-vpn` | Keys named whole in rules and definitions | `cygnus-vpn` does not exist | Design review D22, approved by the maintainer; closes in the vpn-config work |
| `014-vpn` | FR-006 | `cygnus-vpn` | Relays and rules resolved across levels | `cygnus-vpn` does not exist | Design review D12, D22, approved by the maintainer; closes in the vpn-config work |
| `014-vpn` | FR-007 | `cygnus-vpn` | Errors and warnings of `cygnus check` | `cygnus-vpn` does not exist | Design review D12, D16, D22, approved by the maintainer; closes in the vpn-config work |
| `014-vpn` | FR-008 | `cygnus-vpn` | The commands `init`, `check`, `show`, `fmt`, `explain`, `chain inspect`, `run` | `cygnus-vpn` does not exist | Design review D27, approved by the maintainer; closes in the vpn-config work |
| `014-vpn` | FR-009 | `cygnus-vpn` | Atomic reload | `cygnus-vpn` does not exist | Design review D03, D27, approved by the maintainer; closes in the vpn-config work |
| `014-vpn` | FR-010 | `cygnus-vpn` | A rate-limited log of refusals | `cygnus-vpn` does not exist | Design review D27, approved by the maintainer; closes in the vpn-config work |
| `014-vpn` | FR-011 | `cygnus-vpn` | One endpoint per member | `cygnus-vpn` does not exist | Design review D15, approved by the maintainer; closes in the vpn-config work |
| `014-vpn` | FR-012 | `cygnus-vpn` | A prefix octet per network | `cygnus-vpn` does not exist | Design review D16, approved by the maintainer; closes in the vpn-tunnel work |
| `014-vpn` | FR-013 | `cygnus-vpn` | No relay server in `cygnus-vpn`: a relaying host runs `cygnus-relay`; the VPN's files name only the relays its nodes use | `cygnus-vpn` does not exist | Design review D28, approved by the maintainer; the maintainer's decision (2026-12-18): the relay server's configuration is `cygnus-relay`'s own; closes in the vpn-config work |
| `014-vpn` | FR-014 | `cygnus-vpn` | One tunnel device, MTU 1 280 | `cygnus-vpn` does not exist | Design review D29, approved by the maintainer; closes in the vpn-tunnel work |
| `014-vpn` | FR-015 | `cygnus-vpn` | Packets as datagrams; Packet Too Big; MSS clamping | `cygnus-vpn` does not exist | Design review D29, approved by the maintainer; closes in the vpn-tunnel work |
| `014-vpn` | FR-016 | `cygnus-vpn` | Forwarding by exact match; longest prefix only for declared routes | `cygnus-vpn` does not exist | Design review D06, approved by the maintainer; closes in the vpn-tunnel work |
| `014-vpn` | FR-017 | `cygnus-vpn` | Every packet's source checked against its sender and routes | `cygnus-vpn` does not exist | Design review D23, approved by the maintainer; closes in the vpn-tunnel work |
| `014-vpn` | FR-018 | `cygnus-vpn` | Refused destinations answered as administratively prohibited | `cygnus-vpn` does not exist | Design review D29, approved by the maintainer; closes in the vpn-tunnel work |
| `014-vpn` | FR-019 | `cygnus-vpn` | First packets held while a tunnel opens | `cygnus-vpn` does not exist | Design review D29, approved by the maintainer; closes in the vpn-tunnel work |
| `014-vpn` | FR-020 | `cygnus-vpn` | Connections to relays and recent peers kept warm | `cygnus-vpn` does not exist | Design review D29, approved by the maintainer; closes in the vpn-tunnel work |
| `014-vpn` | FR-021 | `cygnus-vpn` | Peers' names answered on the host | `cygnus-vpn` does not exist | Design review D29, approved by the maintainer; closes in the vpn-tunnel work |
| `014-vpn` | FR-022 | `cygnus-vpn` | Batched reads and writes, a bounded send queue | `cygnus-vpn` does not exist | Design review D29, approved by the maintainer; closes in the vpn-performance work |
| `014-vpn` | FR-023 | `cygnus-vpn` | Events of peers, paths and revocations | `cygnus-vpn` does not exist | Design review D29, approved by the maintainer; closes in the vpn-tunnel work |
| `014-vpn` | FR-024 | `cygnus-vpn` | A network on the local network alone | `cygnus-vpn` does not exist | Design review D30, approved by the maintainer; closes in the vpn-tunnel work |
| `014-vpn` | FR-025 | `cygnus-vpn` | Typed errors with file and line | `cygnus-vpn` does not exist | Design review D26, approved by the maintainer; closes in the vpn-config work |
| `014-vpn` | FR-026 | `cygnus-vpn` | Each network's records and revocation list replicated as merkv collections over egregora's cygnus adapter, on admitted connections alone, judged by `cygnus-core` before kept or relayed, and taken out on the event that ends them | `cygnus-vpn` does not exist | Maintainer's decision of 2026-12-16, the members' table replicated by merkv over egregora, above `cygnus-core`; closes in the membership-records work |
| `014-vpn` | FR-027 | `cygnus-vpn` | Each network's overlay seeded by its named peers, at most 32 links by default, off when the members' protocol is | `cygnus-vpn` does not exist | Maintainer's decision of 2026-12-16, the members' table replicated by merkv over egregora, above `cygnus-core`; closes in the membership-records work |
| `014-vpn` | FR-036 | `cygnus-vpn` | A key whose first 128 bits are zero refused wherever a key enters `cygnus-vpn` | `cygnus-vpn` holds the names of a key and nothing that takes a key in yet: no configuration, no peer, no member (`crates/cygnus-vpn/src/lib.rs`) | The maintainer's decision (2026-12-17): the IPv6 address is `cygnus-vpn`'s alone (constitution 10.0.0, Principle VII); closes in the vpn-config work |
| `014-vpn` | FR-037 | `cygnus-vpn` | A member's key found from its address or subnet in the table | `cygnus-vpn` holds no table yet; `cygnus-core` looks a member up by key alone (`crates/cygnus-core/src/members/mod.rs`) | The maintainer's decision (2026-12-17): finding a key from an address left `cygnus-core` for `cygnus-vpn` (constitution 10.0.0, Principle VII); closes in the vpn-tunnel work, over `cygnus-vpn`'s table |
