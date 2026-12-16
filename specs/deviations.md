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
| `002-chains` | FR-002 | A chain of COSE links validated against an authority, each signature over its COSE signature structure, giving the path with link identifiers and the leaf's roles and groups | Validates 128-byte links signed over `cygnus-chain-v1` · 0x00 · key above · key, giving the keys of the path (`crates/cygnus-core/src/chain/mod.rs`) | Design review D24–D25, approved by the maintainer; closes in the chain-v2 work |
| `002-chains` | FR-007 | A chain grants the proven key the roles and groups its leaf's link states, within what every issuer could grant | Chains carry no role or group | Design review D24, approved by the maintainer; closes in the chain-v2 work |
| `002-chains` | FR-010 | Every COSE link checked on its own, with no authority, before any policy | Checks every 128-byte link on its own (`crates/cygnus-core/src/chain/mod.rs`) | Design review D24, approved by the maintainer; closes in the chain-v2 work |
| `002-chains` | FR-011 | Links read as COSE_Sign1 with CWT claims, chains as CBOR arrays or their text armour, in deterministic encoding, unknown claims refused | Reads 128-byte links, as bytes or 256 hexadecimal digits | Design review D24, approved by the maintainer; closes in the chain-v2 work |
| `002-chains` | FR-012 | Only a key holding the role `issuer` signs below it, within the depth it was granted | Any key on the path may sign below it; depth is bounded only by the policy | Design review D24–D25, approved by the maintainer; closes in the chain-v2 work |
| `002-chains` | FR-013 | A link grants no role, group, time or depth beyond its issuer's | Links grant nothing but the key | Design review D25, approved by the maintainer; closes in the chain-v2 work |
| `002-chains` | FR-014 | A link outside its time of validity, with five minutes' tolerance, or with no readable clock, is refused | Links do not expire | Design review D24–D25, approved by the maintainer; closes in the chain-v2 work |
| `003-membership` | FR-004 | Revocation lists are taken only once their signature verifies under a key granted `lists` by the root | No revocation list exists; the lists are taken as given (`crates/cygnus-core/src/lists/mod.rs`) | Design review D21, approved by the maintainer; closes in the access-rules work |
| `003-membership` | FR-007 | Access rules as an admission policy: allow-only, union, deny with no rule | The whitelist and the blacklist are the only policy cygnus offers besides a function | Design review D18, approved by the maintainer; closes in the access-rules work |
| `003-membership` | FR-008 | Rules judged by direction: `control`, `in`, `out`, and `relay` for the relay client | Admission knows the use, not the side | Design review D20, approved by the maintainer; closes in the access-rules work |
| `003-membership` | FR-009 | The selectors `root:`, `authority:`, `group:`, `key:`, `any-root`, `anyone`, keys named whole | Only whitelist groups: an authority and a depth | Design review D22, approved by the maintainer; closes in the access-rules work |
| `003-membership` | FR-010 | A network's signed revocation lists, with a growing sequence, feed the revocations and re-judge at once | No revocation list exists | Design review D21, approved by the maintainer; closes in the access-rules work |
| `003-membership` | FR-011 | The qualifiers `via direct`, `via relay` and `underlay`, re-judged when the path or outer address changes | No qualifier exists | Design review D18, approved by the maintainer; closes in the access-rules work |
| `003-membership` | FR-012 | Rules and revocations changed live re-judge every open connection at once, each verdict published | Only whitelist and blacklist changes re-judge (`crates/cygnus-core/src/lists/mod.rs`) | Design review D18, D21, approved by the maintainer; closes in the access-rules work |
| `003-membership` | FR-013 | Rules judge only identities and IP addresses, never protocol or port | No rule exists | Design review D19, approved by the maintainer; closes in the access-rules work |
| `003-membership` | FR-014 | The default policy: revocations first, code 2, then the rules, code 1 | The whitelist and the blacklist are the default the configuration requires | Design review D18, D21, approved by the maintainer; closes in the access-rules work |
| `004-transport` | FR-004 | The admission message names the network, inside the encryption; admission is told the network and the side | The admission message carries the chain alone (`crates/cygnus-core/src/transport/admit.rs`) | Design review D15, D20, approved by the maintainer; closes in the access-rules work |
| `004-transport` | FR-009 | A connection gives the network its peer was admitted to | A connection gives no network | Design review D15, approved by the maintainer; closes in the access-rules work |
| `004-transport` | FR-028 | The candidate carries the network asked for and the side | The candidate carries the key, the chain and the use (`crates/cygnus-core/src/admission/mod.rs`) | Design review D15, D20, approved by the maintainer; closes in the access-rules work |
| `005-configuration` | FR-001 | The structures hold the network, the ways of being found, the relays and the access rules | They hold none of these (`crates/cygnus-core/src/config/mod.rs`) | Design review D02, D12, D15, D18, approved by the maintainer; closes in the work of each |
| `005-configuration` | FR-003 | Everything that contacts another host off by default; the revocations and rules the default policy; only the key and chain required | Nothing contacts another host by default; the whitelist and the blacklist are the default policy, and the whitelist is required (`crates/cygnus-core/src/config/mod.rs`) | Design review D18, approved by the maintainer; closes in the access-rules work |
| `005-configuration` | FR-004 | The chain read from its text armour in TOML | The chain is read as links in hexadecimal text (`crates/cygnus-core/src/config/toml.rs`) | Design review D24, approved by the maintainer; closes in the chain-v2 work |
| `007-lookup` | FR-001 | No links or replication of its own; the members' protocol served to a replication the application plugs in, records and lists taken from it, the node's own record offered to it | No links and no replication: the lookup among linked nodes is gone, and nothing serves the members' protocol | Maintainer's decision of 2026-12-16, the members' table replicated by merkv over egregora, above `cygnus-core`; closes in the membership-records work |
| `007-lookup` | FR-002 | Links name the protocol `cygnus-members` | No connection names the members' protocol | Design review D05, approved by the maintainer; closes in the membership-records work |
| `007-lookup` | FR-009 | Lookups answered from the local table alone, no message sent | No lookup by address exists | Design review D05–D06, approved by the maintainer; closes in the membership-records work |
| `007-lookup` | FR-010 | The dial takes the locators and home relays from the table | The dial takes only the locators it is given (`crates/cygnus-core/src/transport/endpoint.rs`) | Design review D05, approved by the maintainer; closes in the membership-records work |
| `007-lookup` | FR-011 | Record v2: network, key, sequence, locators, home relays, distances, chain, signed under `cygnus-record-v2` | No record is signed | Design review D05, D10, approved by the maintainer; closes in the membership-records work |
| `007-lookup` | FR-012 | Bounds on what the replication hands in: a record or list by size, refused before any signature is checked; records per network | No record or list is taken, so none is bounded | Design review D05, maintainer's decision of 2026-12-16, the members' table replicated by merkv over egregora, above `cygnus-core`; closes in the membership-records work |
| `007-lookup` | FR-013 | The table offered as a subscription | No lookup and no table are offered | Design review D05, approved by the maintainer; closes in the membership-records work |
| `007-lookup` | FR-014 | Errors of taking, offering, judging and looking up | The domain has no module and no errors | Design review D05, approved by the maintainer; closes in the membership-records work |
| `007-lookup` | FR-015 | The judgement offered to the replication on its own, before it keeps or passes on; records and lists taken in any order, any number of times, alike | No judgement is offered: nothing takes records | Maintainer's decision of 2026-12-16, the members' table replicated by merkv over egregora, above `cygnus-core`; closes in the membership-records work |
| `007-lookup` | FR-016 | A record kept only when its signature, chain, revocations and `control` rules pass | No record is taken | Design review D05, approved by the maintainer; closes in the membership-records work |
| `007-lookup` | FR-017 | At most 4 096 records per network, new keys refused above it with an event | No record is held | Design review D05, approved by the maintainer; closes in the membership-records work |
| `007-lookup` | FR-018 | A record ended only by events — replaced, revoked, its chain or the rules failing —, never by its age | No record is held | Design review D05, approved by the maintainer; closes in the membership-records work |
| `007-lookup` | FR-019 | Revocation lists taken from and offered to the replication | No revocation list exists | Design review D21, approved by the maintainer; closes in the membership-records work |
| `013-relays` | FR-001 | Only declared relays, or announced ones a `relay` rule allows; none by default | No relay is used | Design review D09, approved by the maintainer; closes in the relays work |
| `013-relays` | FR-002 | Home and dial relays, a peer reached through a relay in both | No relay is used | Design review D12, approved by the maintainer; closes in the relays work |
| `013-relays` | FR-003 | First packets through a relay at once, the direct path sought beside them | No relay is used | Design review D11, approved by the maintainer; closes in the relays work |
| `013-relays` | FR-004 | The relay with the smallest sum of round trips, smoothed, with a margin | No relay is used | Design review D08, D10, approved by the maintainer; closes in the relays work |
| `013-relays` | FR-005 | Round trips to relays measured and published in the record | No relay is used | Design review D10, approved by the maintainer; closes in the relays work |
| `013-relays` | FR-006 | A relay server run on a member, carrying the ends' cipher untouched | No relay server | Design review D09, approved by the maintainer; closes in the relays work |
| `013-relays` | FR-007 | Clients register with their chain, kept only under a `register` rule | No relay server | Design review D13, approved by the maintainer; closes in the relays work |
| `013-relays` | FR-008 | Pairs carried only under a `forward` rule, same-root among declared roots | No relay server | Design review D13, approved by the maintainer; closes in the relays work |
| `013-relays` | FR-009 | Clients and pairs re-judged at once on a change of rules or revocations | No relay server | Design review D13, approved by the maintainer; closes in the relays work |
| `013-relays` | FR-010 | Bandwidth and new pairs bounded per key; clients and pairs capped | No relay server | Design review D13, approved by the maintainer; closes in the relays work |
| `013-relays` | FR-011 | Stock relays spoken to with the peers' suites, checked under the Web PKI, and marked as checking no chain | No relay is used | Design review D09, approved by the maintainer; closes in the relays work |
| `013-relays` | FR-012 | Each network's relays kept apart; one key never twice at one relay | No relay is used | Design review D12, D30, approved by the maintainer; closes in the relays work |
| `013-relays` | FR-013 | Each connection's path, direct or relayed, published | No relay is used | Design review D29, approved by the maintainer; closes in the relays work |
| `013-relays` | FR-014 | Typed errors of registering, choosing, carrying and judging | No relay is used | Design review D09, approved by the maintainer; closes in the relays work |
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
| `014-vpn` | FR-013 | The relay server from a `relay-server` block | `cygnus-vpn` does not exist | Design review D28, approved by the maintainer; closes in the vpn-config work |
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
