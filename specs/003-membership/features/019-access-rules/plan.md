# Implementation Plan: Access rules

**Branch**: `feature/019-access-rules` | **Specification**: [003-membership](../../spec.md), with [004-transport](../../../004-transport/spec.md) and [005-configuration](../../../005-configuration/spec.md)

**Input**: the open deviations 003 FR-002, FR-004, FR-007 to FR-014, 004 FR-004, FR-009, FR-028 and 005 FR-003
(design review D15, D18 to D22), and the maintainer's decisions of 2026-12-17, below

## Summary

cygnus's default admission policy becomes the **revocations and the access rules**. A rule allows,
for one direction — `control`, `in`, `out` or `relay` —, the candidates any of its selectors matches —
a root, an authority within a depth, a group, a whole key, any declared root, anyone —, under its
qualifiers when it has any — the connection's path now, direct or through a relay, and the network
the peer's outer address lies in. The chain selectors match only a leaf whose link grants the role the
direction calls for. Revocation comes first and always wins: the keys and link identifiers the
application revokes, and those of the network's signed revocation lists, which cygnus takes only when
they verify under a key the root granted `lists`, keeping the newest of each signer by the order it
states. Rules, revocations and lists change while connections are open, and every open connection is
judged again at once; a connection is judged again too when its path moves. The admission message
names the network each end asks for, and the candidate carries it with the side and the path; a
connection gives the network its peer was admitted to. The whitelist stays, as a policy of its own.

## Philosophy and Goals

- **G3 — Networks their owners run**, through **T2** and **T3**: who connects is what the owner's
  rules name, judged on a chain to the owner's root or a whole key, never on a database; revocation by
  the owner's signed lists ends a peer at once, everywhere.
- **G7 — Secure and private by default**, through **T8**: with no rule nothing connects; a rule only
  allows, so a forgotten or mistyped rule fails closed; the network a node asks for travels only inside
  the encrypted connection.
- **G5 — A foundation, not a product**, through **T4** and **T7**: the rules are cygnus's default
  policy and nothing more — the admission interface stays open to any other scheme, and the order a
  revocation list states means what its signer makes it mean, timeless or by a clock.

## Design Questionnaire

Asked of the maintainer, and answered (2026-12-17).

| # | Question | Answer |
|---|---|---|
| Q1 | The revocation list's claim 6, "made", a time: keep or drop? | **Drop it**, and order lists without a clock (Q5). `cygnus-core` must suit a timeless system and a time-based one alike: what is time-based above it — time-ordered values in a replicated store, a site's shared time — lives in the application and in merkv, which cygnus carries; the admission policy is pluggable and may read any clock it trusts; only an expiry inside a link stays refused (constitution 8.0.0) |
| Q2 | The chain selectors match whatever roles the leaf holds? | **Roles are enforced**: `root:`, `authority:`, `group:` and `any-root` match only a leaf whose link grants `member` for `control`, `in` and `out`, and `relay` for `relay`; `key:` and `anyone` name keys outright. **A key may hold one role or several**, with no restriction |
| Q3 | Principle II still lists "a link outside its time, a clock that cannot be read" | Fixed in this branch, in the amendment of Q6 |
| Q4 | 004 US5 scenario 2 says a dial sends "only to that address" | **Reworded**: "to that peer alone" — iroh also probes the addresses the proven peer reports |
| Q5 | How a revocation list is ordered | **An order stated by its signer**: a pair of unsigned numbers, compared first by first; cygnus gives them no meaning. **cygnus keeps the newest list of each lists key**, up to 16 per network, since independent counters cannot be compared across signers; the revocations are their union with the application's own; a list whose signer is revoked counts for nothing. **The ordering is a trait, not a format coupled to the core**: in the membership-records work, where a node signs its own record, `cygnus-core` gains an ordering interface the application implements, with two implementations shipped — a timeless one, the default (an epoch the application persists and raises at each start, a count kept in memory), and a time-based one (the host's clock, never below a floor fixed at build time, never going back). merkv and egregora take the same interface in their own branches, with no dependency among the three |
| Q6 | Principle V's "one key per purpose" forbids Q2's keys of several roles | **Reworded**: a link may grant a key one role or several, and the owner decides; links and lists are signed under their own types, so a signature for one never passes as the other; one key per purpose stays the practice cygnus recommends. Constitution **9.0.0** (a principle relaxed), with Q3's fix |
| — | The maintainer's direction (2026-12-17) | cygnus, egregora and merkv become usable without `std` — `std` a default feature —, so that the whole stack can run in an application on a microcontroller such as an ESP32 with no loss of features or of security; cygnus becomes a leaner, stricter implementation of iroh's protocol with fewer dependencies, once every core feature runs on iroh. Until then every crate is written with that in mind: pure logic on `core` and `alloc`, every bound written, `std` only where the live parts need it |
| — | The maintainer's direction (2026-12-17), continued | Both stand **side by side with the event-driven principle**: constitution 9.0.0 gains **Principle XV, ready for a microcontroller** — the whole stack runs without `std` one day, with no loss of features or of security, and is written for it now —, and **Principle XVI, zero-cost abstractions**, highly favoured across the whole system: an abstraction costs nothing at run time beyond the code it stands for, on every path that runs per packet or per message; dynamic dispatch, allocation and copies only where the choice or the data comes at run time, and off those paths. egregora and merkv take the same two principles in their own branches |

Settled by the principles and the specifications, without a question:

- **The network a node asks for** is an endpoint option, its root's key; left out, it is the root the
  node's own chain ends at — the issuer of its last link, or its own key with no link — so that only the
  key and the chain stay required (005 FR-003). Each end names it in the admission message, after the
  kind byte, as 32 bytes; a key cygnus refuses there is a garbled admission.
- **One network per policy.** The default policy is built for the endpoint's network: a candidate that
  asks for another is refused with code 1, as no rule of it allows (014 FR-011: one endpoint per member,
  a member being one identity in one network). `any-root` matches the roots the policy is given —
  the network's own and those of the node's other networks.
- **The group a peer is admitted into** is the first group its leaf's link grants within what its
  issuers may grant — the chain validated to the network's root —, or none (FR-007). A group becomes a
  name, the text a link grants; a whitelist group's name is text too.
- **`group:G` judges the chain against the network's root**: groups are a network's names.
- **The proven path of a revocation** is every key and every link of the chain presented — the leaf's
  key and each link's issuer and identifier —, every signature of which the transport verified before
  any policy is asked: a revoked key or link anywhere in it refuses the candidate, whatever selector
  would have matched.
- **The blacklist holds link identifiers as well as keys**, as spec 003's Key Entities already say;
  FR-002 says so too, and the whitelist's policy refuses a revoked link as it refuses a blocked key.
- **The path a connection takes** is followed by the events the transport publishes when its selected
  path changes, never by asking it again (Principle XIII). A path cygnus cannot place matches neither
  qualifier, so a rule with a qualifier fails closed.
- **A `relay` rule takes no qualifier**: it judges no connection. Such a rule is refused when built.
- **A prefix with host bits set is refused** in `underlay`: a typo matches nothing rather than more.

## Technical Context

**Crates affected**: `cygnus-core` — `admission/` (the candidate's network, side and path, a group as a
name, holds that follow a connection's path), new `access/` (rules, revocations, revocation lists, the
default policy), new `cose/` (the strict CBOR reader and the COSE_Sign1 envelope, moved out of
`chain/` so that links and lists share them), `chain/` (uses `cose/`), `lists/` (link identifiers in
the blacklist, text groups), `transport/` (the network in the admission message, the candidate, the
peer's network, the path followed), `config/` (the network, the access policy, the optional whitelist).

**New dependencies**: none. `futures-util`, already a direct dependency behind the `stream` feature, is
needed now by the transport itself, to follow iroh's path events (a `Stream`); iroh depends on it
already, so it costs no crate. The `stream` feature goes, and `Events::into_stream` is always offered.
Adding `futures-core` instead would add a dependency name for the same trait.

**Wire and disk formats**: the admission message gains the network: `0x01`, the network's root key
(32 bytes), the chain's length (two bytes, big-endian), the chain. A node of this branch and one of
`master` refuse each other's admission as garbled. New: the revocation list (`cygnus-revocations-v1`).

**Cryptography**: none added. Ed25519, verified strictly, over COSE's signature structure, for lists
as for links.

**Hosts and networks**: a connection judged again when its path moves is confirmed only on a real
network, where a path can move (003 `checklists/field.md`, new); every other rule runs in the test
container on loopback.

**Tests**: native — the rules' table (every direction, selector, qualifier and role, in any order of the
rules), the revocations and lists (every refusal of FR-010, the order per signer, a signer revoked, the
bounds), the transport (the network named and given, the side, code 1 and code 2 on the wire, 64
connections closed in under a second on a revocation and on a change of rules); `scripts/chain.sh`
makes revocation lists with openssl, and a test signs the same list with ed25519-dalek and compares.

**Performance goals**: SC-001 and SC-004 — 64 connections judged again and closed in under one second.

**Constraints**: the judgement is pure — no lock, no I/O, no clock — over `core` and `alloc`; only the
policy's shared state and the transport use `std`.

## Standards Consulted

`CYGNUS_STANDARDS_DIR` is not set on this host: every citation carries `(clause not verified)`.

| ID | Clauses | Text checked | What it decides in this plan |
|---|---|---|---|
| RFC-9052 | §4.2, §4.4 | no — clause not verified | a revocation list's envelope and the bytes its signature covers |
| RFC-9596 | §2 | no — clause not verified | `cygnus-revocations-v1` in the protected header |
| RFC-8949 | §4.2.1 | no — clause not verified | the list's one encoding |
| RFC-8032 | §5.1.7 | no — clause not verified | strict verification |
| RFC-4291 | §2.3 | no — clause not verified | an IPv6 prefix in `underlay` |
| RFC-4632 | §3.1 | no — clause not verified | an IPv4 prefix in `underlay` (added to the catalogue) |
| NIST-800-53 | AC-2, AC-3, AC-4 | no — clause not verified | revocation, allow-only enforcement, directions |

## Constitution Check

| Principle / rule | Verdict |
|---|---|
| I Transfer only | pass — cygnus judges lists made externally; it signs none |
| II Fail closed | pass — no rule, no admission; an unplaced path matches no qualifier; a list that does not verify changes nothing |
| V Independent authorities | pass under 9.0.0 — roles enforced, several per key at the owner's choice; trust ends by revocation |
| VI Every wire encrypted | pass — the network travels inside the encrypted connection, never in the ALPN |
| IX Opaque library | pass — no iroh, rustls or CBOR type in a public signature |
| X Explicit errors | pass — each refusal names the rule's direction, the key or link revoked, the network |
| XI Distrust of packages | pass — no dependency added; `futures-util` is required instead of optional |
| XIII Event-driven | pass — changes and path moves re-judge at once; no timer |
| XV Ready for a microcontroller (9.0.0) | pass — the judgement, the rules and the lists are pure, on `core` and `alloc`, every size bounded; `std` only in the shared state and the transport |
| XVI Zero-cost abstractions (9.0.0) | pass — nothing new runs per packet; the policy is chosen at run time and judged once per connection and per change, so its dynamic dispatch is off the hot path; the rules borrow the candidate's chain and allocate only the validated paths they must |
| XIV Deny by default | pass — this branch is that principle's code |
| Hard rules 4, 5, 6, 7, 9 | pass — the lists bounded before any signature; one function stores the policy's state |
| Hard rule 25 | pass — there is no deny rule |

## Open Specification Deviations

| Specification | Requirement | What the code does today | Does this plan fix it? |
|---|---|---|---|
| `003-membership` | FR-002 | The blacklist holds keys alone; the row opened by this plan, as the Key Entities already said | yes |
| `003-membership` | FR-004, FR-007 to FR-014 | The whitelist and the blacklist are the only policy | yes |
| `004-transport` | FR-004, FR-009, FR-028 | The admission message carries the chain alone | yes |
| `005-configuration` | FR-003 | The whitelist is required, and the lists are the default | yes |
| `005-configuration` | FR-001 | The structures hold no network, ways of being found, relays or rules | in part: the network and the rules; its row stays for the members' records and the relays |
| `007-lookup`, `013-relays` | as each row says | as each row says | no |

## Standards Deviations Found

None.

## Impact on the Living Specification

| Specification | Requirement | Change |
|---|---|---|
| `.specify/memory/constitution.md` | Principles II, V; new XV, XVI; the Map; hard rules | 9.0.0: no time in Principle II's list (Q3); a key may hold several roles, one key per purpose the recommended practice (Q6); Principle XV, ready for a microcontroller, and Principle XVI, zero-cost abstractions, with their reasoning from the philosophy and a hard rule each |
| `specs/003-membership/spec.md` | FR-002 | the blacklist holds link identifiers too: `[pending]` with its row, then `[implemented]` |
| `specs/003-membership/spec.md` | FR-007, FR-009, the table *Selectors* | the group from the chain validated to the network's root; the role each direction calls for (Q2) |
| `specs/003-membership/spec.md` | FR-010, the table *The bytes of a revocation list*, US2, Key Entities | no time; the order; the newest list per signer, at most 16; a revoked signer's list counts for nothing (Q1, Q5) |
| `specs/003-membership/spec.md` | FR-002, FR-004, FR-007 to FR-014 | `[implemented]`, FR-011 `[field validation]` |
| `specs/004-transport/spec.md` | US5 scenario 2 | "to that peer alone" (Q4) |
| `specs/004-transport/spec.md` | FR-004, FR-009, FR-028 | `[implemented]` |
| `specs/005-configuration/spec.md` | FR-003 | `[implemented]` |
| `specs/standards.md` | `RFC-8392`; `RFC-4632` | no time claim in a list; IPv4 prefixes added |
| `specs/deviations.md` | the rows above | out; 005 FR-001's row says what is left |
| `AGENTS.md` | Coding conventions | written with `no_std` in mind |

## Project Structure

### Documents of this feature

```text
specs/003-membership/
├── spec.md
├── checklists/          # requirements.md; field.md, new: a path that moves
├── plan.md  research.md  data-model.md  quickstart.md  contracts/api.md  tasks.md
└── features/019-access-rules/   # where they move in the PR that closes the work
```

### Source code

```text
crates/cygnus-core/src/cose/mod.rs         # the COSE_Sign1 envelope: read, its signature structure
crates/cygnus-core/src/cose/cbor.rs        # the strict reader (moved from chain/)
crates/cygnus-core/src/chain/mod.rs        # links read through cose/
crates/cygnus-core/src/access/mod.rs       # Access: the default policy, its shared state, its errors
crates/cygnus-core/src/access/rules.rs     # Direction, Selector, Via, Prefix, Rule, the judgement
crates/cygnus-core/src/access/revocation.rs # Order, RevocationList, the held lists
crates/cygnus-core/src/access/tests.rs
crates/cygnus-core/src/admission/mod.rs, tests.rs   # Candidate, Path, Follow, GroupName
crates/cygnus-core/src/lists/mod.rs, tests.rs       # link identifiers, text groups
crates/cygnus-core/src/transport/admit.rs, endpoint.rs, mod.rs, error.rs, tests.rs
crates/cygnus-core/src/config/mod.rs, toml.rs, tests.rs
crates/cygnus-core/Cargo.toml              # futures-util required; the stream feature gone
scripts/chain.sh                           # revocation lists, keys with each role
docs/access.md (new) docs/admission.md docs/membership.md docs/transport.md docs/config.md docs/chain.md docs/organization.md
```

**Structure decision**: the rules and revocations are a module of their own, `access/`, beside `lists/`:
two policies, each implementing `admission::Admission`. The CBOR reader and the COSE envelope move to
`cose/`, shared by links and lists, so neither module reaches into the other.

## Complexity Tracking

> Not needed: no violation to justify.
