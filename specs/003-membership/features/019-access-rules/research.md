# Research: Access rules

Every decision of the plan that was not the maintainer's, with what was weighed.

## R1 — The default policy is one type, the revocations inside it

- **Decision**: `access::Access` implements `admission::Admission` and holds, together, the network it
  admits to, the roots `any-root` matches, the rules, the application's revocations and the revocation
  lists taken. A candidate is judged in one function: the revocations, then the network, then the rules.
- **Why**: FR-014 asks for revocations and rules *together* as the default. A `Stack` of a revocations
  layer and a rules layer would let the first layer's group name the peer — the revocations have no
  group to give — and would judge each candidate twice over shared state.
- **Alternatives**: two policies in a `Stack` (above); the rules inside `lists/` (the whitelist is a
  policy of its own, FR-006, and keeps its file).

## R2 — The judgement is pure, the state is shared

- **Decision**: `access/rules.rs` and `access/revocation.rs` hold no lock, read no clock and do no I/O:
  given the rules, the revocations, a candidate's facts and its path, they answer. `access/mod.rs`
  holds the shared state (`RwLock`), the open connections (weakly) and the one function every change
  goes through (hard rule 7), as `lists/` does today.
- **Why**: hard rule 7; the maintainer's direction — the judgement must run without `std` one day, and
  only the live part needs `std`'s locks. The pure modules use `core` and `alloc` paths, and clippy's
  `std_instead_of_core` and `std_instead_of_alloc` hold them to it.

## R3 — What a selector validates against, and which role

| Selector | Validated against | Depth | Role required |
|---|---|---|---|
| `root:K` | `K` | 4, the most a chain holds | the direction's |
| `authority:K depth n` | `K` | `n` | the direction's |
| `group:G` | the network's root | 4 | the direction's, and `G` among the leaf's groups |
| `any-root` | each root the policy is given | 4 | the direction's |
| `key:K` | — | — | none |
| `anyone` | — | — | none |

The direction's role is `member` for `control`, `in` and `out`, and `relay` for `relay` (Q2). A key the
chain's authority is itself — no link — holds no role, so it matches only `key:` and `anyone`.

## R4 — The path a connection takes, followed by events

- **Decision**: `admission::Path` is `Direct(SocketAddr)`, `Relayed` or `Unknown`. The transport takes
  it from the connection's selected path when admission runs, and follows iroh's path events
  (`Connection::path_events`): on every change of the selected path — and on a lagged stream, after
  reading the paths again —, it tells the policy through the connection's hold (`admission::Follow`).
  The policy judges the connection again with the new path.
- **Why**: FR-011; Principle XIII — the transport publishes the change, nothing asks for it.
- **The trait for the stream**: iroh's event stream is a `futures_core::Stream`. `futures-util`, a
  direct dependency already, behind the `stream` feature, gives `StreamExt::next`; iroh depends on it, so
  making it required costs no crate. `futures-core` alone would add a name to the closed list for the same
  trait.
- **What cannot be tested here**: a path moves only on a real network or through a relay; on loopback
  in a container there is one path. The policy's re-judgement is tested by moving the path through the
  hold; the transport's listener is a field check (CHK001 of 003). With relays (spec 013), `via relay`
  gets an end-to-end test.

## R5 — The order of a revocation list, and the newest per signer

- **Decision**: `cy-order` is a CBOR array of two unsigned integers; lists compare by the first, then the
  second. cygnus keeps, per network, the newest list of each signer — the key whose link grants
  `lists` —, at most 16 signers; a list from a 17th is refused, naming the bound. A list replaces its
  signer's held list only when its order is greater. The revocations in force are the application's and
  those of every held list whose signer's path holds no key or link that the application or any held list
  revokes.
- **Why**: Q5. A pair holds both a timeless order — an epoch raised at each start, a count kept in
  memory — and a time-based one — a trusted time, a count within it —, so cygnus need not know which.
  Independent signers' counters cannot be compared, so the order is per signer. A signer whose key or
  issuer is revoked is no longer believed, as a certificate revocation list whose issuer is revoked; a
  stolen list key thus cannot shut the network out for good, and the owner re-issues its entries under
  another key.
- **Held whatever its signer's state, counted in one pass**: a list is held when it verifies, its
  signer is granted `lists` by the root and its order is the signer's newest — never refused because its
  signer is revoked, or two nodes that received the same lists in another order would hold different
  ones and disagree for good. The revocations in force are then worked out in one pass, with no
  fixpoint: a list whose signer the application's blacklist revokes says nothing at all; the entries of
  every other held list are heard; and a list counts when its signer's path holds nothing the
  blacklist or a heard list revokes. So two signers that revoke each other both count for nothing, a
  signer that revokes its own path retires, and a stolen list key — even one that revokes the root,
  which silences every list — is undone by the application's blacklist alone, its lists then heard by
  no one.
- **The ordering interface** (Q5) comes with the records a node signs (spec 007, the membership-records
  work): this branch only compares orders made by the signer's tooling.

## R6 — The bytes of a revocation list

- **Envelope**: a COSE_Sign1 as a link's, its protected header exactly `{1: -8, 16:
  "cygnus-revocations-v1"}`, the unprotected header empty, the signature 64 bytes, by the signer's key
  over `["Signature1", protected, h'', payload]`.
- **Claims**, each a text key, every other claim refused: `cy-network` (32 bytes), `cy-order` (two
  unsigned integers), `cy-keys` (an array of 32-byte strings, left out when empty), `cy-links` (an array
  of 16-byte strings, left out when empty), `cy-chain` (a byte string holding the signer's chain, as
  spec 002's bytes). No entry twice; at most 1 024 entries in all; at most 40 960 bytes.
- **Checked in this order**: the size; the envelope and headers; the claims; every key cygnus accepts;
  the network the policy's; the chain read, its leaf signs, its links verify; the signature; the chain
  validated to the network's root with the role `lists` on its leaf; the order newer than its signer's
  held list; the bound of 16 signers. Whether the signer is revoked is asked at every count, never at
  the door (R5).
- **Why `cy-chain` is a byte string**: the chain's own reader takes its bytes whole and bounded (spec
  002, FR-011), so the list's reader hands them on rather than rebuilding a chain from a decoded value.

## R7 — The CBOR reader and the COSE envelope move to `cose/`

- **Decision**: `chain/cbor.rs` becomes `cose/cbor.rs`, and `cose/mod.rs` reads a COSE_Sign1 of a given
  type: the envelope, the headers, the payload's bytes, the signature, the signature structure. Links
  and lists both use it; their errors keep naming the link's place or the list.
- **Why**: two formats, one envelope; neither `chain/` nor `access/` reaches into the other.

## R8 — The admission message names the network

- **Decision**: `0x01`, the network's root key (32 bytes), the chain's length (two bytes, big-endian),
  the chain. A key cygnus refuses (spec 001: the first 128 bits zero) is a garbled admission. The network
  each end names is its `Options::network`, or the root its chain ends at.
- **Why**: 004 FR-004; Principle VI — inside the encryption, never in the ALPN.

## R9 — A group is a name

- **Decision**: `admission::GroupName` becomes text; a policy admits into `Option<GroupName>`; the
  whitelist's groups are named by text; a connection's group, its event and its subscription carry an
  `Option<GroupName>`.
- **Why**: FR-007: the group a chain grants is text (spec 002, at most 64 bytes), and a peer may be
  admitted into none.

## R10 — `underlay` prefixes

- **Decision**: cygnus's own `access::Prefix` — an IPv4 or IPv6 address and a length —, read from the
  text `address/length`; host bits set are refused; an IPv4 prefix never holds an IPv6 address, nor the
  reverse; the peer's outer address is taken in its plain form, so an IPv4 address mapped into IPv6
  matches an IPv4 prefix.
- **Why**: a dozen lines of our own against a crate (Principle XI).

## R11 — The test set

- `scripts/chain.sh testset` adds keys with each role (a member, a relay, a member and relay, a list
  signer and a second one under the root, a list signer under the anchor), and revocation lists made with
  openssl: good ones, one of another network, one signed by a key without `lists`, one whose signature
  does not verify, one of an older order. Variants of shape and bounds are signed in the tests themselves
  with the test-only signer of the identity key, which a test also proves equal to openssl's.
