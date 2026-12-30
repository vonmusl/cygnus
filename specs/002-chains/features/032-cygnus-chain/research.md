# Research: A maker of chains, cygnus-chain

**Branch**: `feature/032-cygnus-chain` | **Plan**: [plan.md](plan.md)

Each item answers what the plan needed to know, from `cygnus-core` and `scripts/chain.sh` as they are,
and from the texts the plan lists. `CYGNUS_STANDARDS_DIR` is not set on this machine: every clause below
is marked not verified.

## R1 — What the crate takes from cygnus-core

**Decision**: `cygnus-chain` depends on `cygnus-core`, without its default features, for its types
(`PublicKey`, `LinkId`, `Role`, `Chain`, `Order`), its randomness interface (`random::Random`, which every
backend implements), and its validator, run on everything made before it is given.

**Rationale**: an application that makes chains is one built on `cygnus-core`, which it already
compiles; one set of types keeps a made chain the value the transport takes. Running `cygnus-core`'s own
validator last — `Chain::validate` for a link, `Access::judge_list` for a list — answers the
maintainer's "validated by cygnus-core" in the crate itself, not only in its tests. The cost falls on a
tool that only makes chains and links nothing else: it compiles the transport. `cygnus-core` never
depends on `cygnus-chain` (constitution, Principle V), so there is no cycle.

## R2 — A key pair and its file

**Decision**: a key pair is ed25519-dalek's signing key, made from a 32-byte seed — drawn from the
backend, or given —, its public key taken through `PublicKey::from_bytes`, which refuses what
`cygnus-core` refuses. Its file is PKCS #8 in PEM exactly as openssl writes it: the 48 bytes
`30 2e 02 01 00 30 05 06 03 2b 65 70 04 22 04 20` and the seed, in base64 lines of 64 between
`-----BEGIN PRIVATE KEY-----` and `-----END PRIVATE KEY-----`, and a final line break; read strictly —
any other form refused, so the same text reads and writes back. The seed and the text are wiped when
dropped; debug formatting shows the public key alone.

**Rationale**: `openssl genpkey -algorithm ed25519` writes that form (RFC 5958 version 0, no attribute,
no public key; RFC 8410 §7); `scripts/chain.sh` keeps keys in it, and `cygnus-core`'s
`IdentityKey::from_pkcs8_pem` reads it. A key drawn from 32 random bytes is never one `cygnus-core`
refuses — a derived public key is a point of the prime-order group —, so the check costs nothing and
is kept for keys given.

## R3 — Deterministic CBOR, written

**Decision**: a writer of its own, of the few items the formats use — unsigned and negative integers,
byte and text strings, arrays, maps and tag 18 —, every head in its shortest form and every length
definite, a map's entries sorted by the bytes of their encoded keys (RFC 8949 §4.2.1).

**Rationale**: `cygnus-core`'s reader refuses any other form, so a link has one encoding; the order of
encoded keys gives the claims' order `chain.sh` writes — `7`, `8`, then `cy-depth`, `cy-roles`,
`cy-grants`, `cy-groups`, `cy-issuer` (a shorter text sorts first, its head being smaller). Writing it
apart from `cygnus-core`'s reader keeps the maker from sharing the validator's faults (Principle V).

## R4 — A link: what it states, and what it may

**Decision**: `issue` takes the issuer's key pair and its chain, the subject's key, a `Statement` — roles,
groups, and for an issuer an `Issuing`: its depth and what it may grant — and an identifier drawn from
the backend (or given, `issue_with_id`). Before it signs, it checks the tables of spec 002 in this
order, each refusal a typed error: the issuer's chain is the issuer's and validates against its top;
the subject is not the issuer; roles and groups each once, groups 1 to 64 bytes and at most 16; a depth
of 1 to 3 exactly when the roles hold `issuer`, grants only then; below an issuer that is not the
authority, the issuer's own link holds `issuer`, the depth is less than its own, and every role and
group, held or granted, is among those it may grant; the subject a key `cygnus-core` takes (R5); grants
left out when they grant nothing; the link within 1 024 bytes, the chain within four
links and 4 096 bytes. It writes the roles in the order member, relay, issuer, lists, the groups as
given, signs, and gives the subject's chain only once `cygnus-core` validates it against the key at its
top.

**Rationale**: the order of the checks is the order of what a reader learns first; checking the issuer's
own chain first gives a refusal that names the issuer, not the new link. `cygnus-core`'s validation
last is a backstop: a refusal there names a fault of the maker, and the tests hold every refusal of the
tables to the checks before it. `Role` is a set in `cygnus-core`, so one order is the only order the
maker can keep.

## R5 — A revocation list

**Decision**: `revoke` takes the signer's key pair and chain and `Revocations` — the network's root key,
the order, the keys and link identifiers revoked, in the order given. Before it signs it refuses: a
signer's chain that does not validate against the network's root or whose leaf does not hold `lists`
(the root signs no list: its chain is empty); an entry twice; an entry on the signer's own path — its
key, the issuers above it, the root, a link of its chain; more than 1 024 entries; then, written, more
than 40 KiB. An empty `cy-keys` or `cy-links` is left out, so a list of no entry is made. It gives the
list only once `Access::judge_list` of a policy of that network takes it.

**Rationale**: spec 003's table and FR-015; `cygnus-core` refuses an empty array but takes a list of no
entry, which is how a signer ends what it revoked before. `PublicKey::from_bytes` checks nothing —
`cygnus-core` checks a key where it reads one —, so the maker checks every key it names, the subject of
a link too, as `cygnus-core` does: a point ed25519-dalek decodes, not of small order.

## R6 — Proving the bytes

**Decision**: the tests read every `.link` and `.revocations` of the throwaway set `chain.sh testset`
writes that `cygnus-core` reads, find the signer by its public key among the set's `.key.pem`, and make
them again from what `cygnus-core` reads of them, through the writer and signer the checked interface
uses, with no check: the bytes must match. Then the checked interface makes the set's valid ones again
and refuses the set's broken ones, each with the error of its rule, before signing. Every `.key.pem`
reads and writes back the same text, and openssl reads a key the crate wrote.

**Rationale**: Ed25519 is deterministic (RFC 8032 §5.1.6), so the same key, identifier and claims give
the same bytes; making the broken links again through the unchecked path proves the writer on every
shape the set holds, the checked path proves the refusals.
