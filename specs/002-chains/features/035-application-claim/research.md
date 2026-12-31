# Research: The application's claim in a link

**Plan**: [plan.md](plan.md)

## R1 — Where `cygnus-core` keeps a claim

**Decision**: as the range of the link's own bytes the claim's value lies in.

**Rationale**: a link already keeps its bytes whole (FR-011), and the strict reader opens them in place:
the claims' values borrow from the payload, itself a slice of the link's bytes (`cose::open`). The
claim's place is then known as it is read — its start is the distance from the link's first byte to the
claim's — and a range of two numbers carries it at no allocation; `Link::app_claim` gives the slice
back. A copy would hold up to a thousand bytes more per link, for every peer's chain a node keeps.
The distance is taken with `addr()` on both pointers — safe code, no `unsafe` (Principle XVI asks for no
cost, never for `unsafe`) — and checked: the range must give back the same bytes.

**Alternatives considered**: a `Vec<u8>` per link (simple, a copy for every chain read); a borrowed
slice with a lifetime on `Link` (would spread a lifetime over every type that holds a chain).

## R2 — How the validated path gives the claims

**Decision**: `ValidatedPath` keeps a clone of the chain it validated, and the length of its path;
`app_claims` gives one `Option<&[u8]>` per link on the path, leaf first.

**Rationale**: a chain's clones share its links (`Arc<[Link]>`, spec 004 FR-044), so the path holds
the claims at the cost of a reference count — no claim is copied, whatever the application reads from
them. The links past the path — those above the authority the chain is validated against — are not
given: the authority bounds what its link grants (FR-013), and nothing above it is trusted. A path whose
leaf is the authority itself has no link, so no claim.

**Alternatives considered**: a `Vec<Option<Vec<u8>>>` in the path (a copy for every validation, and
validations happen on every connection and every re-judgement).

## R3 — The empty claim

**Decision**: `cygnus-core` reads an empty byte string as an empty claim, present; `cygnus-chain`
writes `Some(vec![])` as one. `scripts/chain.sh` cannot write it — an empty option leaves its claim out,
as for every other option —, which is said in its usage.

**Rationale**: the table asks for a byte string and bounds it by the link's size alone; refusing an
empty one would be a rule the specification does not state. No application needs one, so the one claim
the script cannot write costs nothing.

## R4 — `cygnus-chain`'s interface

**Decision**: `Statement` gains a field `app: Option<Vec<u8>>`, written as `cy-app` when it is there.
The writer sorts the claims by their encoded keys, as it does already, so `cy-app` (a text of 6 bytes)
goes after the identifier and the subject and before the other `cy-` claims; the size of the whole
link is checked before signing (FR-015), so a claim too large for it is refused as `LinkTooLarge`.

**Rationale**: a claim is part of what a link states, as roles and groups are. A field added to a
struct whose fields are public breaks a caller that writes the struct out whole, so `cygnus-chain` goes
to 0.2.0 at its next release; `cygnus-core` only gains methods and keeps 0.3's interface.

**Alternatives considered**: a separate `issue_with_app` method (two ways to state one link); marking
`Statement` `#[non_exhaustive]` (breaks the struct-literal style the crate's own page teaches).

## R5 — `scripts/chain.sh`

**Decision**: an option `--app <hex>`, the claim's bytes in lowercase hexadecimal, an even count of
digits, refused otherwise (exit 2). The test set gains `grant-anchor`, an issuer under the root whose
claim is an address range, `{3: [[h'0a2a0000', 16]]}`, and `grant-node` under it, whose claim is an
address, `{1: [[h'0a2a0001', 16]]}` — spec 014's table *The grant*, though `cygnus-core` reads neither;
and the broken variant `app-not-bytes`, the claim a text.

**Rationale**: `cb_bytes` already writes hexadecimal as a byte string, and `cb_map` sorts by encoded
keys, so the claim takes its place without code of its own. A claim from the table *The grant* shows the
use the claim was made for; both makers write it, so the test set proves them equal on it.
