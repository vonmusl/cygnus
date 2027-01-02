# Implementation Plan: How a connection ended, whole

**Branch**: `feature/046-how-a-connection-ended` | **Specification**: [004-transport](../../spec.md)

**Input**: the open deviations of `cygnus-core`, 004 FR-014 (found 2027-01-02) and FR-053 (asked by
the maintainer the same day), and the maintainer's word that this round, the one that becomes
`cygnus-core` 0.6.0, takes every fix and improvement found on the way (2027-01-02: "you can include
this improvement, as well as any other improvement you want in this round … implement all fixes
needed")

## Summary

What a connection's end says is made whole. A peer's close code reaches the application as the peer
sent it, beside the refusal it names when this release knows it, while the connection opens and once
it is admitted. A close of cygnus's own range is no longer reported as a failure of this end. A TLS
alert keeps its number. A connection lost while opening is reported as lost, not as the peer's
refusal. And since 0.6.0 breaks the public types anyway, every public enum of the five published
crates becomes non-exhaustive, save three that are closed by their nature, with a lint that keeps the
rule.

## Philosophy and Goals

- **G7 — Secure and private by default**, through **T8**: an error says exactly what went wrong
  (Principle X); a node revoked by its peer is told so, not that its path broke.
- **G5 — A foundation, not a product**, through **T4**: a refusal a later release adds reaches an
  older node whole, and a later kind breaks no application's match (Principle IX).

## Design Questionnaire

The maintainer left the choices to me (2027-01-02). Each decision, with why:

| # | Decision | Why |
|---|---|---|
| D1 (Q81) | `Ended::Closed { code: u64, by_peer, refusal: Option<Refusal> }` for every close with a code, either side; `Failed` only for an end with no code (a path, the handshake, QUIC's own close); this end's close with its own code (a message over the ceiling) is `Closed { by_peer: false }`, so both ends tell the same code; `Revoked` stays for this end's revocation, which carries the policy's reason | a close is a close, whatever range its code is in; the two ends of one close agree |
| D2 (Q82) | `Ended` non-exhaustive, and with it every public enum of the five published crates, but `admission::Side`, `backend::Hash` and `relay::Host`; `clippy::exhaustive_enums` warned in each crate, the three carrying `#[expect]` with their reason; a rule in AGENTS.md | 043 marked the enums that had grown and left the rest "for a release that needs one": this is it. Closed by nature: a connection has two sides; TLS 1.3's suites use SHA-256 and SHA-384 alone; a host is a name or an address |
| D3 (Q83, refined) | `Error::RefusedBy { at, code: u64, refusal, reason }`, the code always there: `RefusedBy` now means the peer's close with a code, and nothing else | the old catch-all arm called a connection lost to silence "refused by the peer"; with the loss its own variant (D4), the code is never missing, so no `Option` |
| D4 | `Error::Lost { at, reason }`, a connection lost while it opens — silence, a reset, QUIC's own close —; `Error::NotAccepted { at }`, the peer refusing a new connection before its handshake (QUIC's CONNECTION_REFUSED, what the cap sends); the admission stream reset or stopped by the peer is `Error::Stream` with its operation | Principle X: it says what happened; a refusal is the peer's decision, a loss is not, and a full peer is neither a loss nor a refusal of this node's chain |
| D5 | `Error::Handshake`: the field `refusal`, never set by any path, gives way to `alert: Option<u8>`, the TLS alert's number (RFC 9001 §4.8: CRYPTO_ERROR is 0x100 + the alert); `by_peer` kept; the message names the alert | a dead field promised what no path gave; the alert is "the value involved" |
| D6 | `Event::NotAdmitted` gains `code: Option<u64>` and `by_peer: bool`: the code the refusal closed the connection with, this end's or the peer's whole | the accepting end loses the dialer's code today as the dialer lost the acceptor's |
| D7 | `Refusal::code` and `Refusal::of_code` public | an application compares the codes it is now handed with the ones cygnus names |
| D8 | variants stay open to patterns: no `#[non_exhaustive]` on a variant | a non-exhaustive variant can't be built by an application's tests and needs `..` in every pattern; fields have grown once, here, in a release that breaks anyway |
| D9 | an opening given up at its deadline, once its handshake ended, closes the connection with the code *late* (`admit::Deadline`, held by the dial and the accept); `Error::close_code` names no code for a deadline, which may have passed before the handshake | FR-050 fixes the code and FR-013 the deadline; before, the opening's future was dropped and the transport closed with 0 |

## Technical Context

**Found while planning** (all `crates/cygnus-core/src/transport/`):

| Where | What | Fixed by |
|---|---|---|
| `mod.rs`, `ended` | a peer's close with a code from 2^32 (revoked, not introduced, a message over the ceiling) is `Ended::Failed`; only codes that fit 32 bits are kept (FR-014's row) | D1 |
| `mod.rs`, `ended` | this end's own close (a message over the ceiling) is `Ended::Failed`, while the peer is told its code | D1 |
| `admit.rs`, `lost` | the peer's code dropped when this release knows no refusal for it (FR-053's row) | D3 |
| `admit.rs`, `lost`, `short`, `written` | a connection lost to silence or a reset while opening, and a failure of the admission stream, reported as `RefusedBy`, "refused by the peer", with no reason in the message | D3, D4 |
| `admit.rs`, `endpoint.rs` | `Handshake.refusal` is `None` on every path; the alert is read (`alert`) and dropped | D5 |
| `endpoint.rs`, `refused` | `Event::NotAdmitted` carries no code | D6 |
| `introduced.rs` | 042's test of a revoked introducer asserts `Ended::Failed`, reading the code through a helper of its own | D1: the test reads the public end |
| `introductions.rs`, `shut` | the member's close of an introduced connection (*not introduced*) goes around the connection's own record of who closed it, so the member would tell a normal end | the record of who closed it is shared from admission on (`Closer`) |
| `endpoint.rs`, the opening's deadline | a found deviation of FR-050, `[implemented]`: no code path closes with *late* (2^32 + 6); the opening given up is dropped, and the transport closes with 0 | D9, on this branch |
| `admit.rs`, `lost` | the cap's refusal (CONNECTION_REFUSED) reported as `RefusedBy`, "refused by the peer" | D4 |

**What breaks for an application** (0.6.0): a match on `Ended::Closed { code, by_peer }` without
`..`, a `u32` taken from it, a pattern naming `Handshake.refusal`, and every match on a newly
non-exhaustive enum with no catch-all arm. A pattern with `..` on `RefusedBy` or `NotAdmitted` stays.

**Testing**: the whole suite, with new tests of the ends and errors below (Project Structure); then
clippy, the contracts and the lint.

## Standards Consulted

`CYGNUS_STANDARDS_DIR` is not set on this host: every citation carries `(clause not verified)`.

| ID | Clauses | Text checked | What it decides in this plan |
|---|---|---|---|
| RFC-9000 | §19.19, §20.2 | no (clause not verified) | the application's close carries a variable-length code, up to 2^62 − 1; QUIC's own close is another frame type, with QUIC's codes |
| RFC-9001 | §4.8 | no (clause not verified) | a TLS alert ends the handshake as QUIC's CRYPTO_ERROR, 0x100 + the alert |
| The Cargo Book, *SemVer Compatibility* | `attr-adding-non-exhaustive`, `enum-variant-new`, 0.y.z | yes — read 2027-01-01 (043) | the sweep and the new fields break: they ride 0.6.0 |

## Constitution Check

| Principle / rule | Verdict |
|---|---|
| IX An opaque library, a typed protocol | pass — no byte on the wire changes; the codes are the stable profile's (FR-050); the public types leave room to grow |
| X Explicit errors | pass — this branch is X applied: the value involved, the side, the cause |
| XIII Event-driven | pass — `NotAdmitted` and `Ended` say more, no new event |
| XVI Zero-cost abstractions | pass — attributes and fields; no allocation added |

## Open Specification Deviations

| Specification | Requirement | What the code does today | Does this plan fix it? |
|---|---|---|---|
| 004-transport | FR-014 | a peer's close with cygnus's own code once admitted is `Ended::Failed`, its code dropped | yes — D1 |
| 004-transport | FR-053 | `RefusedBy` drops the code and keeps the refusal only when known | yes — D3, D6 |

No other crate's rows are touched.

## Standards Deviations Found

None.

## Impact on the Living Specification

| Specification | Requirement | Change |
|---|---|---|
| `specs/004-transport/spec.md` | FR-053 | says what "a code" is (the application's close), and adds what D4 and D5 decide: an alert with its number, a loss never a refusal |
| `specs/004-transport/spec.md` | FR-014, FR-053 | `[implemented]`, their rows gone |

## Project Structure

```text
crates/cygnus-core/src/transport/mod.rs         # Ended (D1, D2), Closing keeps its code, ended(), NotAdmitted (D6)
crates/cygnus-core/src/transport/error.rs       # RefusedBy.code (D3), Lost (D4), Handshake.alert (D5), Refusal::code/of_code pub (D7)
crates/cygnus-core/src/transport/admit.rs       # lost, short, written, handshake_failed
crates/cygnus-core/src/transport/endpoint.rs    # refused(), the accepting Handshake
crates/cygnus-core/src/transport/stream.rs      # the close over the ceiling keeps its code
crates/cygnus-core/src/transport/introductions.rs # shut closes through the shared record
crates/cygnus-core/src/**                        # #[non_exhaustive] on the public enums (D2)
crates/cygnus-core/src/lib.rs                   # #![warn(clippy::exhaustive_enums)]; the same in the four other crates
crates/cygnus-{aws-lc,rustcrypto}/src/lib.rs     # Exchange, Suite
crates/cygnus-core/src/transport/tests.rs       # the ends and errors, each code range, both sides
crates/cygnus-core/src/transport/introduced.rs  # the revoked introducer's end, read as the application reads it
AGENTS.md                                       # the rule of D2
docs/transport.md, docs/wire.md                  # ends, errors, the rule; the late code
```

## Complexity Tracking

> Not needed: no violation to justify.
