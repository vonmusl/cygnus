# Implementation Plan: A wire that stays

**Branch**: `feature/041-stable-wire` | **Specification**: [004-transport](../../spec.md)

**Input**: the six `[pending]` requirements the maintainer opened on 2027-01-01 — spec 004 FR-050 and
FR-051, spec 002 FR-018, spec 003 FR-017 and spec 007 FR-023, `cygnus-core`'s; spec 002 FR-019,
`cygnus-chain`'s — with User Story 10, SC-013, the three SC-006 and AD-14.

## Summary

1. **The stable profile `cygnus-stable-v1`** (FR-050, 002 FR-018, 003 FR-017, 007 FR-023). cygnus's own
   bytes stay as they are today; what changes is that they are published and held: vectors in
   `crates/cygnus-core/vectors/stable-v1/`, shipped in `cygnus-core`'s package, made from fixed seeds,
   which `cygnus-core`'s tests read, validate and write back byte for byte, and which `docs/wire.md`
   describes part by part. A change is a new version beside, never in place (constitution 13.5.0).
2. **Two makers** (002 FR-019). `cygnus-chain`'s tests make every link, chain and the revocation list
   of the vectors again from the same seeds, identifiers and statements.
3. **The fixed bit** (FR-051). The transport as released announces no grease and discards a packet with
   the bit clear; a test carries a connection through a hop that reads every datagram and finds the
   bit set on each.

## Questionnaire of design decisions

All answered by the maintainer — Q46 on 2026-12-31, Q62 to Q65 on 2027-01-01 —, each as recommended.

| # | Question | Answer | From |
|---|---|---|---|
| Q46 | What to freeze now | cygnus's own bytes, with published vectors; no multipath and the relay hop wait for cygnus's own client | FR-050, AD-14 |
| Q62 | Which bytes the profile holds | All of cygnus's own: the ALPN's form, the admission message, links and chains, the stream framing — and the members' records and the revocation lists | FR-050, 002 FR-018, 003 FR-017, 007 FR-023 |
| Q63 | Where the promise is written | Constitution 13.5.0 (a bullet of Principle IX) and the domains' requirements | constitution, the six requirements |
| Q64 | Where the vectors live | `crates/cygnus-core/vectors/stable-v1/`, in the crate's package, from fixed seeds, checked by `cygnus-core` and made again by `cygnus-chain`; `docs/wire.md` | FR-050, 002 FR-019 |
| Q65 | A protocol name of the profile's own | None now; the application's `name/version` keeps choosing | AD-14 |

## Technical Context

**Crates affected**: `cygnus-core` — a test-only reader of the vectors (`src/vectors.rs`), the
vectors' checks in the tests of `transport`, `chain`, `access` and `record`; two items of
`transport/admit.rs` made visible to `transport`'s tests. `cygnus-chain` — the vectors made again in its
tests. No code that runs outside a test changes.

**New dependencies**: none; the lock stays at 449.

**Interface**: unchanged.

**The vectors** (research R2, R3): five files of named vectors — `keys.hex`, `transport.hex`,
`links.hex`, `revocations.hex`, `records.hex` —, each vector a line `= name` followed by its bytes in
hex; `#` starts a comment.

**Tests**: `vectors.rs` — every file read, every name once, every vector checked by some test;
`transport/tests.rs` — the ALPN, the admission message read and written, the verdict, the close
codes (US10 scenarios 1, 2), a stream's bytes as they came (scenario 3), the fixed bit through a hop
between an IPv4 end and an IPv6 end (scenario 4, SC-013); `chain/tests.rs` — the links and chains;
`access/tests.rs` — the list; `record/tests.rs` — the record read, judged and signed again;
`cygnus-chain/src/tests.rs` — the links, chains and list made again.

**Constraints**: stock iroh, no patch; no vector edited to pass a test (AGENTS.md).

## Standards Consulted

- [RFC-7301] §3.1 — the protocol names a handshake offers, in the order of preference.
- [RFC-9000] §2.1 — streams; §19.19 — the application's close code; §17.2, §17.3 — the fixed bit,
  1 on every packet of QUIC v1 but Version Negotiation, a packet with it 0 discarded.
- [RFC-9287] §3 — the grease, announced by a transport parameter; §3.1 — only toward a peer that
  announced it may the bit be cleared.
- [RFC-9001] §5.3 — the first byte is in the packet's associated data, so a bit cleared on the way
  fails the packet's authentication (research R5).
- [RFC-9052] §4.2, §4.4, [RFC-8949] §4.2.1, [RFC-8032] §5.1.6 — the signed objects and their
  deterministic bytes: Ed25519 signs the same message the same way from the same seed.
- [LIT-IROH] iroh 1.7.0 `socket.rs:1016–1023`, noq-proto 1.7.0 `transport_parameters.rs:188`,
  `packet.rs:645`, `connection/packet_builder.rs:140` (research R4).

## Philosophy and Goals

This feature serves **G5** (a foundation others build on) through **T4** and **T7**: an application
that freezes its own messages is no longer cut off by a change beneath them, and a device away for
years still speaks with a newer one — whoever builds on cygnus stays free to, and the promise is
simple enough to check by bytes.

## Constitution Check

*Before Phase 0, and again after research: both pass.*

| Principle or rule | Verdict |
|---|---|
| V Two makers proven against each other | pass — the vectors' signed bytes are made by `cygnus-chain` and read by `cygnus-core` |
| IX A typed protocol, a wire that stays (13.5.0) | pass — this is the bullet's first implementation |
| XI Distrust of packages | pass — no package added |
| XII The standards | pass — the fixed bit as RFC 9000 and RFC 9287 say |
| Hard rule 12 | pass — the vectors' keys are throwaway keys made from public seeds, never a network's |
| Hard rule 17 | pass — `cygnus-core`'s five rows and `cygnus-chain`'s one close on this branch |

## Open Specification Deviations

The six rows this feature opened and closes. `cygnus-relay`'s 7 and `cygnus-vpn`'s 36 belong to other
crates and wait.

## Project Structure

```text
crates/cygnus-core/vectors/stable-v1/*.hex     # the profile's vectors, shipped in the package
crates/cygnus-core/src/vectors.rs              # the tests' reader of them
crates/cygnus-core/src/lib.rs                  # mod vectors, for tests
crates/cygnus-core/src/transport/admit.rs      # the verdict and the reader visible to the tests
crates/cygnus-core/src/transport/tests.rs      # ALPN, admission, verdict, codes, stream, fixed bit
crates/cygnus-core/src/chain/tests.rs          # links and chains
crates/cygnus-core/src/access/tests.rs         # the revocation list
crates/cygnus-core/src/record/tests.rs         # the record
crates/cygnus-chain/src/tests.rs               # the signed vectors made again
docs/wire.md                                   # the profile, part by part
docs/organization.md, README.md
```

## Complexity Tracking

| What | Why |
|---|---|
| A second reader of the vectors, in `cygnus-chain`'s tests | a test of `cygnus-chain` cannot reach `cygnus-core`'s test modules; the reader is a dozen lines |
