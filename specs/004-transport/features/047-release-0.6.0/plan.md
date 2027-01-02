# Implementation Plan: Release 0.6.0, proven against the releases before it

**Branch**: `chore/047-release-0.6.0` | **Specification**: [004-transport](../../spec.md)

**Input**: the maintainer's go for this round, 2027-01-02: 046 merged, then "release 0.6.0 of all five
crates right after"; and the question "any other thing you left behind on the assumption?". The last
release told the application that a 0.4 node and a 0.5 node still talk, "the code that writes them did
not change", with no test that runs one against the other. This branch adds that test.

## Summary

The five crates move together: `cygnus-core` 0.6.0 (046 broke its public types), `cygnus-aws-lc` and
`cygnus-sntrup761` 0.5.0, `cygnus-chain` 0.4.0, `cygnus-rustcrypto` 0.3.0. And a new crate of the
workspace, `cygnus-releases`, never published, runs this release against the two published before
it, taken from crates.io: nodes of two releases admit each other both ways, carry a message each way
on a stream and a datagram each way, tell each other their refusals, and a revocation by the earlier
node reaches this one with its code whole.

## Philosophy and Goals

- **G5 — A foundation, not a product**, through **T4**: a device that was away for years still talks
  with a node built long after it (Principle IX). The vectors prove the bytes; this proves the wire.

## Design Questionnaire

The maintainer left the choices to me (2027-01-02). Each decision, with why:

| # | Decision | Why |
|---|---|---|
| D1 | A crate of its own, `crates/cygnus-releases`, `publish = false`, with tests alone | the earlier releases are dev-dependencies; in `cygnus-core` they would ship in its published manifest, and a crate can't take an older copy of itself without confusing every reader of its tests |
| D2 | The earlier releases under names of their own — `cygnus-core-0-5`, `cygnus-aws-lc-0-4`, `cygnus-core-0-4`, `cygnus-aws-lc-0-3` —, each at its exact version, each release on the backend published beside it | Cargo takes two versions of one crate only under two names; the backend that release was published with is what an application of that release runs |
| D3 | The dependency contract refuses another name everywhere but there, and only for an earlier release of the workspace's own crates, from crates.io, at an exact version; a fixture proves both ways | the rule "never under another name" stands for everything else |
| D4 | The bump and the suite on one branch | Cargo refuses a lock that holds a crate at one version from two sources: the path crate must be 0.6.0 before 0.5.0 can come from crates.io |
| D5 | Two releases back, 0.5.0 and 0.4.0; each release adds the one before it | an application may still run 0.4.0; the stable profile's vectors came with 0.5.0, and this suite shows 0.4.0 writes the same bytes on the wire |
| D6 | The nodes are the tests' throwaway ones (`scripts/chain.sh testset`), on loopback | the same keys and chains every suite uses; no network |

## Technical Context

**Lock**: 449 → 454: the new crate, `cygnus-core` 0.5.0 and 0.4.0, `cygnus-aws-lc` 0.4.0 and 0.3.0, all
built of what the workspace already locks (`cargo fetch`, once, with the network). `cygnus-core`'s own
build keeps 233.

**Testing**: `crates/cygnus-releases/tests/releases.rs`, four tests, in the whole suite; then the dry
run of the five packages, the leak check of what they pack, and the publishing.

## Standards Consulted

None beyond the specification's: the test proves FR-050 and FR-053 between releases.

## Constitution Check

| Principle / rule | Verdict |
|---|---|
| IX An opaque library, a typed protocol | pass — the stable profile proven on the wire between releases |
| XI Every package distrusted | pass — the earlier releases are the workspace's own, from crates.io, pinned exactly, in a crate never published |

## Open Specification Deviations

None of `cygnus-core`'s; no row is touched.

## Standards Deviations Found

None.

## Impact on the Living Specification

| Specification | Requirement | Change |
|---|---|---|
| `specs/004-transport/spec.md` | FR-050 | its tests name `crates/cygnus-releases/tests/releases.rs` |

## Project Structure

```text
Cargo.toml, crates/*/Cargo.toml, Cargo.lock       # the versions, and the new crate
crates/cygnus-core/README.md                      # 0.6
crates/cygnus-releases/                           # Cargo.toml, src/lib.rs, tests/releases.rs
tests/contracts/cargo-deps.sh                     # the earlier releases' names, the ceiling
tests/fixtures/cargo-deps/releases{/,.expect}     # the rule proven both ways
AGENTS.md, README.md, docs/organization.md        # the crate
docs/wire.md                                      # the stable profile proven on the wire
```

## Complexity Tracking

> Not needed: no violation to justify.
