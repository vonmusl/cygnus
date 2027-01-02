# Implementation Plan: Room for kinds to come

**Branch**: `refactor/043-non-exhaustive-enums` | **Specification**: [004-transport](../../spec.md), with [003-membership](../../../003-membership/spec.md)

**Input**: the maintainer's decision (2027-01-01) that the breaking release `cygnus-core` 0.5.0
marks the four public enums a later feature is likely to grow as non-exhaustive, so that the next
kind added breaks no application; the enums only, since a struct marked so could no longer be built
by an application's literal

## Summary

Four public enums of `cygnus-core` grew since 0.4.0, each growth breaking every application that
matches on one whole: `transport::Error` (six kinds, in 039 and 042), `transport::Refusal` (one),
`admission::Purpose` (one) and `access::Direction` (one). They become `#[non_exhaustive]`: an application's match on one then
carries an arm for kinds it does not know, and a later release adds a kind without breaking it.
Marking an existing enum so is itself a breaking change, which is why it rides 0.5.0, already
breaking (`Relays::measure` in 039, these variants in 042). No requirement changes, and nothing on
the wire: a close code, a message or a verdict stays what the stable profile says.

## Philosophy and Goals

- **G5 — A foundation, not a product**, through **T4** and **T7**: whoever builds on `cygnus-core`
  should not have to change when it learns a new refusal, a new error or a new direction
  (constitution, Principle IX: "a foundation others build on must not shift under them").

## Design Questionnaire

None: a refactor against the specification the domain already has. The maintainer chose the four
enums and left the structs as they are (2027-01-01, Q79).

## Technical Context

**The four enums, and what grew in them**:

| Enum | Module | Grew since 0.4.0 | An application matches on it |
|---|---|---|---|
| `Error` | `transport` | `OtherNetwork`, `TableInUse` (039); `Unspoken`, `NotDeclared`, `NotIntroduced`, `Introduction` (042) | to say what a dial, an accept or a bind did |
| `Refusal` | `transport` | `NotIntroduced` (042) | to count refusals by kind, from `Event::Refused` and `Error::Refused` |
| `Purpose` | `admission` | `Introduce` (042) | in its own admission policy, to judge each use apart |
| `Direction` | `access` | `Introduce` (042) | where it reads or writes rules |

**Already non-exhaustive**: `transport::Event`, `transport::Announced`, `transport::Dial` (a struct
with `Default`), `relay::Error`, `introduce::Message` and `introduce::Why`, and `cygnus-chain`'s
`Error`. **Left as they are**: the structs an application builds with a literal (`config::Options`,
`config::Relays` and theirs), and the other public enums, none of which grew since 0.4.0: marking
one is a breaking change too, left for a release that needs one.

**Inside the workspace**: `non_exhaustive` binds only other crates. `cygnus-core`'s own matches stay
exhaustive, so the compiler still names every place a new kind must be handled there; its
integration tests (`tests/*.rs`) and the other crates of the workspace match on none of the four
without a catch-all already, so none changes.

**Testing**: the whole suite, as the contracts run it, then clippy, the contracts and the lint. The
attribute is the compiler's to enforce; no test of cygnus's own can add to that.

## Standards Consulted

`CYGNUS_STANDARDS_DIR` is not set on this host: every citation carries `(clause not verified)`
unless the text was read.

| ID | Clauses | Text checked | What it decides in this plan |
|---|---|---|---|
| The Cargo Book, *SemVer Compatibility* | `attr-adding-non-exhaustive`, `enum-variant-new`; the rule for 0.y.z | yes — read 2027-01-01 | marking an existing enum is major; a new variant of an enum not so marked is major; in 0.y.z, y is the major number: the change rides 0.5.0 |
| The Rust Reference, *The `non_exhaustive` attribute* | outside the defining crate | no (clause not verified) | a match outside `cygnus-core` needs a wildcard arm; construction of an existing variant is unaffected |

## Constitution Check

| Principle / rule | Verdict |
|---|---|
| IX An opaque library, a typed protocol | pass — the public types leave room to grow; the wire and its vectors do not change |
| X Explicit errors | pass — every error keeps its kind, its fields and its source |
| XVI Zero-cost abstractions | pass — an attribute: no code, no size |

## Open Specification Deviations

`cygnus-core` has none (`sh specs/status.sh`): the refactor may proceed.

## Standards Deviations Found

None.

## Impact on the Living Specification

None: no requirement names whether a type may grow. The docs say it where each type is described.

## Project Structure

```text
crates/cygnus-core/src/transport/error.rs   # Error, Refusal: #[non_exhaustive], the rustdoc says so
crates/cygnus-core/src/admission/mod.rs     # Purpose
crates/cygnus-core/src/access/rules.rs      # Direction
docs/transport.md                           # the events paragraph: Error and Refusal beside Event
docs/admission.md                           # Purpose
docs/access.md                              # Direction
```

## Complexity Tracking

> Not needed: no violation to justify.
