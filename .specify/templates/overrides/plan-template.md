# Implementation Plan: [FEATURE]

**Branch**: `[type/NNN-slug]` | **Specification**: [link to the domain's spec.md]

**Input**: the `[pending]` requirements this feature implements in `specs/[NNN-domain]/spec.md`

<!--
  This file is filled in by the /speckit-plan command. While the work is in
  flight it sits at the root of the domain's directory, with research.md,
  data-model.md, quickstart.md, contracts/ and tasks.md. In the PR that closes
  the work, all of them move to specs/[NNN-domain]/features/[NNN-slug]/
  (git mv) and are not edited again: the next plan starts from a blank
  template. The specification remains spec.md.

  It is HERE, and not in the specification, that technology is chosen and
  named.

  Before filling it in: .specify/memory/constitution.md, specs/standards.md, the
  domain's specification and AGENTS.md.

  Planning opens with a QUESTIONNAIRE of design decisions for the maintainer;
  nothing is decided on the maintainer's behalf, and no code is written before
  the answers.
-->

## Summary

[The main requirement and the chosen technical approach, in one paragraph.]

## Technical Context

<!--
  The workspace's stack is in AGENTS.md and is not repeated here. Record only
  what THIS feature touches or adds. What is not known stays as
  NEEDS CLARIFICATION and is resolved in research.md.
-->

**Crates affected**: [cygnus-core · cygnus-vpn]

**New dependencies**: [none, or the package and the reason — performance, reliability or simplicity, with the measured gain; whether it has a public security audit]

**Wire and disk formats**: [what changes in the bytes on a connection or in a file; how an older peer or file is treated]

**Cryptography**: [primitives used, the implementation of each, and its audit status; any unaudited one goes to the maintainer before implementation]

**Hosts and networks**: [what only a real network confirms — goes to `checklists/field.md`; what is measured on the bench]

**Tests**: [native tests in `crates/*/src/` or `crates/*/tests/`; contracts in `tests/contracts/`; what runs inside a container with no route out]

**Performance goals**: [those the domain fixes, or NEEDS CLARIFICATION]

**Constraints**: [those that bound this feature's design]

## Standards Consulted

<!--
  The texts are read from $CYGNUS_STANDARDS_DIR. If the variable is not set, or
  the text of a standard this plan depends on is missing, ASK the maintainer
  here, in this plan — never assume a path or a clause.
-->

| ID | Clauses | Text checked | What it decides in this plan |
|---|---|---|---|
| [ID] | [§…] | [yes / no — clause not verified] | [the decision the clause governs] |

## Philosophy and Goals

*Everything derives from the philosophy (constitution, Governance).*

[Which goals of the constitution this feature serves (G1…), through which tenets (T1…), and in a
sentence or two why — the reasoning that makes this feature worth building. A feature that serves no
goal is not planned.]

## Constitution Check

*GATE: must pass before Phase 0. Re-check after Phase 1.*

[One gate per principle and per hard rule of the constitution this feature touches, with the verdict of each.]

## Open Specification Deviations

*GATE: specification deviations come first (constitution, Development Workflow).*

<!--
  The rows of specs/deviations.md at the time of this plan — every requirement
  the specification demands and the code does not meet, of any domain, each
  with its crate. This plan proceeds only if no row belongs to a crate this
  feature reaches into, or if it is the correction of those deviations; the
  rows of other crates are listed and left open. A deviation closes in one of two ways: the code comes to meet the
  requirement, or the maintainer changes the requirement and the code comes to
  meet the new text on this same branch, in this same task. An `[implemented]`
  requirement the code turns out to break goes back to `[pending]` and onto the
  list before the plan continues.
-->

| Specification | Requirement | Crate | What the code does today | Does this plan fix it? |
|---|---|---|---|---|
| `specs/[NNN-domain]/spec.md` | FR-[NNN] | `[crate]` | [current behaviour, with the path] | [yes / no — maintainer's decision] |

## Standards Deviations Found

<!--
  Every point where the design, or code that already exists, departs from a
  standard — and every cryptographic implementation without a public audit.
  Each goes to the maintainer as a question, with the evidence, BEFORE
  implementation. None is resolved on one's own.
-->

| Standard | What the standard asks | What the design does | Maintainer's decision |
|---|---|---|---|
| [ID] §clause | [demand] | [behaviour] | [keep → Accepted Deviations / change → requirement] |

## Impact on the Living Specification

<!--
  What changes in specs/ when this feature closes. A feature that touches more
  than one domain lists them all; the in-flight artifacts stay in the main
  domain's directory.
-->

| Specification | Requirement | Change |
|---|---|---|
| `specs/[NNN-domain]/spec.md` | FR-[NNN] | [new · changed · removed · `[pending]` → `[implemented]`] |

## Project Structure

### Documents of this feature

```text
specs/[NNN-domain]/
├── spec.md              # The living specification — stays
├── checklists/          # requirements.md and field.md — stay
├── plan.md              # This file (/speckit-plan)
├── research.md          # Phase 0 (/speckit-plan)
├── data-model.md        # Phase 1 (/speckit-plan)
├── quickstart.md        # Phase 1 (/speckit-plan)
├── contracts/           # Phase 1 (/speckit-plan)
├── tasks.md             # Phase 2 (/speckit-tasks)
└── features/
    └── [NNN-slug]/      # Where the six above move in the PR that closes the work
```

### Source code

<!--
  The real paths this feature creates or changes. The repository's layout is
  in docs/organization.md; only this feature's files go here.
-->

```text
crates/[crate]/src/[module]/[file].rs
crates/[crate]/tests/[suite].rs
tests/contracts/[contract].sh
docs/[document].md
```

**Structure decision**: [where the new code lives and why, pointing at the directories above]

## Complexity Tracking

> **Fill in ONLY if the Constitution Check has violations to justify**

| Violation | Why it is needed | Simpler alternative, and why it was rejected |
|---|---|---|
| [what it violates] | [the concrete need] | [the alternative and the reason] |
