# Specification: [DOMAIN NAME]

**Domain**: `[NNN-domain-name]`

<!--
  LIVING SPECIFICATION — read before filling it in, and delete this comment and
  the others when done.

  - This file says what the system DOES and what it MUST do NOW. Present tense,
    always. There is no history here: no "it used to", "was changed", "in the
    previous version", creation dates or change logs. The past belongs to git.
  - It is edited IN PLACE. A feature that changes this domain changes the
    requirements already here; no second file is created beside it.
  - Every functional requirement carries a STATE and three trace lines
    (Standard, Code, Test) — the format is in the requirements section and is
    checked by tests/contracts/spec-format.sh.
  - Only a standard listed in specs/standards.md is cited, by its identifier.
  - A point where the system departs from a standard is NEVER written on one's
    own: it goes to the maintainer as a question. "Keep it" becomes an entry in
    Accepted Deviations, with concept, reason, goal, means and safeguard;
    "change it" becomes a [pending] requirement.
  - A cryptographic implementation without a public audit is a departure too:
    it enters only by the maintainer's decision, as an Accepted Deviation that
    names the migration path.
  - A section that does not apply is removed whole, not left as "N/A".
  - The specification says WHAT, not WITH WHAT. Do not name a language,
    framework, library or product: that belongs to the plan and to docs/. A name
    stays only where it is the rule — the protocol or format that crosses the
    system's boundary, the security parameter, the cryptographic primitive, the
    word a person types — and it then goes on the list of exceptions in
    checklists/requirements.md.
  - The sections and their order are Spec Kit's template's. Do not rename or
    reorder them: the commands and tests/contracts/spec-format.sh rely on them.
-->

## Purpose and Scope

[One or two paragraphs: what this domain delivers, to whom, and why it exists.]

**In scope**: [what this document governs]

**Out of scope**: [what belongs to another domain — cited by its directory, for example `specs/004-transport`]

## Normative References

<!--
  Only the standards that govern THIS domain. The identifier is the one in
  specs/standards.md. The exact clause is cited in each requirement, not here.
-->

| ID | What it governs in this domain |
|---|---|
| `[ID]` | [which part of this domain the standard governs] |

## User Scenarios & Testing *(mandatory)*

<!--
  User journeys in order of importance (P1 is the most critical). Each one can
  be verified on its own: whoever reads a story knows what to do with the
  system to confirm it, without depending on the others.
-->

### User Story 1 - [Short title] (Priority: P1)

[The journey in plain language: who, doing what, to get what.]

**Why this priority**: [the value it delivers and why it comes in this position]

**Independent Test**: [how to verify this story in isolation]

**Acceptance Scenarios**:

1. **Given** [initial state], **When** [action], **Then** [expected result]
2. **Given** [initial state], **When** [action], **Then** [expected result]

---

### User Story 2 - [Short title] (Priority: P2)

[The journey in plain language.]

**Why this priority**: [value and position]

**Independent Test**: [how to verify it in isolation]

**Acceptance Scenarios**:

1. **Given** [initial state], **When** [action], **Then** [expected result]

---

[More stories as the domain needs, each with its priority.]

### Edge Cases

- What happens when [boundary condition]?
- How does the system behave under [failure]?

## Requirements *(mandatory)*

### Functional Requirements

<!--
  FORMAT — checked by machine, do not vary it:

  - **FR-NNN** `[state]` — The system MUST [verifiable capability].
    - **Standard**: [ID] §clause · [ID] §clause (clause not verified)
    - **Code**: `crates/cygnus-core/src/path/to/file.rs`, `crates/cygnus-core/src/other.rs`
    - **Test**: `tests/contracts/file.sh`

  STATE, exactly one of:
    `[implemented]`        the code does this today
    `[pending]`            the system must do it and does not yet — it is a
                           SPECIFICATION DEVIATION, and has its row in
                           specs/deviations.md saying what the code does today
    `[field validation]`   the code does it, and only a real network or a real
                           deployment can confirm it — the matching item is in
                           checklists/field.md

  TRACE:
    Standard  identifiers from specs/standards.md with the clause. A clause
              not checked against the full text carries "(clause not
              verified)". When no standard governs the requirement: —
    Code      real paths, relative to the repository root. A `[pending]`
              requirement with nothing written yet: —
    Test      real paths. Implemented without an automated test: no test.
              A `[pending]` requirement: —

  Numbering is per domain and a number is never reused: a removed requirement
  takes its number with it.
-->

- **FR-001** `[implemented]` — The system MUST [verifiable capability].
  - **Standard**: [ID] §clause
  - **Code**: `crates/cygnus-core/src/path/to/file.rs`
  - **Test**: `tests/contracts/file.sh`
- **FR-002** `[pending]` — The system MUST [capability that does not exist yet].
  - **Standard**: [ID] §clause (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-003** `[field validation]` — The system MUST [capability only a real network confirms].
  - **Standard**: —
  - **Code**: `crates/cygnus-core/src/path/to/file.rs`
  - **Test**: no test

*How to mark what is not clear (at most three per specification):*

- **FR-004** `[pending]` — The system MUST [NEEDS CLARIFICATION: the specific question that needs an answer].
  - **Standard**: —
  - **Code**: —
  - **Test**: —

<!--
  REFERENCE TABLES — when the requirements cite a table (a catalogue, a matrix,
  the messages, the states, the codes), it goes HERE: in its own subsection
  (### Title), after the functional requirements and before the key entities.
  The table is part of the requirements — it is a what, and stays in the
  specification. Remove this comment.
-->

### Key Entities *(when the domain involves data)*

- **[Entity 1]**: [what it represents and its essential attributes, without implementation detail]
- **[Entity 2]**: [what it represents and how it relates to the others]

## Success Criteria *(mandatory)*

### Measurable Outcomes

<!--
  Measurable and technology-agnostic: they describe the result for whoever
  uses the system, not the inner mechanism.
-->

- **SC-001**: [measurable metric, for example "a connection refuses a message above the limit in under one second"]
- **SC-002**: [measurable metric]

## Accepted Deviations

<!--
  Each entry is a point where the system does NOT follow a standard — or uses a
  cryptographic implementation without a public audit — and the maintainer
  decided it stays so. Without an entry here, the deviation is not accepted —
  it is pending a decision. Remove the section when there is none.

  An accepted deviation is not a tolerance: it has to serve the network and the
  people who rely on it — security, reliability or operation —, and be
  explainable by one clear concept. The eight fields below are all mandatory. A
  deviation for which no honest goal, means and safeguard can be written is not
  accepted: it goes back to the maintainer, and becomes a [pending] requirement.
-->

### AD-01 — [The concept, in a few words]

- **Standard**: [ID] §clause
- **What the standard asks**: [the demand]
- **What the system does**: [the current behaviour, with the code path or the requirement]
- **Concept**: [the idea that explains the deviation in one sentence]
- **Reason**: [why it exists]
- **Goal**: [what it seeks for the network and the people who run it]
- **How it reaches the goal**: [how the implementation gets there]
- **Safeguard**: [what prevents the opposite effect, the remaining risk, and the migration path]

## Assumptions

- [What this document takes as true about programs, hosts, networks or other domains]
- [Dependency on another domain, cited by its directory]

## Related Documentation

<!--
  The specification is the SOURCE OF TRUTH: it says WHAT, in full. Everything
  fundamental is above, in this specification — no requirement sends the reader
  to a document to learn what is required.
  docs/ is complementary: the HOW and the WHY, the context, the prose
  explanation and the procedures. Only readings that go deeper belong here.
  When the two disagree, the specification wins and the document is corrected.
-->

- [`docs/file.md`](../../docs/file.md) — [what this document explains]
