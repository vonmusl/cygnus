# Specification: Sample

**Domain**: `001-sample`

## Purpose and Scope

A minimal, well-formed specification, to prove the format contract.

## Normative References

| ID | What it governs in this domain |
|---|---|
| `RFC-8439` | The cipher |

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Seal (Priority: P1)

A program seals a sample.

**Why this priority**: it is the only case.

**Independent Test**: seal and open.

**Acceptance Scenarios**:

1. **Given** a sample, **When** it is sealed, **Then** only the key opens it

### Edge Cases

- An empty sample is sealed like any other.

## Requirements *(mandatory)*

### Functional Requirements

<!--
- **FR-999** `[maybe]` — an example inside a comment is not read.
-->

- **FR-001** `[implemented]` — The system MUST seal the sample with an authenticated cipher [RFC-8439].
  - **Standard**: [RFC-8439] §2.8
  - **Code**: `src/sample.rs`
  - **Test**: `src/sample.rs`, `tests/sample.sh`, `tests/lab.rs`
- **FR-002** `[pending]` — The system MUST seal the sample before storing it.
  - **Standard**: [ETSI-303-645] §5.4-1 (clause not verified)
  - **Code**: —
  - **Test**: —
- **FR-003** `[field validation]` — The system MUST open the sample on a real network.
  - **Standard**: —
  - **Code**: `src/sample.rs`
  - **Test**: no test

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: Every stored sample opens with the key and only with it.

## Assumptions

- The host has a clock.
