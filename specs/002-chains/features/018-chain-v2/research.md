# Research: Chain v2

**Plan**: [plan.md](plan.md)

## R1 — The reader

- **Decision**: `chain/cbor.rs`, a reader over a byte slice that knows the CBOR a link and a chain use
  and nothing else: unsigned and negative integers, byte strings, text strings, arrays, maps, and tag
  18. Each item's head must be the shortest that holds its value; lengths are definite; a map's keys
  must stand in the bytewise order of their encodings, with no duplicate; text must be UTF-8; a
  floating point, a simple value, an indefinite length or any other tag is refused. No length read
  from the input sizes an allocation before that many bytes are there to read, so a head that
  announces 2^32 elements fails at once. A small writer builds COSE's signature structure from the
  protected header's and the payload's bytes as read.
- **Why**: RFC 8949 §4.2.1 makes one encoding of each value; FR-011 refuses every other, and the edge
  cases say a link has one form only. A crate would decode more than a link needs and accept forms the
  specification refuses (Principle XI); the subset is a few hundred lines with its tests.
- **Alternatives**: `ciborium`, `minicbor`, `coset` — none refuses every non-deterministic encoding,
  nor unknown claims by default; wincode — bincode's layout, no standard, no one-form guarantee (plan,
  Design Questionnaire).

## R2 — A link, read whole

- **Decision**: a link is read in this order, each step naming the link's place and the field when it
  fails:
  1. at most 1 024 bytes; tag 18; an array of four;
  2. the protected header: a byte string holding exactly `{1: -8, 16: "cygnus-link-v2"}`;
  3. the unprotected header: the empty map;
  4. the payload: a byte string holding the claims map, every key one of the table's, each once;
     `7` 16 bytes; `8` `{1: {1: 1, -1: 6, -2: 32 bytes}}`; `cy-issuer` 32 bytes; `cy-roles` an array
     of the four role names, each once, not empty; `cy-groups` an array of 1 to 16 texts of 1 to 64
     bytes, each once, not empty; `cy-depth` 1 to 3; `cy-grants` a map of `roles` and `groups`, each
     present only when not empty, the map not empty;
  5. the signature: 64 bytes;
  6. the keys: the subject's and the issuer's are keys cygnus accepts (FR-001), and differ;
  7. `cy-depth` present exactly when the roles hold `issuer`; `cy-grants` only then.
- **Why**: an empty list could be written present or absent; refusing it present leaves one form. A
  list's order is the issuer's to choose — CBOR's deterministic encoding does not order arrays —, so
  roles and groups are read in any order, each once.
- **Alternatives**: requiring sorted lists — a refusal the specification does not ask for.

## R3 — Validation

- **Decision**: `Chain::check` (FR-010) verifies every link's signature, strictly, under its issuer's
  key, over the signature structure, after the links were read and found to follow on (each link's
  issuer the next link's subject). `Chain::validate(leaf, authority, depth)` (FR-002, FR-003, FR-012,
  FR-013) finds the first link from the leaf whose issuer is the authority — at most `depth` links —,
  verifies each signature on the path, and for each link `i` below another on the path, `i + 1` its
  issuer's:
  1. the issuer's link holds the role `issuer`, and `i + 1` — the links below that issuer — is no more
     than its depth (FR-012);
  2. `i`'s roles and groups lie within `i + 1`'s grants; when `i` is an issuer, its grants lie within
     `i + 1`'s and its depth is less than `i + 1`'s (FR-013).
  The link the authority signed is bounded by the tables alone. The path gives every key from the leaf
  to the authority, the identifier of every link on it, and the leaf's roles and groups (FR-007). A
  leaf that is the authority itself passes at every depth, with no link, no role and no group.
- **Why**: walking up from the leaf checks each link against the one that grants it what it holds;
  checking the depth before the grants names FR-012 for a chain one level too deep.
- **Measured** (Raspberry Pi 4, 2.1 GHz, the test's profile): four links validate in 1.22 ms, the
  fastest of ten — under SC-002's 2 ms, not far under. Ed25519 dominates: decompressing each key and
  verifying strictly. SHA-512 joined the crates the tests build optimised (1.38 → 1.22 ms).

## R4 — The armour

- **Decision**: `-----BEGIN CYGNUS CHAIN-----`, the chain's bytes in base64 (RFC 4648 §4, padded),
  `-----END CYGNUS CHAIN-----`. Written in lines of 64 characters, as PEM; read with any line length,
  ignoring the line breaks and the spaces around lines, refusing any other character, a missing or
  wrong padding, and nonzero bits after the last byte — so one text decodes to one chain, and one
  chain encodes to one text. At most 8 KiB of text.
- **Why**: RFC 7468 §3 asks a reader to be lax about line lengths; strictness about the bits keeps a
  chain's text and bytes one to one.

## R5 — The admission message

- **Decision**: the kind byte `0x01`, the chain's length in two bytes, big-endian, at most 4 096, then
  the chain's bytes; the empty chain is `0x80`. A length over the bound is refused before anything
  more is read.
- **Why**: the chain carries its own count; the length bounds the read (004 FR-004's "one bounded
  message"). The network joins the message in the access-rules work.

## R6 — The tooling

- **Decision**: `scripts/chain.sh` builds CBOR as hexadecimal text with one function per item — a head,
  an integer, a byte string, a text, an array, a map whose entries it sorts by their encoded keys under
  `LC_ALL=C` —, turns it to bytes with `printf` and octal escapes, and signs COSE's signature structure
  with `openssl pkeyutl -sign -rawin`. The identifier is `openssl rand 16`. `issue` and `sign` take
  `--roles`, `--groups`, `--depth`, `--grant-roles`, `--grant-groups`; the default is the role `member`.
  `<out>.chain` is the armour (`openssl base64`); `<out>.link` the link's bytes in hexadecimal, which
  the test set's broken variants are made from. The test set adds one chain per rule of validation and
  per failure SC-001 names.
- **Why**: Principle V — chains made outside cygnus, by openssl; POSIX `sh` only. `printf` with octal
  escapes is POSIX, where `\x` and `xxd` are not.

## R7 — Tests

- **Decision**: the native suite validates every good chain of the test set and refuses every broken
  one with its rule's error (SC-001, SC-003); validates a chain of four links ten times, the fastest
  under 2 ms (SC-002); and runs a seeded mutation fuzzer — byte flips, cuts, insertions, swapped
  ranges, over the test set's chains and their armour — reading 100 000 inputs per run, each through
  `Chain::from_bytes`, `Chain::from_text` and `check`, none panicking (SC-004). The mutations draw from
  a seeded generator of the test's own, so a failure names a seed that repeats it.

## R8 — The interface

- **Decision**: `Link::from_bytes(&[u8])`, `to_bytes`, `subject`, `issuer`, `id`, `roles`, `groups`,
  `depth`, `grants`; `Chain::from_bytes`, `from_text`, `to_bytes`, `to_text`, `links`, `leaf`, `check`,
  `validate`; `ValidatedPath::{leaf, keys, links, roles, groups}`; `Role`, `Roles`, `Grants`, `LinkId`.
  `Chain::new(links)` stays, checking that the links follow on. `Link::from_text`, `from_slice`,
  `LINK` and `above` leave. The configuration's `chain` is the armour, absent for an authority.
