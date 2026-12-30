# Implementation Plan: Streams read as they come, datagrams in batches

**Branch**: `feature/029-streams-and-datagrams` | **Specification**: [spec.md](../../spec.md)

**Input**: the three `[pending]` requirements this feature reopens in `specs/004-transport` — FR-010,
FR-011, FR-012, `cygnus-core` —, with User Story 3's scenarios 4 and 5 and SC-006.

## Summary

`cygnus-core` gives each of QUIC's three ways to carry data whole: streams both ways or one way; on a
stream, whole messages as today and also bytes of any length, written as they are ready and read as
they come into the application's own room, so QUIC's flow control paces the sender to the reader; and
datagrams several at once, handed over without a copy, a full send buffer waiting, refusing or
replacing the oldest as the application asks — never dropping one unseen. It is what egregora's next
step builds on (small messages pushed as datagrams, bodies asked for and read on one-way streams), and
what a tunnel needs of datagrams.

## Questionnaire of design decisions

| # | Question | Answer | From |
|---|---|---|---|
| Q23 | What type carries a datagram or a chunk read from a stream? | **`cygnus-core`'s own `Packet`**, transparent over `bytes::Bytes`: no copy either way, no third-party type in the interface; a batch is a `Packets` the application keeps and reuses (maintainer, 2026-12-29) | [R4](research.md) |
| Q24 | How does an application read bytes from a stream? | **Both** `read(&mut [u8])`, into its own room, and `read_chunk(max)`, without a copy (maintainer) | [R2](research.md) |
| Q25 | How many one-way streams may the peer keep open at once, by default? | **32**, 0 to 255 (0: none), set per endpoint (maintainer) | [R3](research.md) |
| Q26 | What does a send do when the datagrams waiting fill their buffer? | **The application says, per call**: wait, refuse, or replace the oldest and say so; the buffer 1 MiB by default, 64 KiB at least (maintainer) | [R5](research.md) |

## Technical Context

**Crates affected**: `cygnus-core` (`src/transport/`, `src/config/`); the workspace's lock is unchanged.

**New dependencies**: `bytes` becomes one of `cygnus-core`'s own — already in the lock at 1.12.2
through iroh, so nothing enters the lock ([R4](research.md)); the contract `cargo-deps.sh` lists it,
and `wrapped-libraries.sh` lets it into `transport/` alone. Audit: none public; it is the tokio
project's, and the buffer type of every crate of the transport under `cygnus-core` already.

**Wire and disk formats**: none new; a one-way stream begins with its tag, as a bidirectional one does.

**Cryptography**: none touched.

**Hosts and networks**: two endpoints on loopback in the build image, no route out.

**Tests**: `crates/cygnus-core/src/transport/tests.rs` — one-way streams and their cap, whole messages
then bytes on one stream, a reader that does not read holding the sender, chunks without a copy,
datagrams several at once in each mode of a full buffer; the timed SC-006 test, run alone.

**Performance goals**: SC-006 — 25 MiB/s or more for a 64 MiB body read in 1 MiB reads, and a thousand
datagrams in one call all sent, on the reference board. Measured there (Raspberry Pi 4, the build image,
ChaCha20-Poly1305): 64 MiB in 1.84 s, **34.8 MiB/s**; a thousand datagrams sent in 40 ms. The timed test
runs the QUIC stack and the tests' backend optimized, as the cryptography already was (the workspace's
`profile.dev`); unoptimized, the same body crossed at 8 MiB/s, a figure of the debug build, not of the
transport.

**Constraints**: no copy on the datagram path; nothing dropped without the application's knowing;
stock iroh 1.7, no patch.

## Standards Consulted

`CYGNUS_STANDARDS_DIR` is not set on this machine: no clause below was checked against its text.

| ID | Clauses | Text checked | What it decides in this plan |
|---|---|---|---|
| `RFC-9000` | §2.1, §2.2, §4 | no — clause not verified | One-way streams; reading in order; credit returned as the reader reads |
| `RFC-9221` | §5 | no — clause not verified | Datagrams whole, never resent, not flow-controlled |
| `RFC-9308` | §4, §4.4, §4.5, §5, §15 | no — clause not verified | Read as it comes, no stream left unread, caps sized to what is in flight, writes batched |

## Philosophy and Goals

This feature serves **G5** (a foundation, not a product) through **T7** (simple and layered): the
building block gives every way QUIC carries data, as QUIC means it, and the applications above choose;
and **G2** (straight to the other end) through **T6**: on a small board, the fewer packets, copies and
streams a message costs, the more the board carries.

## Constitution Check

*Before Phase 0, and again after the questionnaire's answers: both pass.*

| Principle or rule | Verdict |
|---|---|
| I Transfer only | pass — `cygnus-core` carries what it is given, and keeps nothing |
| IX An opaque library | pass — `Packet` is `cygnus-core`'s own type; no type of iroh, noq or `bytes` in a public signature |
| X Explicit errors | pass — a refused datagram, a full buffer and a stopped stream are typed errors |
| XI Distrust of packages | pass — `bytes` is already compiled through iroh; it is taken directly for the copies it saves |
| XIII Event-driven | pass — waiting for room is noq's notification, not polling |
| XV Ready for a microcontroller | pass — the transport module stays the one place of `std` and tokio |
| XVI Zero-cost | pass — the copies of today's datagram path go; a batch reuses the application's `Packets`, so no lock, allocation or `unsafe` is added on the hot path |

## Project Structure

```text
crates/cygnus-core/
├── Cargo.toml                 # bytes, with its reason
└── src/
    ├── config/mod.rs          # Options::one_way, Options::datagrams_out
    ├── config/toml.rs         # [endpoint.limits] one-way, datagrams-out
    └── transport/
        ├── mod.rs             # open_one_way, accept_one_way, send_datagrams, read_datagrams, Full, Sent
        ├── endpoint.rs        # max_concurrent_uni_streams, datagram_send_buffer_size
        ├── packet.rs          # Packet, Packets (new)
        ├── stream.rs          # Sender::write, write_chunks; Receiver::read, read_chunk
        └── tests.rs
docs/transport.md              # streams, bytes, datagrams, and which to use for what
tests/contracts/cargo-deps.sh  # bytes in cygnus-core's list
```

## Complexity Tracking

None.
