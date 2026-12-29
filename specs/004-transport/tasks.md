# Tasks: Streams read as they come, datagrams in batches

**Plan**: [plan.md](plan.md) · **Branch**: `feature/029-streams-and-datagrams`

Labels: `S` streams (004 FR-010, FR-011), `D` datagrams (004 FR-012). `[P]` runs beside the tasks
around it.

## Phase 1: Specification (the maintainer's decisions)

- [x] T001 004 FR-010, FR-011, FR-012 `[pending]`, User Story 3 scenarios 4 and 5, SC-006, `RFC-9308`
  referenced; three rows in `specs/deviations.md` under `cygnus-core`
- [x] T002 Plan, research, data model, contract, quickstart; Q23–Q26 answered

## Phase 2: Foundation

- [ ] T003 `crates/cygnus-core/Cargo.toml`: `bytes` 1, no default feature but `std`, with its reason
  (already in the lock through iroh); `tests/contracts/cargo-deps.sh` lists it among `cygnus-core`'s
  own; `tests/contracts/wrapped-libraries.sh` lets `bytes` into `transport/` alone, its fixture proving
  it (research R4)
- [ ] T004 `crates/cygnus-core/src/transport/packet.rs`: `Packet` (transparent over `Bytes`:
  `copy_from`, `from_static`, `slice`, `into_vec`, `From<Vec<u8>>`, `Deref`, `AsRef`, `Debug` by
  length) and `Packets` (`new`, `with_capacity`, `push`, `len`, `is_empty`, `clear`, `iter`, `drain`),
  re-exported from `transport`; unit tests: a vector made a packet and back keeps its allocation, a
  slice shares it, a batch drains in order (contracts/api.md)
- [ ] T005 `crates/cygnus-core/src/config/mod.rs`, `config/toml.rs`: `Options::one_way` (32) and
  `Options::datagrams_out` (1 MiB, 65536 at least, refused naming `endpoint.limits.datagrams-out`);
  `[endpoint.limits] one-way`, `datagrams-out`; `config/tests.rs` reads both and refuses 65535
- [ ] T006 `crates/cygnus-core/src/transport/endpoint.rs`: `max_concurrent_uni_streams` from
  `one_way`, `datagram_send_buffer_size` from `datagrams_out`

## Phase 3: Streams (S)

- [ ] T007 S `transport/stream.rs`: `Receiver::receive` reads the 4 bytes of a length, then exactly
  that many, with `read` (safe to give up), its buffer growing 64 KiB at a time as bytes come; a length
  over the cap ends the connection as before (FR-011, research R2)
- [ ] T008 S `transport/stream.rs`: `Receiver::read` and `read_chunk`, the bytes of a receive given up
  halfway first, in order; `Sender::write` and `write_chunks`; `Stream`'s own, through its halves
  (FR-011)
- [ ] T009 S `transport/mod.rs`: `Connection::open_one_way` (the tag written first) and
  `accept_one_way` (a tag that does not come within the opening time stops the stream, and the next is
  waited for) (FR-010, research R3)
- [ ] T010 S `transport/tests.rs`: a one-way stream with its tag and its bytes; with a cap of 1, a
  second open waits until the first is read to its end; a message then 4 MiB of bytes on one stream,
  read into a 64 KiB buffer; a reader that does not read stops the writer at the stream's window, and
  it goes on once the reader reads; a receive given up halfway, then a read; chunks read and written
  (User Story 3 scenario 4)

## Phase 4: Datagrams (D)

- [ ] T011 D `transport/mod.rs`: `Full`, `Sent`; `send_datagram` and `send_datagrams` — every datagram
  checked against the maximum before any goes; `Wait` awaits noq's waiting send in order; `Refuse` polls
  it once per datagram and stops at the first that stays pending, leaving the rest in the batch;
  `ReplaceOldest` reads the buffer's room, then sends the batch in one call, `replaced` when the room
  was short (FR-012, research R5)
- [ ] T012 D `transport/mod.rs`: `read_datagram` gives a `Packet`; `read_datagrams` waits for one, then
  takes up to `max` of those that have come in one call (FR-012)
- [ ] T013 D `transport/tests.rs`: a thousand datagrams in one call with `Wait`, all sent and read in
  batches; a full buffer with `Refuse` — fewer sent than given, the rest left in order —; with
  `ReplaceOldest`, all queued and `replaced` said; a batch with a datagram over the maximum refused
  whole, naming it; the existing datagram tests on the new signatures (User Story 3 scenarios 3, 5)

## Phase 5: Measured, documented, checked

- [ ] T014 [P] `transport/tests.rs`: the timed test of SC-006, `#[ignore]`, run alone — 64 MiB on a
  one-way stream read 1 MiB at a time, its rate printed and held to 25 MiB/s; a thousand datagrams of
  1 000 bytes in one call, all sent — measured on the reference board, the figure recorded in the plan
- [ ] T015 [P] `docs/transport.md` (one-way streams, bytes and messages on one stream, datagrams in
  batches and a full buffer, which to use for what — RFC 9308), `docs/organization.md`
  (`transport/packet.rs`), `docs/config.md` (`one-way`, `datagrams-out`), `crates/cygnus-core/README.md`
  if it names the transport's calls
- [ ] T016 Fix `crates/cygnus-core/src/order/mod.rs`'s comment, which says egregora declares the
  ordering interface
- [ ] T017 004 FR-010, FR-011, FR-012 `[implemented]`, with **Code** and **Test**; their rows leave
  `specs/deviations.md` in the same commit; `checklists/requirements.md`
- [ ] T018 `mise run test`, `mise run clippy`, `mise run lint`, `mise run spec-status`; the lock's
  count unchanged; stale build output removed
- [ ] T019 `/speckit-converge`
- [ ] T020 Move `plan.md`, `research.md`, `data-model.md`, `quickstart.md`, `contracts/` and
  `tasks.md` to `features/029-streams-and-datagrams/`
