# Quickstart: Proving streams and datagrams

**Plan**: [plan.md](plan.md) · **Contract**: [api.md](contracts/api.md)

```sh
sh tests/native.sh test transport   # the transport's tests, with their output
mise run test                       # every contract, then every suite (the timed ones alone)
mise run clippy
mise run spec-status                # expect: cygnus-core with no row
```

| Scenario | Where | Expected | Proves |
|---|---|---|---|
| A one-way stream with a tag | `transport/tests.rs` | the tag and every byte arrive | FR-010 |
| One-way streams over the cap | `transport/tests.rs` | with a cap of 1, a second open waits until the first is read to its end | FR-010 |
| A message, then 4 MiB of bytes, on one stream | `transport/tests.rs` | the message whole, then the bytes in order, read into a 64 KiB buffer | FR-011, User Story 3 scenario 4 |
| A reader that does not read | `transport/tests.rs` | the writer stops at the stream's window, and goes on once the reader reads | FR-011 |
| A receive given up halfway | `transport/tests.rs` | a read after it gives the length's and the message's bytes first, in order | FR-011 |
| Chunks without a copy | `transport/packet.rs` unit tests | a vector made a packet, and back, keeps its allocation | FR-012, R4 |
| A thousand datagrams in one call, `Wait` | `transport/tests.rs` | all sent, all read in batches | FR-012, User Story 3 scenario 5 |
| A full buffer, `Refuse` | `transport/tests.rs` | fewer sent than given, the rest left in the batch, in order | FR-012, User Story 3 scenario 5 |
| A full buffer, `ReplaceOldest` | `transport/tests.rs` | all queued, `replaced` said | FR-012 |
| A datagram over the maximum in a batch | `transport/tests.rs` | the call refused, nothing sent, the maximum named | FR-012, User Story 3 scenario 3 |
| `one-way`, `datagrams-out` in TOML | `config/tests.rs` | read; 65535 refused, naming the key | FR-010, FR-012 |
| 64 MiB on a one-way stream; a thousand datagrams | timed test, run alone | 25 MiB/s or more, read 1 MiB at a time; all sent | SC-006 |
