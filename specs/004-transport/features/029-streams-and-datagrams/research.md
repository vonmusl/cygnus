# Research: Streams read as they come, datagrams in batches

**Branch**: `feature/029-streams-and-datagrams` | **Plan**: [plan.md](plan.md)

Each item answers what the plan needed to know, from stock iroh 1.7.0 and noq 1.7.0 as released (read
in `.build/test/cargo/registry`), and from the QUIC texts. `CYGNUS_STANDARDS_DIR` is not set on this
machine: every clause below is marked not verified.

## R1 — How QUIC is best used, and what it asks of the transport

**Decision**: the transport offers each of QUIC's three ways to carry data whole, and adds nothing to
them: a stream for what must arrive in order, written many messages at a time; a stream of its own for
what is large and independent, read as it comes; and a datagram for what fits one packet and may be
lost. What `cygnus-core` lacks today is what this feature adds: bytes read as they come, one-way
streams, and datagrams that are neither copied nor dropped unseen.

**Rationale**:

- RFC 9308 §4: data that must stay in order goes on one stream, independent data on streams of their
  own; §4.4: a large message not read incrementally, or a stream left unread, can deadlock a connection
  — reserving room for a whole message and reading it as it comes avoids it; §4.5: stream limits sized
  to what the application keeps in flight; §5: the application cannot choose how frames are packed, but
  writing what waits in one write fills packets; §15: datagrams are not flow-controlled, and a receiver
  that falls behind drops them.
- RFC 9221 §5: a datagram is never split, never resent, congestion-controlled and not flow-controlled.
- Measurements the maintainer was shown: a stream per small message doubles the packets at high rates,
  and caps the rate at the stream limit over the round-trip time (an MQTT-over-QUIC study on quinn);
  datagrams use less memory and power than a stream per exchange on a small board (DNS over QUIC, IEEE
  IoT Journal 2025); batching small writes alone gave ten times the throughput (erlang_quic); QUIC's
  cost on fast links is the receiver's per-packet work (WWW '24).
- egregora's next step (its domain `004-delivery`) needs exactly these: a body asked for read into room
  set aside, answers on one-way streams, small messages pushed as datagrams several at once, a full send
  buffer that waits instead of dropping a pushed message.

**Alternatives considered**: datagrams only (each application would rebuild cutting, resending, flow
control and reassembly that QUIC streams give); whole messages only, with a higher cap (a body would
still be gathered whole in memory before the application sees it, and no cap fits every body).

## R2 — Reading a stream as its bytes come

**Decision**: the receiving half gains two reads beside `receive`: `read(&mut [u8])`, which fills the
application's own buffer with what has come and says how much, and `read_chunk(max)`, which hands over
what has come without a copy (R4). `receive` reads no byte past the message it gives: first the 4 bytes
of its length, then that many — so bytes that follow a message on the stream are left to the reads. A
receive given up halfway keeps what it read; a read after it gives those bytes first, in order. The sending half gains `write(bytes)` — all of it, paced by the peer's window —
and `write_chunks(chunks)`, which hands the transport owned chunks without a copy.

**Rationale**: noq 1.7's `RecvStream::read(&mut [u8]) -> Option<usize>` and `read_chunk(max) ->
Option<Bytes>` return what has come, in order, and are safe to give up waiting on; reading returns flow-control credit to the peer as the bytes
leave the transport's buffer, so a reader that reads into room of its own paces the sender to the rate
it reads (RFC 9000 §4). `SendStream::write_all` and `write_all_chunks(&mut [Bytes])` wait for credit.
Today's `Receiver::receive` reads 64 KiB at a time into its own `Vec` and keeps the rest for the next
message, so it may hold bytes the application meant to read itself; reading the length, then exactly
the message, with noq's `read` (safe to give up waiting on, unlike `read_exact`), lets whole messages
and bytes mix on one stream in the order the application wrote them — egregora writes a message's
signed fields as one whole message, then the body as bytes. The message's buffer grows as its bytes come,
64 KiB at a time, so a peer that announces a long message and sends little makes the receiver hold
little.

**Alternatives considered**: a cap per stream instead of reads (the body is still gathered whole);
an `AsyncRead` implementation (names `tokio`'s traits in the public interface, against Principle IX).

## R3 — One-way streams

**Decision**: `Connection::open_one_way(tag)` gives a sending half, and `accept_one_way()` the tag and
a receiving half; the opening end writes the tag first, as for bidirectional streams. The peer may keep
open at once the one-way streams `Options::one_way` says — 32 by default (Q25) —, set as QUIC's
`max_concurrent_uni_streams`, today 0.

**Rationale**: an answer that flows one way needs no second half: a bidirectional stream costs the
other half's state on both ends and a stream of the peer's bidirectional cap (RFC 9000 §2.1). HTTP/3
puts its control and its pushes on one-way streams. The tag gives the application the same
multiplexing it has on bidirectional streams. The cap is the asker's budget of answers in flight: the
peer cannot open more, so the asker grants exactly what it can take (RFC 9308 §4.5).

**Alternatives considered**: bidirectional streams with the reverse half finished at once (wasted state,
the bidirectional cap shared with requests).

## R4 — Bytes without a copy, behind `cygnus-core`'s own type

**Decision**: a `Packet` — `cygnus-core`'s own type, `#[repr(transparent)]` over `bytes::Bytes` — carries
a datagram or a chunk both ways: made from a `Vec<u8>` without a copy, read as a `&[u8]`, cloned without
a copy, turned back into a `Vec<u8>` (copied only when shared). `bytes` becomes a dependency of
`cygnus-core`'s own: already in the lock at 1.12.2 through iroh, so no crate enters the lock.

**Rationale**: today `send_datagram` copies the application's bytes (`packet.to_vec()`) and
`read_datagram` copies them out (`datagram.to_vec()`): two copies per datagram on the hot path,
against Principle XVI. `Bytes::from(Vec<u8>)` takes the vector's allocation as it is; a received
datagram is a slice of the packet's own buffer, handed over by reference count. Wrapping it keeps the
public interface `cygnus-core`'s own (Principle IX, FR-020): a later transport hands over its own buffer
behind the same type.

A batch is `Packets`, `cygnus-core`'s own container of packets over a `Vec<Bytes>`, which the
application keeps and reuses: noq's batch calls take a slice of `Bytes`, and a slice of `Packet` could
only become one through `unsafe` code, which `cygnus-core` has none of. A batch sent is drained from it,
and a batch read fills it, so after its first use a batch costs no allocation.

**Alternatives considered**: `Vec<u8>` both ways (no copy on sending, one on receiving); `bytes::Bytes`
in the public interface (no copy, but a third-party type in every signature); a slice of `Packet` cast
to a slice of `Bytes` (no allocation, but the crate's first `unsafe` block).

## R5 — Datagrams several at once, and a full send buffer

**Decision**: `send_datagrams(&mut Packets, Full) -> Sent` and `read_datagrams(&mut Packets, max)`.
`Full` says what a send does when the buffer of datagrams waiting to be sent — `Options::datagrams_out`,
1 MiB by default — cannot take a datagram: `Wait` waits for room, datagram by datagram, in order;
`Refuse` sends those that fit and refuses the rest, saying how many went; `ReplaceOldest` makes room by
dropping the oldest waiting, and `Sent` says that it did. The single-datagram calls are the same with one
packet.

**Rationale**: noq 1.7 gives `send_many_datagrams(&[Bytes])` (one lock, one wake of the driver),
`send_datagram_wait(Bytes)` (waits for room) and `datagram_send_buffer_space()`, and its
`send_datagram`/`send_many_datagrams` drop the oldest waiting to make room without saying so — what
`cygnus-core` calls today. It reports no drop and no datagram's fate. Its waiting send, `SendDatagram`, tries
once under the connection's own lock to queue the datagram without dropping any (`send(data, false)`),
and stays pending only when the buffer is full. So: `Wait` awaits it, datagram by datagram, in order;
`Refuse` polls it once per datagram, in order, and stops at the first that stays pending, dropping that
future — the datagram it held is never queued, and nothing already queued goes, with no lock of
`cygnus-core`'s own and no race with another task sending on the connection; `ReplaceOldest` reads the
space, then hands the whole batch over at once (`send_many_datagrams`), and says older datagrams went
when the space was smaller than the batch. Only the last is one call for many datagrams: noq offers no
batch that refuses instead of dropping. A tunnel wants `ReplaceOldest` — a fresher packet is worth more than a stale one, as in a router's
queue —; a message an application repairs by its name wants `Wait`. `read_many_datagrams(&mut [Bytes])`
drains what has come under one lock.

**Alternatives considered**: always waiting (a tunnel's queue grows stale); always dropping the oldest
(today's behaviour: a pushed message vanishes unseen).

## R6 — What stays as it is

Whole messages on streams (FR-011's first half) keep their cap, `Options::message`, 4 MiB by default,
and the end of a connection that sends one larger; the admission stream is untouched; a datagram over
the path's maximum is refused, naming it; `max_datagram_size` still says the maximum as the path
changes. Datagrams received are bounded by `Options::datagrams`, the transport dropping the oldest
received when the application falls behind — QUIC says nothing of a datagram it never delivered, and
RFC 9308 §15 leaves that to the application.

## R7 — Measuring SC-006

A timed test, `#[ignore]` like the others and run alone after the parallel run (`tests/native.sh`), on
loopback in the build image: a 64 MiB body written as bytes on a one-way stream and read in 1 MiB reads
into one buffer, its rate measured; and a thousand datagrams of 1 000 bytes sent in one call with
`Wait`, all received. On the reference board (Raspberry Pi 4), whose BCM2711 has no AES instructions,
the tests' backend agrees ChaCha20-Poly1305 first; the 25 MiB/s bound is a floor to be measured in
implementation, and recorded in the plan.
