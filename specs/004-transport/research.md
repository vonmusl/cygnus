# Research: Lighter connections

**Branch**: `feature/031-lighter-connections` | **Plan**: [plan.md](plan.md)

Each item answers what the plan needed to know, from stock iroh 1.7.0, iroh-relay 1.7.0, noq 1.7.0
and noq-proto 1.7.0 as released (read in `.build/test/cargo/registry`), from the application's
measurement, and from the texts the plan lists, read in full.

## R1 — Where a connection's memory goes, and what is cygnus's

**Decision**: cygnus takes what is its own — the copy in a send (R2), the second watch of each
connection (R3), the chain cloned (R4) —; the rest is recorded in AD-08 as the own client's goal.

**Rationale**: the application's profile, every allocation 64 connections still held 12 s after the
last opened, both ends: 244 KiB a connection — noq-proto 142, noq 47, iroh 17, futures-buffered (in
iroh) 16, rustls 9, cygnus-core 8. The largest sites are the transport's: the three packet spaces kept
after the handshake (38.5), the path's state in a table of paths (25), the transmit buffer kept after
the last send (23.4), connection IDs and statistics by path (~36), an unbounded channel per connection
(21.7), the shared state (12.5), two broadcast channels for path events (8), the waker lists of iroh's
merged path-event streams (16.2). None is reachable from stock iroh: its transport configuration wraps
noq's privately — `QuicTransportConfig(Arc<noq::TransportConfig>)`, its accessor `pub(crate)`, no
conversion from noq's —, and the endpoint takes only that; noq creates the path-event channels with
every connection (`connection.rs:1631`, `1633`); iroh refuses fewer than 9 multipath paths
(`endpoint/quic.rs:477`); it builds noq's endpoint configuration itself (`socket.rs:1017`), so the
receive buffer of the maximum UDP payload × 64 segments × 32 cannot be sized; and it always builds a
DNS resolver, whose cache is a constant of n0-dns-resolver — a resolver cygnus needs anyway, for the
relays it names by URL.

The full-one-way figure is the one cygnus owns: at 32/8, 542 KiB against 167, of which about 256 is
`Stream::send`'s copy — four streams, a 64 KiB message each, held while the peer reads nothing.

## R2 — A send without the copy, and without a lone length

**Decision**: `Sender::send` checks every message against the ceiling first, as today, then gathers
lengths and messages into one buffer of at most 1 KiB, written whenever it would overflow; a message
that does not fit goes with its length and its first bytes in the gather, and the rest is written from
the application's own slice, the gather freed meanwhile. The interface stays `send(&[&[u8]])`.

**Rationale**:

- noq's `write` copies what the stream's credit allows into its own buffer and returns; `write_all`
  loops on it (`send_stream.rs:74`). What a send holds beyond noq's buffers is therefore whatever cygnus
  copies before writing: today the whole call.
- Each `write` takes the connection's lock and wakes its driver when the lock is released
  (`send_stream.rs:148`, `lock_and_wake`). On a runtime of several threads the driver can build a packet
  between two writes. Writing a length alone, then its message — the feedback's first suggestion —
  could send a packet of four bytes before each message; a gather never writes a length without the
  bytes after it, and keeps the small messages of one call in one write, as today (RFC 9308 §5: what
  waits is best written together).
- 1 KiB: under the 1 200 bytes every QUIC path carries (RFC 9000 §14), so a gather fills about one
  packet; at most 1 KiB of a message is copied, and only while its write waits.
- `write_chunks` of owned `Bytes` would copy nothing at all, but needs messages the application gives
  away; the borrowed interface stays, and `write_chunks(&mut Packets)` is there already for bytes the
  application owns.

## R3 — One watch per connection

**Decision**: one task per connection follows its path's moves and waits for its close, racing the
two: the close publishes how the connection ended (or tells the members' table), the moves tell the
policy and publish the route. The members' connections take the same watch with their own ending.

**Rationale**: `Shared::opened` and `Shared::linked` spawn two tasks today (`endpoint.rs:95–112`):
`follow`, over the path events, and a task awaiting `closed()`. noq's path-event stream does not end
while a handle of the connection is held, so the single watch cannot wait for the events first and the
close after: it selects on both. `follow` holds only a weak handle, so the application's last handle
still closes the connection (`Live`'s `Drop`); the watch holds the shared link, as the close-watch does
today.

## R4 — The peer's chain held once

**Decision**: `Peer` holds its chain behind an `Arc`; its accessors are unchanged.

**Rationale**: a `Peer` is cloned for the opened event, for the watch that publishes the end, and by
the application; each clone copied every link of the chain — its bytes, claims and signed structure
(`chain/mod.rs:599`, `813` in the profile). Shared, a clone is a count.

## R5 — Measuring a connection

**Decision**: `crates/cygnus-core/tests/memory.rs`, its own test binary: a global allocator that
delegates to the system's and counts the bytes held; the tests' backend and chains as the other suites
take them; one accepting endpoint and 16 dialing ones, all bound before the first look; windows 32/8;
four streams per connection, each opened with a tag and one small message; then each dialer's four
streams sending 64 KiB messages while the acceptor reads nothing, until the heap stops growing. Each
figure is the median of five looks 200 ms apart; per connection, both ends, divided by 16. The test
prints both figures and fails when the full one exceeds idle plus twice the connection window.

**Rationale**: the application's method, so the figures compare; 16 dialers instead of 64 keeps the
run short on the reference board, and its figure is flat in the number of connections (237 KiB at 64
and at 1 024). Ignored and run alone, after the parallel suites, as the timed tests are: one test in
a binary of its own, so no other test's allocations are counted. Run before the change it must fail
by about the copy (R1).

## R6 — The heartbeat, and why the transport chose 5 s

**Decision**: nothing changes on stock iroh; AD-09 records the gap and the own client's goal — 15 s by
default, set by the application, never less, with jitter, the idle times following it.

**Rationale**: iroh 1.7 starts every connection with a keep-alive of 5 s for the connection and each
path, and a path's idle time of 15 s (`endpoint/quic.rs:157–159`); it ignores a longer path keep-alive
(`:518`) and clamps a longer path idle time (`:496`). Its reason (`socket.rs:105–117`): a path declared
dead after three missed heartbeats, for the multipath failover between direct paths and the relay. That
speeds the failover of an idle connection only — on one carrying data, loss detection finds a dead path
within a few round trips. RFC 8085 §3.5 asks no keep-alive more often than every 15 s, RFC 9308 §3.2
suggests 30 s with a NAT on the path and warns against shorter ones. A heartbeat of 15 s stays
compatible: relays keep their clients alive by their own pings — the server pings every 15 s plus 1 to
5 s of jitter and drops a client that does not answer within 5 s (iroh-relay `protos/relay.rs:36`,
`server/client.rs:368–435`) — and never read the QUIC packets they carry; a stock peer keeps its own
5 s heartbeat, each acknowledged, and each end's idle timer restarts on every packet (RFC 9000 §10.1).
