# Research: A dial from the round trip it knows

**Plan**: [plan.md](plan.md) | **Specification**: [spec.md](../../spec.md)

What the transport as released does with a round trip handed to a dial, and with a report that a
datagram could not be delivered — read in iroh 1.7.0, noq 1.7.0, noq-proto 1.7.0 and noq-udp 1.7.0 as
released, and in RFC 9002 and RFC 8085.

## R1 — A round trip for one dial

**Decision**: a dial that hands a round trip builds the endpoint's own QUIC transport configuration
again — `transport(options)`, the caps, windows, idle time and datagram buffers the endpoint binds
with — with `initial_rtt` set, and gives it to that connection alone through
`ConnectOptions::with_transport_config`. A dial that hands none shares the endpoint's configuration, as
every dial did before.

**Why**: iroh takes a dial's configuration whole in place of the endpoint's (`endpoint.rs:1207–1210`:
`options.transport_config … unwrap_or(static_config.transport_config)`), so a configuration holding
only the round trip would drop the endpoint's caps and windows for that connection. iroh's
`QuicTransportConfig` cannot be turned back into a builder, so cygnus builds it again from its options:
the same function, one place.

**Cost**: one transport configuration per connection dialed with a round trip, a few hundred bytes,
dropped with the connection; none for the others.

**Alternatives rejected**: an endpoint-wide initial round trip (iroh's `Builder::transport_config`) —
one value for every peer, where the round trip is a fact of one path to one peer.

## R2 — What the round trip reaches in the transport

**Decision**: the round trip is bounded and documented for the network it was measured on (Q60).

**Why**: in noq the value is more than the handshake's first timer:
- every path the connection opens starts its estimator from it — `RttEstimator::new(config.initial_rtt)`
  (`noq-proto connection/paths.rs:319, 787–793`: latest and min the value, variance half of it) —, so a
  relay path, or a direct path found later, starts from it too, until its first sample;
- the probe timeout before any sample is the value plus four times the variance, so three times the
  value (RFC 9002 §6.2.1); with 333 ms, the first resend comes after about 1 s (RFC 9002 §6.2.2);
- hole punching's probes are resent from a base of a tenth of it, doubling, at most every 2 s
  (`noq-proto n0_nat_traversal.rs:306–345`);
- a new path's first PATH_RESPONSE may replace it while no sample exists (`paths.rs:556`, RFC 9002
  §6.2.2).

So a local network's round trip handed to a dial that ends up crossing the Internet or a relay sends
again sooner than it must, on every new path, and paces hole punching's probes faster, until samples
arrive. Nothing fails; packets are wasted. RFC 9002 §6.2.2 allows the previous connection's smoothed
round trip for "resumed connections over the same network" — the application's judgement, which the
documentation names.

## R3 — The bounds: 1 ms and 333 ms

**Decision** (Q60): a round trip shorter than 1 ms is taken as 1 ms, one longer than 333 ms as 333 ms;
no error.

**Why**: 1 ms is RFC 9002's timer granularity, kGranularity (§6.1.2): the probe timeout never goes
under it, and a loopback or local network measures less — a value handed back from `Connection::rtt`
must not be refused. 333 ms is RFC 9002's initial round trip, kInitialRtt (§6.2.2): the default the
dial would take anyway; a longer value only delays the opening's recovery. A value outside is a hint
taken at its nearest bound, not a fault of the configuration.

## R4 — The smoothed round trip a connection tells

**Decision**: `Connection::rtt` stays as it is; the requirement's second half already holds.

**Why**: it reads the selected path's statistics, `PathStats::rtt` (`iroh path_watcher.rs:494`), which
noq fills from `RttEstimator::get` — the smoothed round trip, or the initial one before the first sample
(`noq-proto connection/paths.rs:817`, `connection/mod.rs:2709`). The route it belongs to is
`Connection::route`: an application hands a direct path's round trip to a dial on the same network.

## R5 — Reports that a datagram could not be delivered

**Decision**: nothing to change; a test proves that such a report ends nothing. The hint the
requirement asks for waits for cygnus's own client (AD-13, Q61).

**Why**: the kernel reports an ICMP error on an unconnected UDP socket only to a program that asked for
it, with `IP_RECVERR` or `IPV6_RECVERR`, from the socket's queue of errors (`MSG_ERRQUEUE`). No source of
iroh 1.7.0, noq 1.7.0 or noq-udp 1.7.0 names either option or the queue, and iroh's sockets are
unconnected: no report reaches the transport, so none can end a connection or give up a path. RFC 8085
§5.2 asks that a response to such reports be robust to transient ones, and that they be checked against
what was sent — both hold trivially, and the own client must keep them when it reads the queue.

**The test**: the peer runs on a runtime of one thread, which runs nothing once its `block_on` returns;
the runtime is dropped, then the endpoint and its connection, where no runtime runs — so neither
cygnus's drop (which closes on the current runtime) nor iroh's (which aborts its tasks,
`socket.rs:223–238`) nor the connection's implicit close has anything left to send it. A runtime of
several threads, shut down in the background, is not enough: under the parallel run a worker still
polled the QUIC driver after the connection's drop asked for a close, and the close went out. Its sockets closed, the kernel answers the dialer's
heartbeats with "port unreachable" — counted in the kernel's ICMP statistics (`/proc/net/snmp`,
`OutDestUnreachs`) — and the connection ends as silent no sooner than its idle time (SC-012), and
within a heartbeat after it: the idle timer starts again when the first ack-eliciting packet goes out
after the last one received (RFC 9000 §10.1), here the next heartbeat.

## R6 — Proving the round trip on loopback

**Decision**: a hop on loopback between the two endpoints drops everything the dialing end sends for
the first 50 ms, then carries both ways. A dial from 10 ms sends again at about 30 ms and 90 ms, the
latter through; a dial from none sends again at about 1 s (SC-011).

**Why**: loopback loses nothing, and the handshake's first flight spans two datagrams with the tests'
hybrid key exchange — dropping only the first would let an acknowledgement of the second bring its
loss detection in by time, whatever the initial round trip (RFC 9002 §6.1.2). Dropping everything for a
while leaves the probe timeout alone to decide. The test is timed, so it runs alone, after the parallel
run.
