# Research: Two networks of one node

**Plan**: [plan.md](plan.md) | **Specification**: [spec.md](../../spec.md)

Every line number below is iroh 1.7.0's, as released on the public registry.

## R1 — The transport's report, and what it tells of each relay

- **Decision**: turn on iroh's `unstable-net-report` feature and read `Endpoint::net_report()`, a
  watcher of `Option<Report>`; a task of the endpoint's own follows it and turns each report into
  cygnus's `relay::Report`: one `Reached` for each home candidate, its round trips over UDP on IPv4,
  over UDP on IPv6 and over HTTPS, each absent when that probe got no answer. The iroh dependency is
  held to `>=1.7.0, <1.8.0`, since the feature's API is outside semantic versioning (Q52).
- **Rationale**: the report already measures what the application asks for: `Report::relay_latency`
  keeps, per relay, the best round trip of each probe — `Probe::Https`, `Probe::QadIpv4`,
  `Probe::QadIpv6` (`net_report/report.rs:136`, `:180`). It lists only the relays that answered, so a
  candidate it leaves out is one no probe reached. The transport probes its relay map alone
  (`net_report/reportgen.rs`), and cygnus's map holds the home candidates alone, so no other relay is
  probed (FR-018). The first report runs as the endpoint binds — its timer fires at once — and later
  ones every 20 to 26 seconds; a report ends within 5 seconds (`OVERALL_REPORT_TIMEOUT`,
  `net_report/defaults.rs:17`), each probe within 3 (`PROBES_TIMEOUT`, `:23`), so a first report within
  10 seconds of the bind holds (SC-006). A change of the relay map starts a new report at once
  (`socket.rs:1768`, `RelayMapChange` → `re_stun`).
- **Alternatives considered**: probing the relays from cygnus — a second prober beside the transport's,
  with its own packets and its own timers, for what the transport already knows; exposing iroh's
  `Report` — constitution Principle IX keeps iroh's types out of cygnus's interface, and that one may
  change in any release.

## R2 — An endpoint that only measures

- **Decision**: `Relays::measure`; when set, the node's record names no relay — `place_of` leaves the
  relays out —, and everything else stays as it is: the transport still takes a home relay, and
  `Endpoint::home` says which, as it is. Written as AD-02 (Q55).
- **Rationale**: iroh takes as its home the relay its report prefers, on every report
  (`socket/transports/relay/actor.rs:1293`, `on_network_change` → `set_home_relay`), and no setting of
  the builder keeps it from doing so; with an empty map it probes nothing at all. What cygnus controls
  is the record: a record that names no relay sends no member to look for the node at one. The relay
  sees the node's key connect, as it sees any member at home there.
- **Alternatives considered**: an empty map while measuring — nothing would be measured; a custom relay
  map that probes and never connects — no such interface in the release.
- **The probes are anonymous**: a relay answers the HTTPS probe and QUIC address discovery to anyone
  (iroh-relay's `/ping` and its QAD endpoint), so probes answered only for admitted members belong to
  the relay's side — `cygnus-relay`, after egregora and merkv (Q53).

## R3 — Replacing the declared relays

- **Decision**: `Endpoint::set_relays(relays)`: validated as a configuration's are, checked against
  the backend's Web PKI as the bind checks them, then taken under `Relaying`'s locks in one step — the
  registry holds every relay new to the node, giving back those it held when one is refused, then gives
  back those it no longer knows —, and iroh's map is brought to the home candidates now. The node's
  record is signed where its place changed. Refused whole, nothing changed (Q58).
- **Rationale**: every relay's certificate is checked against what the node knows at each handshake
  (`crate::tls::relay`, through `Pins`), so a relay no longer declared is refused at its next one, and a
  new one is checked as the declared ones are. iroh gives up a home relay that leaves its map at once,
  and ends the connection to it a minute after the last datagram sent through it (AD-01), which is how
  an announced relay is already left.
- **The map now has two writers** — the task that takes and leaves announced relays, and
  `set_relays` — so the map is no longer moved by the difference between a before and an after, which
  two writers could apply out of order and leave a relay in the map that the node no longer knows.
  `Relaying` keeps what iroh's map holds behind an asynchronous lock, and each writer brings the map to
  the home candidates as they are when it holds that lock: whatever the order, the last one leaves the
  map as the node knows it.
- **Alternatives considered**: binding again — every connection dropped each time the list changes, the
  pause the application asks to spare; adding and removing relays one at a time — a list half applied
  when one of them is refused.

## R4 — The table before the endpoint

- **Decision**: `Members::new(network, credentials, policy, ordering, store)` is public: it judges what
  the store holds, as the bind did, and then takes and judges records as an endpoint's table does. An
  endpoint takes it through `Endpoint::bind_members(options, backend, members)`, with the table's
  credentials and policy; `bind_with` is now `Members::new` followed by `bind_members`. The table
  admits one endpoint at a time: a use, numbered, that the endpoint holds and gives back when it closes
  or is dropped; only the current use signs the node's record (Q56).
- **Rationale**: the judgement at start costs a signature or three per record (FR-021), up to 4 096
  records, and it is the one cost that moves: building the table early moves it to when the node has
  time. A table's holds of the policy outlive its endpoint, so a revocation still drops a record while
  no endpoint is bound — the table stays event-driven. The number of the use closes a race: a task of a
  closed endpoint that was running as the endpoint closed could otherwise sign the node's record after
  the next endpoint signed its own.
- **The node's own key**: a record of its key newer than its own, taken while no endpoint uses the
  table, passes the ordering and is signed past when the next endpoint gives its place, even when that
  place is the one the last record names — the table owes a signature, and no endpoint is there to say
  where the node is.
- **Alternatives considered**: a judge apart from the table, taking the root, the policy and the
  revocations as values — a second path that judges as the table does, which the two would have to
  keep equal, and the bind would still judge the store again.

## R5 — Two endpoints of one key, side by side

- **Decision**: no change to the code; a test proves it (FR-047, SC-010).
- **Rationale**: every endpoint has its own transport — its sockets, its paths and hole punching, its
  relay map and report, its stateless-reset key (`socket.rs:1017`) — and its own `Shared`: events,
  table, relays, places. What the process shares is what is meant to be shared: the TLS objects made
  once per backend and kept (`tls::KEPT`, recognized by the backend's pointers), which carry no state
  of a connection, and the registry that keeps two endpoints of one key off one relay (FR-012), which a
  closed endpoint leaves at once.
- **The test**: one key, a local endpoint with no relay holding connections to four peers, a global
  endpoint with a relay, closed and bound again twice; the four connections carry messages after, the
  local endpoint published no event the while, lists no relay, and a dial by key alone of a member only
  the global table holds fails on the local endpoint.

## R6 — What the application is shown

- **Decision**: `relay::Report { relays: Vec<Reached> }` and `relay::Reached { relay: RelayInfo,
  ipv4, ipv6, https: Option<Duration> }`, with `reached()` and `latency()` — the least of the three —;
  plain values on `core` and `alloc`. `transport::Reports`, the subscription: its first `next()` gives
  the latest report, or waits for the first; each later one waits for a new report; `None` once the
  endpoint is closed (Q57). No event of the endpoint's is added.
- **Rationale**: the application ranks its nodes by how many relays they reach and how fast
  (constitution Principle XIII: a state's whole picture first, then each change). A task of the
  endpoint's own turns iroh's watcher into a channel of cygnus's values, so the subscription's type
  names nothing of iroh's and the report is turned once, whoever reads it.
- **Alternatives considered**: an event per report — the event queue is a log of what happened, and a
  report is a state; a value alone (`Endpoint::report()`) — a short-lived endpoint would poll for the
  first.

## R7 — The configuration

- **Decision**: `Relays::measure: bool`, `false` by default, and `measure = true` under `[relays]` in
  the TOML form. `set_relays` takes it too, so a node that measured can start being found at its relays
  with no new endpoint.
- **Rationale**: whether a node is found at its relays belongs with its relays. A new field in a
  structure an application may build whole changes its interface: the next release of `cygnus-core` is
  0.5.0.
- **Alternatives considered**: a field of `Options` — the same change to the interface, further from
  the relays it is about.
