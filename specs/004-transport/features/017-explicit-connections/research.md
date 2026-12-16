# Research: Explicit Connections

**Plan**: [plan.md](plan.md)

## R1 — No local-network discovery in `cygnus-core`

- **Decision**: the endpoint announces nothing on the local network and listens for nothing there
  (004 FR-036, rewritten). A peer the application finds there reaches the dial as a locator; the
  handshake still proves its key. `cygnus-vpn` finds members on the local network with egregora's
  sealed beacon, off by default (`specs/014-vpn`, FR-024).
- **Why**: the maintainer's answer to Q1. Multicast DNS tells every host on the local network — members
  or not — each member's key and locators in the clear; egregora's beacon does the same work signed
  and encrypted under the network's key, so an outsider learns nothing from it. Two mechanisms for one
  job, one of them in the clear, would be one too many (G7 through T8). And the dial already takes
  locators, so `cygnus-core` keeps the mechanism and the application the policy (G5).
- **Alternatives**: n0's `iroh-mdns-address-lookup` 0.6.1 (with `swarm-discovery`, `acto` and
  `hickory-proto`; no cryptography, no audit); a DNS-SD of cygnus's own over the transport's lookup
  trait. Both announce in the clear.

## R2 — The lookup among linked nodes leaves now

- **Decision**: `crates/cygnus-core/src/lookup/`, `transport/found.rs`, the feature `lookup`,
  `config::Lookup`, `config::LookupPeer`, the ALPN `cygnus-lookup/1`, `admission::Purpose::Lookup` and
  `blake3` are removed. Spec 007 stays `[pending]` whole; its requirements close in the
  membership-records work, which builds the members' table its text describes.
- **Why**: the maintainer's answer to Q3. Spec 007 now forbids `cygnus-core` links of its own
  (FR-001), so no requirement asks for this code, and code no specification asks for comes out
  (AGENTS.md). Without it, nothing in the transport answers a lookup by waiting, so FR-025's "fails at
  once" holds with no caveat.
- **Alternatives**: off by default now, deleted with membership records — two branches touching the
  same code, and a lookup that could make a dial wait in between.

## R3 — The public table leaves the code

- **Decision**: the feature `table`, `transport/table.rs`, `iroh-mainline-address-lookup`,
  `n0-mainline` and `config::Table` (with its `[table]` section) are removed.
- **Why**: FR-025 and hard rule 24 forbid any public table; a feature they forbid is attack surface for
  nothing (Principle XI).

## R4 — A dial with no locator

- **Decision**: `Endpoint::dial` with no locator fails at once with `Error::NoLocator { key }`, before
  it takes a place of the ceiling or sends anything. The transport is given no address lookup at all
  (`presets::Empty`), so it can never wait on one.
- **Why**: FR-025 ("the dial fails at once, naming the key, when neither has any"). The members' table
  (007 FR-010) will be the second source, consulted locally, with no message sent.

## R5 — Proving that nothing leaves (FR-035, FR-036)

- **Decision**: `crates/cygnus-core/tests/silence.rs`, a test binary of its own, reads the network
  namespace's counters (`/proc/net/snmp`, `/proc/net/netstat`, `/proc/net/snmp6`: IPv4 and IPv6
  packets sent, those dropped for want of a route, multicast and broadcast sent, UDP datagrams, ICMP
  messages, TCP opens), starts an endpoint with nothing but its credentials and the defaults, waits
  30 s, and finds every counter unchanged. Before it starts, it gives the namespace a default route
  over loopback, both families (`tests/native.sh` lets the container change its own namespace,
  `--cap-add NET_ADMIN`); last, it sends one datagram to a documentation address of each family
  (RFC 5737, RFC 3849) and requires the counters to move.
- **Why**: the test container has the loopback interface alone and no route out, and the kernel counts
  every packet a process of the namespace sends — to loopback, to a group, or refused for want of a
  route. 30 s covers the endpoint's start and the transport's periodic report, which runs every 20 to
  26 s (iroh 1.5.0, `socket.rs`, `new_re_stun_timer`). Its own binary, because cargo runs test
  binaries one after another, so no other test sends while it counts and none sees the route.
- **The route over loopback, found while building**: the first run failed on one IPv4 and one IPv6
  `OutNoRoutes`. The cause is the interface probe of `netdev` 0.47.0 (under iroh's `netwatch`), which at
  start connects a UDP socket to 10.254.254.254:1 and to fdff:ffff:…:1 and never writes to it, to learn
  which local address the kernel would pick: a route lookup, nothing sent, but counted as a failed
  route in a namespace with none — the same counter a real send to another host moves there. With a
  route over loopback, a send to any host is counted as sent (`OutRequests`, `OutDatagrams`) and a
  route lookup counts nothing, so the two are told apart. The control datagram proves, on every run,
  that the counters see a send.
- **Alternatives**: capturing packets with a sniffer in the container — a privilege and a tool the
  image does not have, for the same answer; dropping `OutNoRoutes` from the counters — which would
  leave the test blind to exactly the sends FR-035 forbids.

## R6 — Defaults

- **Decision**: `Options::port_mapping` is `false`; the feature `portmapper` stays compiled in and on
  by default (D02). The default features become `os-random`, `toml`, `stream`, `portmapper`.

## R7 — Dependencies

| Crate | Change | Reason |
|---|---|---|
| `iroh-mainline-address-lookup`, `n0-mainline` | removed | no public table (R3) |
| `blake3` | removed | only the lookup's filters hashed with it (R2) |

The closed list of `tests/contracts/cargo-deps.sh` loses the three, and its wrapping rules the two
table crates; the ceiling of locked packages is set to what the lock counts after the change.
