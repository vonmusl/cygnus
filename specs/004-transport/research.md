# Research: Simulated networks

**Plan**: [plan.md](plan.md)

## R1 — Which lab

- **Finding**: three ways build a network with NATs inside the test container.
  - **patchbay 0.8.0** (MIT OR Apache-2.0), the lab iroh's own team proves hole punching in
    (`iroh/tests/patchbay/`). In a user namespace, with no privilege, it builds routers and devices as
    network namespaces joined by veth pairs, NATs and firewalls as nftables rules, link conditions as
    tc qdiscs, and takes them all down when the lab is dropped. Presets: home, public, carrier-grade
    NAT, corporate (only TCP 80 and 443 and UDP 53 leave), cloud, NAT64. NAT kinds as RFC 4787 names
    them, with their binding timeouts. A link can go down, a device can move to another router, a
    router's NAT and firewall can change while the lab runs.
  - **A lab of our own in `sh`**: `ip netns`, veth pairs, nftables and tc, driven by scripts. `ip
    netns add` mounts under `/run/netns`, which takes `CAP_SYS_ADMIN` in the container besides
    `CAP_NET_ADMIN`; each NAT kind is our own rules to write and prove; and a scenario then runs a
    program of cygnus in each namespace, which is a second test binary with a protocol between them.
  - **One container per node**, on podman networks: the container would need a network, a route out
    of the image's isolation, and a podman inside the container or on the host for each scenario.
- **Decision**: patchbay, as a dev-dependency of `cygnus-core` on Linux alone, with its default
  features off (its DNS server is not needed: relays are named by address).
- **Measured**: five packages more in the lock (429 → 434): patchbay and four of its own; the rest it
  shares with iroh. On the Raspberry Pi 4, in the rootless build container, a lab of two routers and
  two devices builds, and a device behind a home NAT reaches a public one, seen at the NAT's address.
- **Why**: reliability — it is what iroh, the transport cygnus runs on, is proven in, so a scenario
  here and one there exercise the same NAT rules —, and simplicity — the NAT kinds, firewalls and
  links are written and proven once, outside cygnus, and a scenario is plain Rust over `cygnus-core`'s
  interface. It needs fewer privileges than a lab of our own.

## R2 — The container

- **Finding**: patchbay enters a user namespace, then makes a network namespace per node, and writes
  each namespace's network sysctls (`net/ipv4/ip_forward`, `net/ipv6/conf/all/forwarding`,
  `net/netfilter/nf_conntrack_udp_timeout`). podman mounts `/proc/sys` read-only, so every one of those
  writes fails. With `--security-opt unmask=/proc/sys`, a nested namespace writes its own network
  sysctls, and a kernel sysctl stays refused: on the Pi, `kernel/printk` is refused, and so is the
  container's own `ip_forward`, which the container's user namespace does not own.
- **Decision**: `tests/native.sh` runs the suites with `--security-opt unmask=/proc/sys`, besides
  `--network none` and `--cap-add NET_ADMIN`, which stay. The image gains `nftables` and `iproute2`
  (for `tc`); Alpine's own packages.
- **Rejected**: `--privileged`, or `CAP_SYS_ADMIN`; neither is needed.

## R3 — The test binary

- **Finding**: `patchbay::init_userns` must run while the process has one thread. The standard harness
  starts its threads before any test runs; iroh's tests use a constructor (`ctor`), code that runs
  before `main`.
- **Decision**: `tests/simulated.rs` is a test binary with `harness = false`: its `main` enters the
  user namespace first, then runs each scenario on a runtime of its own, one after another, each in a
  lab of its own. No constructor, no `unsafe`. It reads its arguments as the harness would: a filter
  (a scenario runs when its name holds it), `--ignored` (it has no ignored scenario, so it runs
  nothing), and ignores the harness's other flags, so that `cargo test` and `sh tests/native.sh test
  <filter>` run it as they run the others. A failed scenario panics, and the binary fails with it.
  Off Linux, `main` says the simulated networks need Linux.

## R4 — The relay in the lab

- **Finding**: iroh's lab runs iroh's relay server on a device behind a public router, HTTPS on port
  443 and QUIC address discovery on port 7842. iroh's default relay entry, which cygnus's relay map is
  made of, asks QUIC address discovery on 7842; and the HTTPS latency probes go to the relay's URL.
- **Decision**: the scenarios run iroh's relay server, the dev-dependency of feature 022, on a device
  of a public router: HTTPS on 443 and QUIC address discovery on 7842, both with a certificate made by
  `scripts/chain.sh` from the relay's Ed25519 key, so that cygnus checks it by key. Its URL is
  `https://<the device's IPv4 address>`.

## R5 — The scenarios, and what makes each one fair

- **Relay, then direct (013 FR-003, SC-001)**: two members behind home NATs (endpoint-independent
  mapping, address-and-port-dependent filtering — RFC 4787's most common home router), the relay on a
  public router, each link with a set one-way latency. One dials the other by key alone, its record
  naming the relay. Fair: the dial goes through the relay (the route says so at once), the first
  message arrives within one round trip through the relay, and later the route moves to a direct
  address without the connection ending. The dial's time is measured against SC-001's one second.
- **UDP refused (013 FR-003)**: one member behind a corporate firewall, which lets only TCP to ports
  80 and 443 out. Fair: the connection opens through the relay, messages pass both ways, and the route
  stays the relay's.
- **An idle connection through NATs (004 FR-015)**: the NATs' UDP binding timeout set to a few seconds
  — far below a home router's minutes, and above the 5 s heartbeat —, the endpoints' idle time well
  above it. Fair: the connection is left idle for many binding timeouts, then a message passes both
  ways on the same connection. The hour of the field check becomes many timeouts; what is proved is
  the same: the heartbeat holds the bindings.
- **A peer that drops (004 FR-014)**: a direct connection, then the link of one peer goes down. Fair:
  the other end reports the connection ended by silence, after the idle time and before twice it.
- **Direct only (003 FR-011)**: a rule qualified `via = "direct"` admits a peer; the connection is
  direct; then the peer's router starts refusing UDP, and the transport moves the connection onto the
  relay. Fair: the node ends the connection as revoked, with code 1.
- **Underlay only (003 FR-011)**: a rule qualified by an `underlay` network admits a peer; the peer's
  device moves to a router of another network while the connection is open. Fair: the node ends the
  connection as revoked, with code 1.
- **Every wait** is on the endpoint's events or the connection's end, under a deadline that names what
  it waited for; no sleep decides a result, except the idle wait of FR-015, which is the thing tested.

## R6 — What stays in the field

- **Port mapping (004 FR-027, CHK002)**: the lab's routers speak no UPnP, PCP or NAT-PMP. It stays a
  field check.
- **The definition of a field check** narrows: what a simulated network in the suite can show is
  proved there; the field keeps what no simulation in the suite models.
