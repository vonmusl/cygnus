# Quickstart: Simulated networks

**Plan**: [plan.md](plan.md)

## Prerequisites

Linux with user namespaces (`/proc/sys/user/max_user_namespaces` above zero), and rootless podman.
`tests/native.sh` builds the image with `nftables` and `iproute2` on first use. Together the six
scenarios take about two minutes on a Raspberry Pi 4, most of it the idle minute of FR-015.

## Run

```sh
sh tests/native.sh test                    # every suite, the simulated networks among them
sh tests/native.sh test simulated          # the simulated networks alone
sh tests/native.sh test relay_then_direct  # one scenario, by a part of its name
```

The scenarios run one after another, each in a lab of its own, inside the build container with no
route out. A scenario that fails panics, naming what it waited for and the deadline it missed.

## Expected

- `relay_then_direct`: the dial through the relay under one second, the first message within one
  relay round trip, then a direct route on the same connection.
- `udp_refused`: a connection through the relay, messages both ways.
- `idle_through_nats`: the connection open on the same direct path after 60 s, and no datagram
  between the members without a binding at either NAT.
- `a_peer_drops`: an end by silence, after the idle time.
- `direct_only`, `underlay_only`: an end as revoked, code 1.

The data model lists the topologies: [data-model.md](data-model.md).
