# Data Model: Simulated networks

**Plan**: [plan.md](plan.md)

No type of `cygnus-core` changes. What this feature models is the networks its tests run in, made of
patchbay's parts ([LIT-PATCHBAY]).

## The parts of a lab

| Part | What it is | In the scenarios |
|---|---|---|
| Lab | A user namespace and the namespaces made in it, taken down when dropped | One per scenario |
| Router | A namespace that forwards between its uplink and the devices behind it | `dc`, public, for the relay; `home-a`, `home-b`, home NATs; `office`, a corporate firewall; `other`, a second home network |
| NAT | nftables rules on a router: mapping and filtering as RFC 4787 names them, and binding timeouts | Home: endpoint-independent mapping, address-and-port-dependent filtering; a short UDP timeout for FR-015 |
| Firewall | nftables rules on a router that let only some traffic out | Corporate: TCP to 80 and 443, UDP to 53 |
| Device | A namespace behind one router, where one endpoint runs | `relay`, `node-a`, `node-b` |
| Link condition | tc on an interface: latency, loss, rate | A set one-way latency on the members' links, for SC-001 |

## Who runs where

| Device | Runs | Keys and certificates |
|---|---|---|
| `relay` | iroh's relay server: HTTPS on 443, QUIC address discovery on 7842 | The test set's `relay` key, its certificate for the device's address |
| `node-a`, `node-b` | One `cygnus_core::transport::Endpoint` each, bound on the device's own runtime | The test set's `node-a`, `node-b` and their chains |

## The scenarios

| Scenario | Topology | Event | What must happen | Requirement |
|---|---|---|---|---|
| `relay_then_direct` | `node-a` behind `home-a`, `node-b` behind `home-b`, relay on `dc` | `node-a` dials `node-b` by key | Opens through the relay in under 1 s, first message within a relay round trip; then the route moves to a direct address on the same connection | 013 FR-003, SC-001 |
| `udp_refused` | `node-a` behind `office`, `node-b` behind `home-b` | `node-a` dials `node-b` | Opens through the relay over TCP; messages pass both ways | 013 FR-003 |
| `idle_through_nats` | As `relay_then_direct`, UDP binding timeout a few seconds | The connection stays idle many timeouts | It is open after, and a message passes both ways | 004 FR-015 |
| `a_peer_drops` | As `relay_then_direct`, direct | `node-b`'s link goes down | `node-a` reports the end as silent, after the idle time | 004 FR-014 |
| `direct_only` | As `relay_then_direct`, `via = "direct"` rule | `node-b`'s router refuses UDP | The connection moves onto the relay; `node-a` ends it as revoked, code 1 | 003 FR-011 |
| `underlay_only` | `node-b` behind `home-b`, an `underlay` rule naming `home-b`'s network | `node-b` moves to `other` | `node-a` ends the connection as revoked, code 1 | 003 FR-011 |
