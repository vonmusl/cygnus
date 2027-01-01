# Relays

**How a peer goes through its network's relays: the ones it is told of, checked by their keys, and stock iroh relays as they are.**

---

## 💡 About

🛰️ `crates/cygnus-core/src/relay/` holds what a peer knows of relays, and `transport/relays.rs` joins it to iroh (spec 013). A relay is a hop for two members that cannot reach each other directly: each keeps a connection open to one, and the first packets go through it while iroh punches the direct path beside them. A relay carries ciphertext and nothing else.

🏗️ **The peer's side only.** The relay daemon the network's owner runs, `cygnus-relay`, is a crate of its own: iroh's stock relay, with cygnus's access control and the members' records above it. Everything here is what a peer does, and it works the same against a `cygnus-relay` and against a stock iroh relay (spec 013, FR-015).

🤫 **None by default.** A node with no relay declared and none announced uses no relay: iroh's map is empty and nothing goes out (spec 013, SC-004; the silence test proves it). n0's public relays are never a default, and never named.

## 📋 Declared relays

🧾 The configuration names a node's relays ([config.md](config.md)):

```toml
[[relays.home]]                      # where the node waits to be reached: at most 4
url = "https://relay.example:443"
key = "<the relay's key, 64 hexadecimal digits>"

[[relays.home]]
url = "https://stock.example"
webpki = true                         # a relay checked under the Web PKI, as any stock iroh relay

[[relays.dial]]                       # where it may go to reach a peer: at most 16; the home relays when absent
url = "https://relay.example:443"
key = "<the relay's key>"
```

🔄 **Declared anew while it runs.** `Endpoint::set_relays` replaces the declared relays — home, dial and `measure` together — with no new endpoint (spec 013, FR-017). The list is checked as a configuration's is, against the backend's Web PKI check, and against the relays other endpoints of the key hold; one refusal refuses it whole, naming the relay and why, and the relays in use stay as they were. Taken, each relay no longer declared is left as an announced one is (below): out of iroh's map, named in the record no more, refused at its next handshake; the new ones go into the map, iroh measures them at once and takes its home among them, and the node signs its record anew. No connection to a peer closes. iroh's map has two writers then — this and the announced relays' task —, so each brings the map to the candidates as they are when it holds the map's lock.

🔗 A URL is read strictly: `https`, a host — a DNS name, an IPv4 address or a bracketed IPv6 address —, a port or none, at most 256 bytes, no user, path, query or fragment. Its canonical form leaves the port out when it is 443. A relay names exactly one check: its key, or `webpki = true`. A URL twice, or two checks, is refused, naming the list.

## 🔑 Checked by its key

🪪 A relay declared by its key proves it in TLS. Its certificate's public key must be exactly that Ed25519 key, and the handshake's signature must verify under it; nothing else of the certificate is read — not its names, its issuer or its dates (constitution, Principle III; `crates/cygnus-core/src/tls/relay.rs`). The operator makes the certificate with any tool:

```sh
sh scripts/chain.sh cert relay relay.example   # relay.key.pem → relay.crt.pem, self-signed
```

🌐 A relay declared under the Web PKI is checked as iroh checks any stock relay. A certificate from a host where no relay is known is refused: a node goes through no relay it was not told of, whatever a peer's record names. Every refusal is published as `Event::RelayRefused`, with `relay::Error::Certificate` naming the host and why; iroh tries again in its own time.

## 🏠 One home relay

🧭 The home candidates are the declared ones, then the announced ones in the order of their keys, at most 4. They fill iroh's relay map, and iroh keeps the node at the nearest of them; when it is lost, iroh moves to another at its next report of the network, every 20 to 26 seconds (spec 013, FR-002, US4). Each move is told as `Event::Home`, and the node signs its record anew, naming the relay it is now at (`cy-relays`): by its key, or by its URL for one under the Web PKI ([lookup.md](lookup.md)). `Endpoint::home` says where the node is now.

> 🔭 One home relay at a time is iroh's way. cygnus's own implementation, when iroh leaves, will let an application hold several at once if it chooses to (constitution, Principle XV).

## 📏 How far each relay is

📶 `Endpoint::reports()` is a subscription to iroh's report of the network, as cygnus shows it (spec 013, FR-018): for each home candidate, in the node's order, a `relay::Reached` with the round trip over UDP on IPv4 and on IPv6 — iroh's QUIC address discovery — and over HTTPS, each `None` when that probe got no answer. `reached()`, `udp()` and `latency()` — the least of the three — read it; a candidate no probe reached is reported unreached, and one reached over HTTPS alone sits behind a network that refuses UDP. The first `next()` gives the latest report, or waits for the first, which iroh makes as the endpoint binds and finishes within 5 seconds; then each new one, every 20 to 26 seconds and at once when the relays change. The subscription ends when the endpoint closes. No relay is probed but the home candidates.

📐 **A node that only measures.** `measure = true` under `[relays]` (or `Relays::measure`) binds a node that names no relay in its record, so that no member looks for it at one, and reports its candidates as above (spec 013, FR-019). It is how a node measures itself for a few seconds before the application decides whether it should stand for its group. Declared anew with `measure = false`, it is found at its relays with no new endpoint.

> ⚠️ **What iroh as released does.** iroh takes as its home the relay its report prefers, on every report, and no setting keeps it from that: a node that only measures is still connected at the nearest candidate, and that relay sees its key come and go, as it sees any member at home there. `Endpoint::home` says so. The maintainer accepted it while cygnus runs on stock iroh (spec 013, AD-02); cygnus's own implementation probes without taking a home. The probes themselves are anonymous — a relay answers them for anyone —, so a relay that answers only its network's members is `cygnus-relay`'s to build.

> 🧪 The report reads iroh's `unstable-net-report` feature, outside iroh's semantic versioning: cygnus-core holds iroh to `>=1.7.0, <1.8.0`, and shows iroh's types to no one.

## 📣 Announced relays

📡 A network can announce its own relays. A member whose chain grants it the role `relay` says in its record the URL it serves at (`cy-serves`), and proves there the key that signed that record. Another node takes it as a relay when its record is taken and a rule of the direction `relay` allows it ([access.md](access.md)): it is judged by the node's policy as `Purpose::Relay`, on the path `Path::Record`. A taken relay is a dial relay and a home candidate, listed by `Endpoint::relays` as one that applies the network's rules. `Event::Relay` tells what became of each: `Announced::Taken`; `Refused` with a typed error when the rules do not allow it (`relay::Error::Judged`), its member's chain does not grant it the role (`NotRelay`), or another endpoint of this key holds it (`Shared`); `Left` with why, after it was taken.

🧩 Its record comes in through the members' table like any member's, so the table's own rule — the direction `control` — must admit it too: a chain that grants it both `member` and `relay`, or a rule that names it.

🚪 It is left the moment its record leaves the table or the policy revokes it: unlisted, out of iroh's map, named in the node's record no more — signed anew at once —, and refused at its next handshake.

> ⚠️ **What iroh as released keeps.** When the relay left was the node's home and no other candidate remains, iroh gives it up as its home at once, but keeps its connection to it open until a minute has passed with nothing sent through it: its API cannot close one relay connection. A peer that still holds the node's older record can reach it through that relay until then (research R3 of refactor 025, R10 of feature 022). The maintainer accepted it while cygnus runs on stock iroh (spec 013, AD-01); cygnus's own implementation can close that connection.

## 🤝 The relay of an introduction

🚪 A member that takes introductions lists relays for them, at most 4, and declares no home relay of its own. While it holds an introduction, the relay of that introduction is its one home candidate, checked as its list says, and its record names it; when it holds none, it leaves it, as a relay no longer declared is left. The registration covers it as every relay: one another endpoint of the member's key holds is refused. The whole flow is in [introductions.md](introductions.md).

## 📞 Dialing by key

🎯 A dial by key alone reads the peer's record: its locators, and the relays it names. It goes through the ones that are also this node's dial relays, at once beside the locators, and iroh punches the direct path while the first packets go through the relay (spec 013, FR-003). When the record names relays and none is in common, a dial that cannot go — at once when the record names no locator, or when no locator answered within the opening time — fails with `relay::Error::Unreachable`, naming the relays on both sides.

## 🛣️ Routes

🗺️ `Connection::route` says how a connection goes now: `Route::Direct` with the peer's address, or `Route::Relay` with the relay, its key, and whether it applies the network's rules. `Event::Path` publishes it at the opening and at each change. The policy's own view of the path, `admission::Path`, is told of every move as before ([transport.md](transport.md)).

## 🔒 What else holds

- 👥 **One key, one relay, one process.** Two endpoints of one key in one process never hold the same relay: the second is refused, naming the relay and the key (spec 013, FR-012). A relay serves one connection per key.
- 🙊 **No captive-portal check.** iroh's report of the network would ask a relay's host, over plain HTTP on port 80, whether a captive portal intercepts it. cygnus turns that off: it is a service the configuration never named, readable on the wire. The latency probes stay, over HTTPS to the relay's own URL (research R9 of feature 022).
- 🧪 **Proven against iroh's own relay.** The tests run iroh's relay server as released, on loopback, with self-signed certificates over throwaway keys, and peers of the default profile meet through it ([`transport/relayed.rs`](../crates/cygnus-core/src/transport/relayed.rs)). They run it again in simulated networks, behind home NATs and a corporate firewall ([transport.md](transport.md)): two members dialing by key alone meet through their relay at once — the dial in about 0.4 s, the first message at the peer within one round trip through the relay, both measured — and move to the direct path on the same connection, `Event::Path` telling both routes; a member whose network refuses UDP stays on the relay, inside its TLS over TCP ([`tests/simulated.rs`](../crates/cygnus-core/tests/simulated.rs)).
