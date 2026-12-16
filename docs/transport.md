# Transport

**One endpoint on one UDP port, dialing peers by their key on iroh's protocol, admitting them right after the handshake.**

---

## 💡 About

🛰️ `crates/cygnus-core/src/transport/` wraps iroh, which nothing else in cygnus names (constitution, Principle IX). An `Endpoint` binds one UDP port — on every IPv6 and IPv4 address of the host when its address is unspecified —, proves the identity's key with cygnus's TLS profile ([tls.md](tls.md)), and dials a peer by its public key at the IP addresses and ports given, or at those the public table finds. No relay is used, and no server of the transport's operator (spec 004).

🚪 **Opening.** The handshake proves both keys; the dialing end gets exactly the key it dialed or no connection; the version is the newest both speak, carried in the ALPN as `name/version`. Then, before the dial or the accept returns, each end sends its chain as one admission message on the first stream and checks the other's: every link must verify and the leaf must be the proven key; then the admission policy the application gave judges it — the lists by default ([admission.md](admission.md), [membership.md](membership.md)). A refused peer's connection is closed with the refusal's code, above every code an application uses, and the application never sees it. An admitted peer is given with its chain, its key, its group, and its address and subnet under the endpoint's prefix ([identity.md](identity.md)).

📦 **Carrying.** Streams open with a one-byte tag and carry whole messages, each after its length, under a ceiling; datagrams carry packets whole or not at all, under the path's current maximum. Every connection is bounded: streams, the bytes of datagrams held, the idle time, the opening deadline; the endpoint caps its connections, refusing the one over the cap before its handshake.

💓 **Keep-alive.** The transport hears from every connection and each of its paths every 5 s — iroh's heartbeat, which its multipath needs —, so a connection ends as silent only when its peer is gone.

🔁 **No resumption.** Every handshake an endpoint dials is full: it keeps no ticket (`max_tls_tickets(0)`), so it resumes nothing and sends no early data. iroh's accepting end still hands each peer two single-use tickets, and offers no setting against it (spec 004, AD-05); no node of cygnus keeps them, and the application sees a connection only after its handshake is complete and its peer admitted. No address-validation token is issued either, by the server configuration every accepted connection takes.

🗺️ **Found with no server.** With the `table` feature and the option on, the endpoint publishes its IP addresses and ports in the Mainline distributed table, under a record its key signs, and looks there for a peer dialed with none; it enters the table by its customary nodes, or those the configuration names. With the `portmapper` feature and the option on, it asks the local router to map its port.

🔗 **Links of the lookup.** With the `lookup` feature and the option on, the endpoint also speaks `cygnus-lookup/1`, and routes each accepted connection by the protocol its handshake agreed: the application's go to `accept`, the lookup's links — admitted the same way, counted against the same ceiling, messages of at most 4 KiB — go to the lookup's node, and appear in no event of the endpoint. A task per configured peer keeps it linked. The lookup is also one of the transport's lookups, so a dial by key alone finds a node through the links as well as the table ([lookup.md](lookup.md)). The endpoint counts the peers of the application's connections, which a lookup answers from first.

📣 **Events.** The endpoint publishes a connection opened, a connection ended and how, a peer regrouped, a dial refused over the cap, and a peer refused at its handshake or admission.

> 🚧 **Specified, not built yet.** Spec 004 now asks that an endpoint contact nothing its configuration does not name: no public table at all — a node publishes nowhere outside its network, and a key with no locator anywhere fails at once —, the port mapping off by default, and discovery on the local network only when turned on (FR-025, FR-027, FR-035, FR-036); relays come from spec 013, and they are the network owner's own. This document describes the code as it stands: the Mainline table and the port mapping on by default, and no relay.
