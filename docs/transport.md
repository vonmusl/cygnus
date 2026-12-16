# Transport

**One endpoint on one UDP port, dialing peers by their key on iroh's protocol, admitting them right after the handshake.**

---

## 💡 About

🛰️ `crates/cygnus-core/src/transport/` wraps iroh, which nothing else in cygnus names (constitution, Principle IX). An `Endpoint` binds one UDP port — on every IPv6 and IPv4 address of the host when its address is unspecified —, proves the identity's key with cygnus's TLS profile ([tls.md](tls.md)), and dials a peer by its public key at the IP addresses and ports the dial gives. No relay is used, and no server of the transport's operator (spec 004).

🚪 **Opening.** The handshake proves both keys; the dialing end gets exactly the key it dialed or no connection; the version is the newest both speak, carried in the ALPN as `name/version`. Then, before the dial or the accept returns, each end sends its chain as one admission message on the first stream and checks the other's: every link must verify and the leaf must be the proven key; then the admission policy the application gave judges it — the lists by default ([admission.md](admission.md), [membership.md](membership.md)). A refused peer's connection is closed with the refusal's code, above every code an application uses, and the application never sees it. An admitted peer is given with its chain, its key, its group, and its address and subnet under the endpoint's prefix ([identity.md](identity.md)).

📦 **Carrying.** Streams open with a one-byte tag and carry whole messages, each after its length, under a ceiling; datagrams carry packets whole or not at all, under the path's current maximum. Every connection is bounded: streams, the bytes of datagrams held, the idle time, the opening deadline; the endpoint caps its connections, refusing the one over the cap before its handshake.

💓 **Keep-alive.** The transport hears from every connection and each of its paths every 5 s — iroh's heartbeat, which its multipath needs —, so a connection ends as silent only when its peer is gone.

🔁 **No resumption.** Every handshake an endpoint dials is full: it keeps no ticket (`max_tls_tickets(0)`), so it resumes nothing and sends no early data. iroh's accepting end still hands each peer two single-use tickets, and offers no setting against it (spec 004, AD-05); no node of cygnus keeps them, and the application sees a connection only after its handshake is complete and its peer admitted. No address-validation token is issued either, by the server configuration every accepted connection takes.

🤫 **Nothing unwritten.** The endpoint contacts nothing its configuration does not name (spec 004, FR-025, FR-035, FR-036). The transport is built from iroh's empty preset: no lookup, no relay, no server of its operator. So a peer is dialed only at the locators the dial gives, however the application found them — the local network included —, and a dial with none fails at once with `Error::NoLocator`, naming the key, before it takes a place of the ceiling or sends anything. The endpoint publishes its addresses in no table, and announces nothing on the local network and listens there for nothing. The one exception is the router's port mapping: with the `portmapper` feature and the option both on — the option is off by default —, the endpoint asks the local router to map its port, which tells the router the node is there.

🧪 **How silence is proved.** `crates/cygnus-core/tests/silence.rs` binds an endpoint with only its credentials and the defaults, in the test container's namespace, and reads the kernel's counters of packets sent before and after 30 s: IPv4 and IPv6 packets, multicast and broadcast, UDP datagrams, ICMP messages, TCP opens. 30 s covers the start and one turn of the transport's periodic report, which runs every 20 to 26 s. The test first gives the namespace a default route over loopback, so a packet to any host is sent and counted. Without a route, the attempt would count only as a failed route lookup — and so would a harmless one: at start the transport's interface probe connects a UDP socket to a private address, without writing to it, to learn which local address the kernel would pick. Last, one datagram to a documentation address of each family must move the counters, so a run blind to a send cannot pass.

📣 **Events.** The endpoint publishes a connection opened, a connection ended and how, a peer regrouped, a dial refused over the cap, and a peer refused at its handshake or admission.

> 🚧 **Specified, not built yet.** Spec 004 also asks that admission name the network a peer asks for, and the side (FR-004, FR-009, FR-028; [admission.md](admission.md)); a dial will take the locators the members' table holds as well as the dial's own (spec 007, FR-010); and relays come from spec 013, the network owner's own. This document describes the code as it stands: no relay, and the dial's locators the only ones.
