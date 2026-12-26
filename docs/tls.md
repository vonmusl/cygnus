# TLS

**What every connection speaks: the key exchanges and cipher suites of the application's backend, in its order; Ed25519 to prove who is who; the backend's generator.**

---

## 💡 About

🔒 `crates/cygnus-core/src/tls/` builds the rustls provider the transport takes, and builds it from the application's cryptographic backend alone ([backend.md](backend.md); spec 004, FR-002, FR-018, FR-032 to FR-034, FR-037, FR-040). cygnus brings no key exchange, no cipher and no default of its own: an endpoint offers the backend's key exchanges and suites, each in the backend's order, and TLS 1.3 agrees the first both ends support, its signed transcript keeping anyone in between from steering it lower.

⚖️ The dialing end's order decides, as rustls's server and iroh as released do: cygnus builds on both unchanged, so `cygnus-core` can be built on from crates.io. An accepting end still agrees nothing its own backend leaves out (spec 004, AD-05).

🧷 QUIC protects its Initial packets with `TLS_AES_128_GCM_SHA256`, as RFC 9001 fixes, and iroh takes that cipher from the same list, so every backend gives it — one without it is refused when the endpoint is bound. Whether a session may agree it too, when two ends share no other suite, is the backend's choice, not cygnus's.

🔌 `adapt.rs` makes each piece of the backend the TLS library's, so that no type of the TLS library reaches an application:
- a key exchange becomes a TLS group: the dialing end starts it, the accepting end answers the dialing end's share at once — a key encapsulation answers with its ciphertext;
- a suite becomes a TLS 1.3 suite: its transcript hash and HKDF are the key schedule's, and one keyed AEAD seals QUIC's packets — the nonce the IV with the packet number, and the path on a multipath connection, folded in —, TLS's records over TCP to a relay — the nonce the IV with the record's sequence number, the record's header the associated data — and the transport's address-validation tokens; the header mask is applied as RFC 9001 §5.4.1 says;
- the generator gives every random value TLS draws;
- the Web PKI's signature checks become TLS's signature algorithms.

A key is expanded once, when TLS sets it; a key the backend refuses gives TLS one that refuses every packet and record, so nothing goes out unprotected. The tests check every adapter against RFC 9001's Initial vectors and against rustls's own suites over AWS-LC, an implementation they share no code with.

🌍 The transport's servers — relays and their address discovery — are offered the same lists: iroh takes one provider for peers and servers (FR-034). A relay's certificate is checked by its pinned key, with the identity's Ed25519, or under the Web PKI: the roots the transport embeds, the signatures checked by the backend's own algorithms alone (`tls::web_pki`, handed to iroh through its certificate-verifier hook; FR-040). A backend that gives no Web PKI check checks no relay so: an endpoint whose configuration declares one is refused when it is bound. A stock iroh relay builds on ring: it agrees what it shares with the backend — X25519 and ChaCha20-Poly1305, if the backend gives them. That TLS carries only what two peers have already encrypted end to end, or questions that are public anyway.

🪪 Whatever the backend, the handshake proves raw Ed25519 keys (RFC 7250), checked by the identity's Ed25519 alone — `cygnus-core`'s own, never the backend's: no certificate travels in it, and that part is never pluggable. Which authority trusts the proven key is settled right after, by the chains each end sends ([transport.md](transport.md)). An end's `Credentials` are its identity key and its chain, whose leaf must be that key. The provider loads no signing key: the transport signs with the node's key through its own resolver.

🎲 The handshake's random values come from the backend's generator, and so does whatever its key exchanges draw ([random.md](random.md)).

♾️ TLS takes a provider's random source, groups and suites as `'static`: each object of a backend is made the TLS library's once, recognized by its own pointer, and kept for the life of the process — never one per endpoint or connection —, so every endpoint runs on its own backend's objects alone, and two endpoints of one process on two backends side by side (FR-041).
