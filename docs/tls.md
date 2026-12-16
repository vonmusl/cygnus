# TLS

**What every connection speaks: the key exchanges and cipher suites an endpoint ranks, X25519MLKEM768 and ChaCha20-Poly1305 first, on AWS-LC; Ed25519 to prove who is who; the application's generator.**

---

## 💡 About

🔒 `crates/cygnus-core/src/tls/` builds the rustls providers the transport takes, on AWS-LC through aws-lc-rs (spec 004, FR-002, FR-018, FR-031 to FR-034). A `Profile` names the key exchanges and the cipher suites an endpoint offers, each in its order of preference; TLS 1.3 agrees the first both ends support, and its signed transcript keeps anyone in between from steering it lower. The default (`Profile::peers`):

| | First | Then |
|---|---|---|
| Key exchange | X25519MLKEM768 — ML-KEM-768 and X25519 together, the session secret depending on both | X25519, for a peer that has no post-quantum group |
| Cipher suite | ChaCha20-Poly1305 | AES-256-GCM, then AES-128-GCM |

Between two nodes of the default that is always X25519MLKEM768 and ChaCha20-Poly1305, whichever end dials. AES-128-GCM is last for one reason: QUIC protects its Initial packets with it, as RFC 9001 fixes, and iroh takes that cipher from the same list, so every list must hold it — a list without it is refused when the configuration is validated. Two peers that share no other suite agree it (spec 004, AD-05).

⚖️ The dialing end's order decides, as rustls's server and iroh as released do: cygnus builds on both unchanged, so `cygnus-core` can be built on from crates.io. An accepting end still agrees nothing its own lists leave out. A dialing node sends shares for X25519MLKEM768 and X25519 in one ClientHello, so a peer with ML-KEM agrees it at once and one without agrees X25519, with no retry either way.

🧰 Every list is the application's to change, in the structures or in TOML ([config.md](config.md)). `KeyExchange` holds every TLS 1.3 group the backend implements — X25519MLKEM768, SecP256r1MLKEM768, MLKEM768, MLKEM1024, X25519, secp256r1, secp384r1 —, cygnus's own sntrup761 + X25519 hybrid (`kx.rs`, under a configurable private-use number, `0xFE31` by default), and `Custom`; `CipherSuite` holds ChaCha20-Poly1305, AES-256-GCM, AES-128-GCM and `Custom`.

🔌 An application can plug in its own (`custom.rs`), with any code and any generator it trusts, through two traits that speak cygnus's types alone. `CustomKeyExchange` names its group number, starts with a public share and completes with the peer's into a secret; a key encapsulation answers the dialer's share at once (`respond`). `CustomCipherSuite` names its suite number and the hash of its key schedule, seals and opens a QUIC packet in place under a key, a 12-byte nonce and the header, with a 16-byte tag, and gives the 5-byte header mask from a key and a 16-byte sample. cygnus builds the nonces from the IV and the packet number, and applies the mask, as RFC 9001 says; the tests check that a suite and a key exchange written by hand this way agree on the wire with the built-in ones.

🌍 The transport's servers — relays, their address discovery, DNS over HTTPS — are offered the same lists: iroh takes one provider for peers and servers (FR-034). Their certificates are checked under the Web PKI's embedded roots with every signature scheme the backend implements (`web_pki_provider`, handed to iroh through its certificate-verifier hook), where a peer's proof is Ed25519 alone. Stock iroh relays build on ring, with no ML-KEM: they agree X25519, and ChaCha20-Poly1305. That TLS carries only what two peers have already encrypted end to end, or questions that are public anyway.

🪪 Whatever the profile, the handshake proves raw Ed25519 keys (RFC 7250), checked by Ed25519 alone: no certificate travels in it, and that part is never pluggable. Which authority trusts the proven key is settled right after, by the chains each end sends ([transport.md](transport.md)). An end's `Credentials` are its identity key and its chain, whose leaf must be that key.

🎲 The handshake's random values come from the application's generator, and so do cygnus's sntrup761 hybrid's keys. The backend's groups draw their key shares from AWS-LC's own generator (spec 004, AD-07); an application's own key exchange draws from whatever it chooses.

♾️ TLS takes a provider's random source, groups and suites as `'static`; those that depend on the instance — its generator, its group number, an application's own — are made once each and kept for the life of the process.
