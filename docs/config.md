# Config

**The configuration cygnus is handed: typed structures with recommended defaults, and their TOML form.**

---

## 💡 About

🧩 cygnus reads no configuration on its own (spec 005). `Options` are the endpoint's — listen address, application protocol and versions, what TLS offers, to peers and the transport's servers alike ([tls.md](tls.md)), the sntrup761 hybrid's group number, limits, windows, the opening and idle times, the router's port mapping — off by default, since it tells the router the node is there ([transport.md](transport.md)) —, and the prefix octet addresses are named under, each with a recommended default; no default contacts another host; `Config` adds what has none: the identity's key and chain, and the whitelist. A configuration is validated whole before any of it is used.

📝 With the `toml` feature, `Config::from_toml` reads the same structures from text the application hands it, opening no file: the identity key as PEM, the chain as its text armour ([chain.md](chain.md)) — left out for a node whose own key is an authority —, the authorities and the blacklist's keys as hexadecimal text; a chain it cannot read is refused with the chain's own reason. An unknown key, a value of the wrong type or malformed text is refused, naming where. The full form, every section with its keys, heads `crates/cygnus-core/src/config/toml.rs`.

🔐 The cryptographic profile in TOML — each list in its order of preference, each left out taking its default:

```toml
[endpoint.crypto]                     # to peers, and to relays, their address discovery, DNS over HTTPS
key-exchanges = ["x25519-mlkem768", "x25519"]
cipher-suites = ["chacha20-poly1305", "aes-256-gcm", "aes-128-gcm"]
```

The words: `x25519-mlkem768`, `secp256r1-mlkem768`, `mlkem768`, `mlkem1024`, `x25519`, `secp256r1`, `secp384r1`, `sntrup761-x25519` (under `[endpoint] group`); `chacha20-poly1305`, `aes-256-gcm`, `aes-128-gcm`. A list that is empty, names a number twice, or holds a word cygnus does not offer is refused at its path, and so are cipher suites without `aes-128-gcm`, which QUIC's Initial packets take ([tls.md](tls.md)). An application's own key exchange or suite goes in the structures: `KeyExchange::Custom(Arc::new(…))`.

> 🚧 **Specified, not built yet.** Spec 005 now asks for the network, the ways of being found — its members' records and the peers it names —, the relays, the access rules and whether the endpoint serves the members' protocol in the structures; and for the revocations and the rules as the default policy, and only the key and the chain required (FR-001, FR-003). This document describes the structures as they stand.
