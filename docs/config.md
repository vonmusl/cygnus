# Config

**The configuration cygnus is handed: typed structures with recommended defaults, and their TOML form.**

---

## 💡 About

🧩 cygnus reads no configuration on its own (spec 005). `Options` are the endpoint's — listen address, application protocol and versions, what TLS offers between peers and toward the transport's servers ([tls.md](tls.md)), the sntrup761 hybrid's group number, limits, windows, the opening and idle times, the public table, the port mapping, the prefix octet addresses are named under, and the lookup among nodes — on, with no peer named, 32 links and a 5 s deadline ([lookup.md](lookup.md)) —, each with a recommended default; `Config` adds what has none: the identity's key and chain, and the whitelist. A configuration is validated whole before any of it is used.

📝 With the `toml` feature, `Config::from_toml` reads the same structures from text the application hands it, opening no file: the identity key as PEM, the chain's links, the authorities and the blacklist's keys as hexadecimal text. An unknown key, a value of the wrong type or malformed text is refused, naming where. The full form is in `specs/004-transport/features/001-transfer-layer/contracts/config.md`.

🔐 The cryptographic profiles in TOML — each list in its order of preference, each left out taking its default:

```toml
[endpoint.crypto]                     # between peers
key-exchanges = ["x25519-mlkem768", "x25519"]
cipher-suites = ["chacha20-poly1305", "aes-256-gcm"]

[endpoint.crypto.servers]             # toward relays, their address discovery, DNS over HTTPS
key-exchanges = ["x25519-mlkem768", "x25519", "secp256r1", "secp384r1"]
cipher-suites = ["chacha20-poly1305", "aes-256-gcm"]
```

The words: `x25519-mlkem768`, `secp256r1-mlkem768`, `mlkem768`, `mlkem1024`, `x25519`, `secp256r1`, `secp384r1`, `sntrup761-x25519` (under `[endpoint] group`); `chacha20-poly1305`, `aes-256-gcm`, `aes-128-gcm`. A list that is empty, names a number twice, or holds a word cygnus does not offer is refused at its path. An application's own key exchange or suite goes in the structures: `KeyExchange::Custom(Arc::new(…))`.

> 🚧 **Specified, not built yet.** Spec 005 now asks for the network, the ways of being found — its members' records, the peers it names, the local network; no public table —, the relays, the access rules and whether the endpoint serves the members' protocol in the structures, the lookup links' peers and cap leaving for `cygnus-vpn`'s overlay (spec 014, FR-027); for everything that contacts another host off by default, the revocations and the rules as the default policy, and only the key and the chain required; and for the chain as its text armour (FR-001, FR-003, FR-004). This document describes the structures as they stand.
