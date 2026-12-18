# Config

**The configuration cygnus is handed: typed structures with recommended defaults, and their TOML form.**

---

## 💡 About

🧩 cygnus reads no configuration on its own (spec 005). `Options` are the endpoint's — listen address, application protocol and versions, what TLS offers, to peers and the transport's servers alike ([tls.md](tls.md)), the sntrup761 hybrid's group number, limits, windows, the opening and idle times, the router's port mapping — off by default, since it tells the router the node is there ([transport.md](transport.md)) —, the network the endpoint asks to be admitted to — by default the root its chain ends at —, whether it serves the members' protocol — off by default — and under what name, and how a peer dialed by its key alone is found — the members' records, read by default, and the peers the node names, none by default, each with 1 to 16 locators, at most 4 096 ([lookup.md](lookup.md), [transport.md](transport.md)) —, the relays it uses — none by default — and the relay server it runs, if any ([relays.md](relays.md)), each with a recommended default; no default contacts another host. `Config` adds what has none: the identity's key and chain; the default admission policy, the revocations and the access rules for that network ([access.md](access.md)), which admit no one until a rule allows; and the whitelist, for an application that plugs the lists in ([membership.md](membership.md)), empty unless given. Only the key and the chain are required. A configuration is validated whole before any of it is used.

📝 With the `toml` feature, `Config::from_toml` reads the same structures from text the application hands it, opening no file: the identity key as PEM, the chain as its text armour ([chain.md](chain.md)) — left out for a node whose own key is an authority —, the network, the roots, the authorities and the blacklist's keys as hexadecimal text, the blacklist's links as their identifiers, the rules in the words of spec 003's tables ([access.md](access.md)); a chain it cannot read is refused with the chain's own reason, a rule with the rule's. An unknown key, a value of the wrong type or malformed text is refused, naming where. The full form, every section with its keys, heads `crates/cygnus-core/src/config/toml.rs`.

🔐 The cryptographic profile in TOML — each list in its order of preference, each left out taking its default:

```toml
[endpoint.crypto]                     # to peers, and to relays, their address discovery, DNS over HTTPS
key-exchanges = ["x25519-mlkem768", "x25519"]
cipher-suites = ["chacha20-poly1305", "aes-256-gcm", "aes-128-gcm"]
```

The words: `x25519-mlkem768`, `secp256r1-mlkem768`, `mlkem768`, `mlkem1024`, `x25519`, `secp256r1`, `secp384r1`, `sntrup761-x25519` (under `[endpoint] group`); `chacha20-poly1305`, `aes-256-gcm`, `aes-128-gcm`. A list that is empty, names a number twice, or holds a word cygnus does not offer is refused at its path, and so are cipher suites without `aes-128-gcm`, which QUIC's Initial packets take ([tls.md](tls.md)). An application's own key exchange or suite goes in the structures: `KeyExchange::Custom(Arc::new(…))`.

👥 The members' protocol and the ways of being found in TOML:

```toml
[endpoint]
members = true                       # serve the members' protocol; off by default
members-alpn = "cygnus-members"      # never the application protocol's name

[found]
records = true                       # a dial by key alone reads the members' table

[[found.peers]]
key = "<64 hexadecimal digits>"
locators = ["192.0.2.7:7523", "[2001:db8::7]:7523"]
```

🛰️ The relays in TOML — none by default, so none is used ([relays.md](relays.md)):

```toml
[endpoint]
serves = "https://relay.example"     # the relay server this node runs, which its record announces

[[relays.home]]                      # where the node waits to be reached: at most 4
url = "https://relay.example:443"
key = "<64 hexadecimal digits>"      # the key the relay proves in TLS

[[relays.home]]
url = "https://stock.example"
webpki = true                        # a relay checked under the Web PKI, as any stock iroh relay

[[relays.dial]]                      # where it may go to reach a peer: at most 16; the home relays when left out
url = "https://relay.example:443"
key = "<64 hexadecimal digits>"
```

A relay names exactly one of `key` and `webpki = true`. A URL is `https` with a host and an optional port, at most 256 bytes, no user, path, query or fragment; a URL twice in one list, or one URL under two checks, is refused at its path.
