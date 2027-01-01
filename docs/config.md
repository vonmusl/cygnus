# Config

**The configuration cygnus is handed: typed structures with recommended defaults, and their TOML form.**

---

## 💡 About

🧩 cygnus reads no configuration on its own (spec 005). `Options` are the endpoint's — listen address, application protocol and versions, limits, windows, the opening and idle times, the router's port mapping — off by default, since it tells the router the node is there ([transport.md](transport.md)) —, the network the endpoint asks to be admitted to — by default the root its chain ends at —, whether it serves the members' protocol — off by default — and under what name, and how a peer dialed by its key alone is found — the members' records, read by default, and the peers the node names, none by default, each with 1 to 16 locators, at most 4 096 ([lookup.md](lookup.md), [transport.md](transport.md)) —, the relays it uses — none by default, and replaced while it runs by `Endpoint::set_relays` — and the relay server it runs, if any ([relays.md](relays.md)), and whether it speaks the introduction protocol — off by default —, under what name, and, for a member that takes introductions, the relays it may go to for them, the wait and how many it holds at once ([introductions.md](introductions.md)), each with a recommended default; no default contacts another host. `Config` adds what has none: the identity's key and chain; the default admission policy, the revocations and the access rules for that network ([access.md](access.md)), which admit no one until a rule allows; and the whitelist, for an application that plugs the lists in ([membership.md](membership.md)), empty unless given. Only the key and the chain are required. A configuration is validated whole before any of it is used.

📝 With the `toml` feature, `Config::from_toml` reads the same structures from text the application hands it, opening no file: the identity key as PEM, the chain as its text armour ([chain.md](chain.md)) — left out for a node whose own key is an authority —, the network, the roots, the authorities and the blacklist's keys as hexadecimal text, the blacklist's links as their identifiers, the rules in the words of spec 003's tables ([access.md](access.md)); a chain it cannot read is refused with the chain's own reason, a rule with the rule's. An unknown key, a value of the wrong type or malformed text is refused, naming where. The full form, every section with its keys, heads `crates/cygnus-core/src/config/toml.rs`.

🔐 No cryptography is configured: the key exchanges, the suites and the generator are the application's backend's, handed to the endpoint when it is bound, in its order and with no default from cygnus ([backend.md](backend.md); spec 005, FR-003). A text that still names `[endpoint.crypto]` or `[endpoint] group` is refused, naming where.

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

[relays]
measure = false                      # true: the node only measures its home relays, and its record names none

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

🤝 The introductions in TOML — off by default ([introductions.md](introductions.md)):

```toml
[introductions]
speaks = false                       # true: the node speaks the introduction protocol
alpn = "cygnus-introduce"            # never the application protocol's name, nor the members'
wait = "30s"                         # an introduction's answer, then its dial: 1s to 5m
held = 16                            # introductions a member holds at once: 1 to 64

[[introductions.relays]]             # where the node may go for an introduction: at most 4
url = "https://relay.example"
key = "<64 hexadecimal digits>"      # or webpki = true
```

A node that lists relays for introductions speaks the protocol, declares no home relay of its own and does not only measure.

A relay names exactly one of `key` and `webpki = true`. A URL is `https` with a host and an optional port, at most 256 bytes, no user, path, query or fragment; a URL twice in one list, or one URL under two checks, is refused at its path.
