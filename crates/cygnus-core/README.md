# cygnus-core

**Peer-to-peer connections between Ed25519 keys: admitted by chains you sign, carried by iroh, post-quantum by default.**

🧱 `cygnus-core` is the library under [cygnus](https://github.com/vonmusl/cygnus). It proves a peer's key, admits it by a chain of keys up to your network's root under whatever policy you plug in, and carries bytes and packets between peers under one end-to-end cipher. A key is all it knows a machine by: 32 bytes, nothing derived. It stores nothing, issues nothing, and trusts nothing it cannot verify. A VPN is one application on it, and [`cygnus-vpn`](https://github.com/vonmusl/cygnus/tree/master/crates/cygnus-vpn) is the first I'm building. Yours can be the next.

## 🧭 What's inside

| Module | What it does |
|---|---|
| [`identity`](https://github.com/vonmusl/cygnus/blob/master/docs/identity.md) | A node's Ed25519 key, carried as its 32 bytes |
| [`chain`](https://github.com/vonmusl/cygnus/blob/master/docs/chain.md) | Chains of signed links (COSE) up to a network's root: roles, groups, bounded delegation, no expiry |
| [`admission`](https://github.com/vonmusl/cygnus/blob/master/docs/admission.md), [`access`](https://github.com/vonmusl/cygnus/blob/master/docs/access.md), [`lists`](https://github.com/vonmusl/cygnus/blob/master/docs/membership.md) | Admission as a pluggable policy. The default is allow-only rules after the revocations, which always win: the application's own, and the lists its network signs |
| [`tls`](https://github.com/vonmusl/cygnus/blob/master/docs/tls.md), [`transport`](https://github.com/vonmusl/cygnus/blob/master/docs/transport.md) | iroh's QUIC with mutual TLS 1.3 over raw public keys: X25519MLKEM768 and ChaCha20-Poly1305 first, on AWS-LC, every list yours to rank |
| `record`, [`members`](https://github.com/vonmusl/cygnus/blob/master/docs/lookup.md), [`order`](https://github.com/vonmusl/cygnus/blob/master/docs/order.md) | Every member's signed record in a table, held in memory or in a store you plug in, judged before it is kept: a dial by key alone reads it |
| [`relay`](https://github.com/vonmusl/cygnus/blob/master/docs/relays.md) | A peer's side of relays: the ones you declare, each checked by its key or under the Web PKI, and the ones your network announces. iroh's relay protocol is unchanged, so a stock iroh relay serves too |
| [`config`](https://github.com/vonmusl/cygnus/blob/master/docs/config.md), [`random`](https://github.com/vonmusl/cygnus/blob/master/docs/random.md) | The configuration, as structures or as TOML, and the generator every random byte comes from |

## 🛰️ Nothing unwritten

An endpoint contacts nothing its configuration doesn't name: no router port mapping, no local-network broadcast, no relay, no public table, no telemetry, until you turn it on. n0's public relays are never a default, and never needed: your network runs its own.

## 🎛️ Features

| Feature | Default | What it adds |
|---|---|---|
| `os-random` | on | The operating system's generator, through `getrandom`, as the randomness interface |
| `toml` | on | Reading the configuration structures from TOML text |
| `portmapper` | on | Asking the local router to map the endpoint's port; it still asks only when the configuration turns it on |

## 🚧 Status

🌱 Young, and honest about it: 0.1, Rust 1.97 or later, and the interface will still move. It is tested end to end in containers with no route out: on loopback, against iroh's own relay server as released, and in simulated networks of NAT routers and firewalls.

⚠️ Not every implementation `cygnus-core` uses has had a public security audit: the sntrup761 option and its combiner, and iroh and its QUIC stack, among them. Each is an *Accepted Deviation* in the [specification](https://github.com/vonmusl/cygnus/tree/master/specs) that uses it, with its safeguard and its way out.

## ⚖️ License

📄 Free software, under the **MIT License** or the **Apache License, version 2.0**, at your option. Both texts, `LICENSE-MIT` and `LICENSE-APACHE`, ship with the crate. Copyright © 2026 vonmusl.

🤝 Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in `cygnus-core` by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
