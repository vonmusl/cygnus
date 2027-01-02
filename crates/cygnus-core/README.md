# cygnus-core

**Peer-to-peer connections between Ed25519 keys: admitted by chains you sign, carried by iroh, on cryptography you choose and build.**

🧱 `cygnus-core` is the library under [cygnus](https://github.com/vonmusl/cygnus). It proves a peer's key, admits it by a chain of keys up to your network's root under whatever policy you plug in, and carries bytes and packets between peers under one end-to-end cipher. A key is all it knows a machine by: 32 bytes, nothing derived. It stores nothing, issues nothing, and trusts nothing it cannot verify. A VPN is one application on it, and [`cygnus-vpn`](https://github.com/vonmusl/cygnus/tree/master/crates/cygnus-vpn) is the first I'm building. Yours can be the next.

## 🧭 What's inside

| Module | What it does |
|---|---|
| [`identity`](https://github.com/vonmusl/cygnus/blob/master/docs/identity.md) | A node's Ed25519 key, carried as its 32 bytes |
| [`chain`](https://github.com/vonmusl/cygnus/blob/master/docs/chain.md) | Chains of signed links (COSE) up to a network's root: roles, groups, bounded delegation, no expiry |
| [`admission`](https://github.com/vonmusl/cygnus/blob/master/docs/admission.md), [`access`](https://github.com/vonmusl/cygnus/blob/master/docs/access.md), [`lists`](https://github.com/vonmusl/cygnus/blob/master/docs/membership.md) | Admission as a pluggable policy. The default is allow-only rules after the revocations, which always win: the application's own, and the lists its network signs |
| [`backend`](https://github.com/vonmusl/cygnus/blob/master/docs/backend.md) | The interfaces of your cryptographic backend: key exchanges, cipher suites, Web PKI checks, the generator. `cygnus-core` implements none but the identity's Ed25519, and ships no default |
| [`tls`](https://github.com/vonmusl/cygnus/blob/master/docs/tls.md), [`transport`](https://github.com/vonmusl/cygnus/blob/master/docs/transport.md) | iroh's QUIC with mutual TLS 1.3 over raw public keys, on your backend, in its order |
| `record`, [`members`](https://github.com/vonmusl/cygnus/blob/master/docs/lookup.md), [`order`](https://github.com/vonmusl/cygnus/blob/master/docs/order.md) | Every member's signed record in a table, held in memory or in a store you plug in, judged before it is kept: a dial by key alone reads it |
| [`relay`](https://github.com/vonmusl/cygnus/blob/master/docs/relays.md) | A peer's side of relays: the ones you declare, each checked by its key or under the Web PKI, and the ones your network announces. iroh's relay protocol is unchanged, so a stock iroh relay serves too |
| [`introduce`](https://github.com/vonmusl/cygnus/blob/master/docs/introductions.md) | Introductions: a member no relay serves, reached from another network on demand — an introducer that belongs to both tells it whom to expect and at which relay, and carries nothing of the connection |
| [`config`](https://github.com/vonmusl/cygnus/blob/master/docs/config.md), [`random`](https://github.com/vonmusl/cygnus/blob/master/docs/random.md) | The configuration, as structures or as TOML, and the interface of the generator every random byte comes from — your backend's |

## 🔐 Your cryptography

Bind an endpoint with a backend: a `&'static` value of your own type implementing `backend::Backend`. It gives the key exchanges and suites TLS 1.3 offers, in your order, `TLS_AES_128_GCM_SHA256` among the suites for QUIC's first packets, the signature checks a relay is held to under the Web PKI, and the generator. No AWS-LC, no ring, nothing of the kind is compiled unless your backend brings it; a backend that lacks a piece is refused when the endpoint is bound, saying what. Or take one: [`cygnus-aws-lc`](https://github.com/vonmusl/cygnus/tree/master/crates/cygnus-aws-lc) is a backend on AWS-LC with the key exchanges and suites cygnus recommends — `AwsLc::recommended()` —, or the ones you list from those. [`cygnus-sntrup761`](https://github.com/vonmusl/cygnus/tree/master/crates/cygnus-sntrup761) gives sntrup761 + X25519 as a key exchange for a backend of yours.

## 🛰️ Nothing unwritten

An endpoint contacts nothing its configuration doesn't name: no router port mapping, no local-network broadcast, no relay, no public table, no telemetry, until you turn it on. n0's public relays are never a default, and never needed: your network runs its own.

## 🧊 A wire that stays

The bytes `cygnus-core` writes are the stable profile `cygnus-stable-v1`, which every later release accepts: the protocol's name and version, the admission, the close codes, a stream's framing, and the links, lists and records it signs. A change comes as a new version beside them, never in their place. Their vectors ship in this package, under `vectors/stable-v1/`, so that you can pin them in your own tests ([wire.md](https://github.com/vonmusl/cygnus/blob/master/docs/wire.md)).

## 🎛️ Features

| Feature | Default | What it adds |
|---|---|---|
| `toml` | on | Reading the configuration structures from TOML text |
| `portmapper` | on | Asking the local router to map the endpoint's port; it still asks only when the configuration turns it on |

## 🚧 Status

🌱 Young, and honest about it: 0.6, Rust 1.97 or later, and the interface will still move. It is tested end to end in containers with no route out: on loopback, against iroh's own relay server as released, and in simulated networks of NAT routers and firewalls.

⚠️ Not every implementation `cygnus-core` uses has had a public security audit: iroh and its QUIC stack among them, and the little cryptography iroh as released brings of its own. Each is an *Accepted Deviation* in the [specification](https://github.com/vonmusl/cygnus/tree/master/specs) that uses it, with its safeguard and its way out.

## ⚖️ License

📄 Free software, under the **Mozilla Public License 2.0**, whose text, `LICENSE`, ships with the crate. A change to one of `cygnus-core`'s files stays under it; a program that uses it — open or closed, linked any way — keeps its own license, and only has to tell its users where this source is. Copyright © 2026 vonmusl.
