# cygnus

[![Crates.io](https://img.shields.io/crates/v/cygnus-core.svg)](https://crates.io/crates/cygnus-core)
[![Docs.rs](https://docs.rs/cygnus-core/badge.svg)](https://docs.rs/cygnus-core)
[![dependency status](https://deps.rs/repo/github/vonmusl/cygnus/status.svg)](https://deps.rs/repo/github/vonmusl/cygnus)

<img width="220" height="220" src="logo/cygnus.svg" alt="The cygnus logo: the Swan's cross, in sky blue, bridging Vega and Altair inside the Summer Triangle, in light red, on a night sky with the Milky Way">

**Every computer you own, one address away — from anywhere, with nobody in the middle.**

## 📚 Contents

- [💡 About](#-about)
- [🧠 The philosophy](#-the-philosophy)
- [🎯 Why cygnus exists](#-why-cygnus-exists)
- [🧬 From philosophy to code](#-from-philosophy-to-code)
- [🦢 The name](#-the-name)
- [🧭 How it works](#-how-it-works)
- [📦 Crates](#-crates)
- [🔐 Cryptography](#-cryptography)
- [🚧 Status](#-status)
- [🛠️ Development](#️-development)
- [⚖️ License](#️-license)

---

## 💡 About

🌐 cygnus is a peer-to-peer VPN for private networks. Every machine gets an IPv6 address that nobody hands out — it comes from the machine's own key — and reaches the others of its network wherever they happen to be: behind a home router, on a phone network, across an ocean. The connection goes straight from one end to the other, encrypted end to end, and only after both ends have proved who they are. No account. No subscription. No company in the path.

🔐 Access control sits at the centre, coordination at the edges. Each network has an owner, who holds its root key and writes who may reach whom; nothing gets in that a rule doesn't name, and there is no coordination server to ask, to rent or to lose. Where two machines can't reach each other directly, they go through the owner's own relays — never someone else's. Post-quantum by default, too.

🔑 You don't ask a server for permission to reach your own computer. You dial its key, and you're there.

🧱 Under the VPN sits `cygnus-core`, a library that stands on its own: it proves a peer's key, admits it by a chain of keys under whatever policy you plug in, carries bytes and packets, and finds a member of its network by its key. A key is all it knows a machine by — 32 bytes, nothing derived —, and the IPv6 address is the VPN's business alone. It stores nothing, issues nothing, and trusts nothing it cannot verify. It's meant as the foundation of efficient distributed systems of any kind — peer-to-peer data exchange, VPNs, complex IoT meshes —, on anything from a server to a microcontroller. The VPN is just the first thing I'm building with it — yours can be the next.

---

## 🧠 The philosophy

🧠 Everything in cygnus starts here. These are the eight beliefs it is built on, and every goal, every rule, every specification and every line of code in this repository has to answer to them. The [constitution](.specify/memory/constitution.md) states them as tenets T1 to T8.

🏠 **T1 · Your computers are yours to reach.** I believe anyone should be able to reach any computer they own, from anywhere, directly. Yggdrasil believes it too, and it is a big part of why cygnus exists. Somewhere along the way we were taught the opposite: that to open a file on your own computer from your own phone, it has to take a detour through someone else's.

🪙 **T2 · No trusted third party.** Satoshi Nakamoto's paper opened with a simple, radical promise: payments "sent directly from one party to another without going through a financial institution". Peer to peer, with no trusted third party, because the third party was the problem. I want the same for the oldest thing computers do — talking to each other. Nothing you don't control should stand between two of your machines, and what proves who a machine is should be mathematics, never somebody else's database.

⛰️ **T3 · The network belongs to its owner.** Call it digital sovereignty: whoever holds a network's root key decides who joins it and who leaves it, and keeps their secrets and their data on their own ground. It's the idea behind [hyground](https://github.com/vonmusl/hyground-core), an earlier project of mine: a cloud in reverse — a computer on the ground beside you rather than one floating out of reach — and the high ground you take back by hosting your own life.

🐃 **T4 · Free as in freedom.** GNU taught a generation that software should be free as in free speech, not as in free beer: you can run it, study it, change it and share it, and nobody gets to take that back. cygnus is free software in exactly that sense, and the license keeps it so: under the Mozilla Public License 2.0, a change to cygnus's own files stays free, while whatever you build on it — open or closed, a server or a firmware image — keeps the terms you choose. And you are free to leave: there is no account to close, because there never was one.

🌳 **T5 · No center, no hierarchy.** Yggdrasil asked a question the internet stopped asking a long time ago: why should routing need a center at all? Today's networks are hierarchical, configured by hand, and lean on central authorities to scale. Yggdrasil's answer is a global mesh with no built-in point of centralisation, where every node mints its own identity instead of waiting for an authority to assign it an address, where a failed link heals around itself, and which aims at nothing less than the scale of the internet. It is one of the boldest ideas in networking. No registry, no gatekeeper but the network's own owner, no central point to fail, leak or be switched off, no server to ask — that's the spirit cygnus is built in. What cygnus doesn't take is the one global mesh: Yggdrasil already serves the open, public network, and few of us need one. cygnus's networks are many and private, each its owner's, sized to them, every member minting its own identity all the same.

🔢 **T6 · Every machine its own address.** I think IPv6 is how the internet was always meant to work: an address space so vast that every machine can have its own, forever, and talk to any other end to end. NAT was a patch for running out of IPv4 addresses, and it broke that promise — it's why your computer at home can't simply be reached, and why whole products exist only to tunnel around it. Yggdrasil showed what happens when you take IPv6 seriously: give every node a stable address that comes from its own key, and ordinary applications work across the mesh unmodified.

🪶 **T7 · Direct and simple.** The shortest path between two computers is a straight line. Simple things should stay simple: a small core that does its few things well, and every choice that is yours to make — whom to trust, how to build on it — left to you.

🛡️ **T8 · Secure without compromise, and honest.** Every connection proven and encrypted with the strongest means available, no weak fallbacks. End-to-end encryption makes what passes uninspectable — nobody in between can read it —, and cryptographic identity makes every end unforgeable — nobody can pose as you or your machine. Together they are the strongest guard your digital sovereignty has. Beyond that, as little as possible about you leaks to anyone, and whatever isn't protected is said out loud. I'd rather tell you than pretend.

---

## 🎯 Why cygnus exists

🎯 From those beliefs come cygnus's goals: what it sets out to do, and why it's worth building at all. Each one names the beliefs that call for it; the constitution states them as goals G1 to G7.

🔗 **G1 · Every machine, one address away.** A stable IPv6 address from each machine's own key, through which a machine reaches any other its network allows, wherever both are. That's the VPN's layer, `cygnus-vpn`'s alone: underneath, `cygnus-core` names every machine by its key. *Because of T1, T5, T6.*

⚡ **G2 · Straight to the other end.** Connections go directly between two machines, encrypted end to end, with no server needed; where a relay is needed, it carries ciphertext and nothing else. This is where cygnus takes another road from Yggdrasil: Yggdrasil carries packets through the mesh itself, multi-hop by design, which lets it reach places the internet doesn't; cygnus's overlay only *finds* a machine, then gets out of the way, and your packets take the straight line, over QUIC, direct first. Same addresses, same freedom, a shorter road. *Because of T1, T2, T7, T8.*

📜 **G3 · Networks their owners run.** Machines get in by a chain of keys to the owner's root, judged by a policy the owner chooses — by default, rules that allow only what they name —, and can be thrown out at any moment — no password to guess, nothing to brute-force. The relays are the owner's too. *Because of T2, T3, T8.*

🔍 **G4 · Found with no server to ask.** Any member of a network is found from its key — and, in the VPN, from its address alone — by what its members tell each other, signed, with no server to ask — up to the size its owner runs, every bound written down. *Because of T1, T5, T6.*

🧱 **G5 · A foundation, not a product.** `cygnus-core` is the building block for efficient distributed systems of every kind, at every level of computing — peer-to-peer data exchange, VPNs, complex meshes of IoT devices —, from a server down to a microcontroller: a library of mechanisms with pluggable policies, a meta-protocol, free software, for anyone to build what they need on. It is one of three building blocks, beside the overlay [egregora](https://github.com/vonmusl/egregora) and the store [merkv](https://github.com/vonmusl/merkv), each usable on its own; the VPN is one composition of the three, and your application can be another. *Because of T4, T7.*

🖥️ **G6 · The middleman retired.** Take remote desktop: to reach a computer you most likely own — the one under your desk — tools like TeamViewer start every session at their own servers, relay it through them whenever a direct path fails, and keep the whole thing under their license and their terms. A middleman for a conversation between two of your machines, and you pay for the privilege. Or take storage: Google and Apple rent you back your own photos and your own calendar — a monthly fee for a slice of their disks, a year of which costs about what a disk of the same size would — while your private life sits on their computers, under their rules, because we've been told that's the only way to have it everywhere. It isn't. A disk at home, one address away from your phone over a direct and encrypted connection, is faster, cheaper, and yours. None of this needs new technology: public keys, QUIC, hole punching and a spare machine at home have been around for years; they were just never put in order for *you*. Once every machine you own is one address away, half of what we call "the cloud" stops looking like a necessity and starts looking like a joke — a computer you rent, when you already have one. This is not a crusade against anyone. It's a different way to network, one that hands the advantage to the side of the table that usually doesn't have it, and I think a better one. *Because of T1, T2, T3.*

🛡️ **G7 · Secure and private by default.** The strongest cryptography, the least metadata, every limit written down; every connection mutually authenticated, nothing contacted that the configuration doesn't name, every network its owner's with no central point to fail, leak or be switched off. That's worth having anywhere — a home lab, an office, a team spread over three continents, a tactical network in the field. *Because of T8.*

---

## 🧬 From philosophy to code

🧬 cygnus is built from the top down, and every layer answers to the one above it. The philosophy is the root; the goals follow from it; the principles of the [constitution](.specify/memory/constitution.md) follow from both, each one naming the tenets and goals it serves and saying why — a principle that serves none has no place. The specifications under `specs/` follow from the principles, and the code follows from the specifications: every requirement names the code that meets it and the test that proves it.

| Layer | Where it lives | Answers to |
|---|---|---|
| Philosophy | this README, and the constitution's tenets T1–T8 | — |
| Goals | the constitution's goals G1–G7 | the tenets each one names |
| Principles | the constitution's principles I–XVI, and its hard rules | the tenets and goals each one names, with its reasoning |
| Specifications | `specs/`, one domain each | the principles |
| Code | `crates/`, `scripts/`, `tests/` | the specifications, requirement by requirement |

🔁 It works in reverse, too. Code no specification asks for comes out. A specification the principles don't allow gets changed. A principle whose reasoning no longer holds goes. And when a belief changes, everything below it is reviewed in the same breath — the constitution's map shows exactly what each tenet carries.

---

## 🦢 The name

🌌 On the seventh night of the seventh month, East Asia tells of two lovers kept apart by a river of stars. Orihime the weaver — Zhīnǚ in China, the star Vega — and Hikoboshi the cowherd — Niúláng, the star Altair — stand on the two banks of the Milky Way. Once a year, at Tanabata in Japan and Qixi in China, the magpies of the world fly up, lay their wings side by side across the river, and the two cross to meet.

🌉 That bridge has a place in the sky. In the river between Vega and Altair lies the Swan, **Cygnus**, its wings spread across the Milky Way. Deneb, its brightest star, marks the magpies' bridge, and Chinese astronomers named nine of its stars 天津, the Celestial Ford: the crossing over the Heavenly River. The East saw a flock of birds making a bridge; the West saw one bird. The name is the constellation, not the star, because the bridge is not one magpie but all of them.

🪽 That is what cygnus is. Two of your machines stand on two banks — of the internet, of NATs and firewalls, of distance — and cygnus is the bridge between them: many nodes and paths, each lending its wings, making a crossing for the two it is meant for and for nobody else. The meeting on the bridge is theirs alone.

🎶 The Swan has a Greek story too. Orpheus crossed into the underworld and came back with his song. His lyre — the one Hermes made from a tortoise shell, Hermes who walks between the worlds and who, in the old relief and in Rilke's poem, leads Eurydice — is the constellation Lyra, and Vega is its brightest star. Plato tells that Orpheus' soul chose to come back as a swan, and in the sky the Swan flies beside the lyre.

🎨 The logo draws that crossing where the sky has it. The Swan's cross stands in the middle — Deneb, its tail, at the top; Albireo, its head, at the bottom; its wings spread across — inside the Summer Triangle. Deneb is one corner of the triangle; the other two are Vega and Altair, the two banks, and the Swan between them is what lets them meet. Every star is where it is in the sky: its catalogue position, turned as a west-facing September evening shows it. The Swan is drawn in sky blue (`#8ac4f2`) and the triangle in light red (`#f4a0a6`), always in two colours apart from the black-and-white form; the stars may be left out, the lines never.

| File | What it is for |
|---|---|
| `logo/cygnus.svg` | The logo: the Swan and the triangle on a night sky, with the Milky Way running between Vega and Altair |
| `logo/cygnus-transparent.svg` | The lines and the stars in their colours, on no background: for a dark page |
| `logo/cygnus-black-and-white.svg` | Black lines and stars on white, with no shadow and no effect: for print and for a light page |

🐾 cygnus was called lynx until December 2026. The plans of the features closed before then, under `specs/*/features/`, keep the old name, as they were written.

---

## 🧭 How it works

🪪 **Your key is your name — and, in the VPN, your address.** A machine's identity is an Ed25519 key, and to `cygnus-core` those 32 bytes are all a machine is: it dials, admits, judges and finds machines by their keys, and by nothing else. The VPN then gives each key names that carry its own leading bits, derived exactly the way Yggdrasil derives its addresses: a 120-bit identifier, an IPv6 address — the Unique Local prefix `fd00::/8` by default, or any octet you choose —, a /64 subnet for whatever lives behind it, and a UUID. No registry hands addresses out, and nobody takes yours without your key: faking one means making a key that matches it in 113 bits or more, and every connection checks the address against the key the handshake proved, and every packet's source against its sender.

📜 **You decide who's in.** Each network has a root key, made by you with any tool you like — cygnus never makes keys or signs anything for you. A machine presents a chain of links up to your root, each a small signed statement in standard COSE form: this key, holding these roles and groups, allowed to grant this much below it. Links don't expire: when a machine is lost or a key leaks, you revoke it, and every member drops it at once. Only a key you made an issuer can sign members, and nothing it grants goes beyond what it holds — so a member can't mint members, by construction. cygnus checks every link, then hands the machine to *your* admission policy.

🚦 **Nothing gets in unless you say so.** The default policy is a handful of rules that only allow: `allow in from` your root, `allow out to` it, `allow control from` it — and with no rule, nothing connects. Revocation comes first and always wins: a revocation list your network's list key signs throws out a machine, or a whole branch, while it's connected. Rules speak of identities, never of an address taken on trust. And inside the tunnel, the VPN keeps a firewall the way Nebula does, by who sent each packet: open port 22 to `group:admins`, and only the machines whose chains grant `admins` reach it — everything else, until a rule says otherwise, stays out. Want a different scheme? Plug it in: `cygnus-core` is a meta-protocol, and the VPN is just one way to compose it.

🛰️ **Direct first, and nothing unwritten.** Machines talk to each other directly over UDP. cygnus contacts nothing your configuration doesn't name — no router port mapping, no local-network broadcast, no relay, no telemetry — until you turn it on. And there's no public table to turn on: your machines tell where they are to your network, and to no one else. Where no direct path opens, traffic goes through *your* relays: any member with a public address can run `cygnus-relay`, and its rules say whom it serves. It is iroh's own relay underneath, with cygnus's access control, egregora and merkv on top, so nothing changes on the wire: any cygnus node can still use a stock iroh relay as a hop, if your configuration names one. The first packet goes through the relay at once while the direct path is punched beside it; a relay carries ciphertext and nothing else. n0's public relays are never a default, and never needed.

🔍 **A key finds its machine.** Each member signs a small record about itself — where it is, which relays it's found at, its chain — and the members replicate the records among themselves, until every member holds every record of its network. Finding a machine from its key — and, in the VPN, from its address, since no address can hold a whole key — is then a read of a local table: no round trip, no server, no tree to climb. The table keeps its records in memory by default, or in whatever store you plug in; either way `cygnus-core` judges what goes in, and judges again what a store held when the node starts. `cygnus-core` judges every record and never depends on how it travels; `cygnus-vpn` carries them with [merkv](https://github.com/vonmusl/merkv) over [egregora](https://github.com/vonmusl/egregora), cygnus's siblings, on connections cygnus admitted. Records and revocations travel that way, and nothing else does. Your traffic never takes the scenic route.

> 🚧 The chains, the rules, the revocation lists, the members' records, a peer's side of the relays and introductions are built: a machine is dialed by its key alone at the addresses and the relays its record names, a machine kept on its local network is reached from outside on demand through a member of both networks that carries nothing of it, and the tests run iroh's own relay server, as released, to prove it. `cygnus-relay` and the VPN itself are specified and being built. `mise run spec-status` lists exactly what's left.

🧪 **Built on iroh, inspired by Yggdrasil.** iroh did the hard part — dialing by key, punching through NATs, keeping the fastest path alive — and every cygnus connection is an iroh connection. Yggdrasil proved that an address can carry a key, and showed what a network with no center looks like. cygnus adds what neither has on its own: networks that belong to whoever holds their root, with access control by chains and rules and no coordination server anywhere.

---

## 📦 Crates

| Crate | What it is |
|---|---|
| `cygnus-core` | The library: a node's key, chains of keys, admission as a pluggable policy with revocations and access rules as its default, the transport on iroh, the members' records in a table the application may plug in, and a peer's use of relays — what a peer does, and what peers and relays share |
| `cygnus-sntrup761` | sntrup761 and X25519 at once, a key exchange an application may put in its backend |
| `cygnus-aws-lc` | A backend on AWS-LC an application may take whole: the key exchanges and suites cygnus recommends, and nothing else |
| `cygnus-rustcrypto` | A backend in Rust alone, on RustCrypto, an application may take whole: the same picks, every secret from the application's own generator, no standard library needed |
| `cygnus-chain` | The maker of chains: key pairs from the application's backend, links and revocation lists, each checked by `cygnus-core` before it is given, byte for byte what `scripts/chain.sh` makes |
| `cygnus-releases` | The suite that runs this release against the ones published before it, on the wire; never published |
| `cygnus-relay` | The relay daemon the network's owner runs: iroh's stock relay, with `cygnus-core`, egregora and merkv above it, nothing changed on the wire; it speaks of keys alone, its owner configures it, and one relay serves `cygnus-vpn` and any other application on the three blocks; it carries between two members only what its rules allow, and only their cipher |
| `cygnus-vpn` | The VPN, built as the binary `cygnus`: the configuration files and the tools that check and explain them, the tunnel device, routing between addresses and peers, and the members' table replicated with merkv over egregora |

---

## 🔐 Cryptography

🥇 No TLS before 1.3, no RSA, and no cryptography of mine in your build. cygnus fixes the protocol — TLS 1.3 inside QUIC v1, Ed25519 as the one name a node has — and implements exactly one primitive: the identity's Ed25519, the same everywhere, down to a microcontroller. Every key exchange, every cipher, every hash of a key schedule and every random byte comes from a backend **you** write, choose and build, and hand to the endpoint. There's no default, and that's the point: an application that trusts AWS-LC builds AWS-LC; one that trusts other code builds that, and AWS-LC never touches its build. The one thing the protocol insists on, every backend gives: AES-128-GCM for QUIC's first packets, as RFC 9001 fixes. Whether two of your nodes may also agree it for a session is your backend's call, not mine.

🧪 My tests run on AWS-LC — X25519MLKEM768 first, ML-KEM-768 and X25519 together, so a recording of today's traffic stays useless to tomorrow's quantum computer and the X25519 half still holds if the lattice half ever falls; then ChaCha20-Poly1305. That's what I'd pick, and it's what I check every adapter against: RFC 9001's own vectors, and rustls's own AWS-LC suites, packet by packet and record by record.

🧱 Want exactly that, without writing it? `cygnus-aws-lc` is that backend, in a crate of its own: X25519MLKEM768 and X25519, ChaCha20-Poly1305, AES-256-GCM and AES-128-GCM, on AWS-LC — a FIPS 140-3 validated module whose ML-KEM is formally verified —, and nothing weaker. Take its profile by name, list your own from what it offers, or take its pieces into a backend of your own. It's still your choice and never a default: `cygnus-core` doesn't depend on it, and a contract keeps AWS-LC out of every other crate of mine.

🎲 Want every random byte of your program from your own generator, down to a microcontroller? `cygnus-rustcrypto` is the same picks in Rust alone, on RustCrypto — my choice for a program with no standard library —: every endpoint hands your generator to every key exchange, so X25519's keys and ML-KEM's seeds and encapsulations are drawn from it and nothing else, and the same bytes give the same shares. What iroh draws on its own goes through `getrandom`, and `getrandom` lets your program take that over: the crate's page shows the ten lines, and my suite proves a program that sets them connects with every one of those draws going through them.

🦢 Want sntrup761, the lattice OpenSSH pairs with X25519? `cygnus-sntrup761` is a key exchange you can drop into your backend, under the number you choose. It's the one construction this repository writes, and `cygnus-core` never depends on it.

🎛️ cygnus runs on iroh exactly as released, so you can build on it straight from crates.io. Relays get your backend too, checked by the key you pin, or under the Web PKI with your backend's own signature checks, so stock iroh relays just work: they carry nothing but what's already encrypted end to end.

> ⚠️ Not every implementation cygnus uses has had a public security audit — `cygnus-sntrup761` and its combiner, RustCrypto's ML-KEM, SHA-2 and HKDF in `cygnus-rustcrypto`, and iroh and its QUIC stack among them; iroh as released brings a little cryptography of its own — its token keys' generator, the AES-GCM of QUIC's Retry tags, BLAKE3 —, has no setting to stop an accepting end from handing out session tickets, and doesn't let it decide the order of what is agreed. Each one is written down, with its safeguard and its way out, in the *Accepted Deviations* of the specification that uses it. I'd rather tell you than pretend.

---

## 🚧 Status

🌱 cygnus is young, and honest about it. The library works and is tested end to end, in containers with no route out: identities, chains of keys with roles and bounded delegation, pluggable admission with allow-only rules and signed revocation lists as its default, cryptography that is entirely yours, the transport on iroh, which contacts nothing you didn't name — a test watches the kernel's counters to prove it —, the members' records: signed, judged before they are kept — in memory or in a store you plug in, with or without an endpoint —, dropped the moment a member is revoked, and read for a dial by key alone; and the relays, from a peer's side: the ones you declare, each checked by its key or under the Web PKI, and the ones your network announces, one home relay at a time, moved from when it's lost, swapped while the node runs, each one's distance reported, taken for an introduction only while one holds, met through iroh's own relay server in the tests — on loopback, and in simulated networks of NAT routers and firewalls built inside the container, where two members behind home NATs meet through their relay at once and move to the direct path, a network that refuses UDP stays on the relay, an idle connection holds its NAT bindings, and a connection that moves where its rules don't allow is cut. And the bytes it writes stay: they are the stable profile `cygnus-stable-v1`, which every later release accepts, with published vectors ([docs/wire.md](docs/wire.md)). The VPN's first piece is in too: the IPv6 names of a key, held to Yggdrasil's own vectors. What comes next is all written down in `specs/`: the relay daemon `cygnus-relay`, and the VPN itself — the `cygnus` command, its configuration files and the tunnel device. Don't run your life on it yet. Do keep an eye on it.

🔬 Where it's going: one day the whole stack — cygnus, its overlay egregora and its store merkv — runs on a microcontroller such as an ESP32, with not one feature and not one protection given up, and cygnus becomes its own, leaner implementation of iroh's protocol, still speaking to iroh's relays. iroh stays underneath until every core feature runs on it; meanwhile every line is written for that day: pure logic that needs no operating system, every size bounded, and abstractions that cost nothing at run time.

---

## 🛠️ Development

📐 cygnus is built one specification at a time, with [Spec Kit](https://github.com/github/spec-kit): nothing lands without a specification under `specs/` saying what it must do, and the constitution in `.specify/memory/constitution.md` keeps every decision honest. Slower to write, much faster to trust. `AGENTS.md` holds the day-to-day rules, for people and coding agents alike.

🧰 Everything builds and tests in a container (podman), from a pinned image:

```bash
mise run agent-setup -- <agent>   # Spec Kit's commands for your coding agent, untracked
mise run test                     # every contract, then the native suites
mise run lint                     # ShellCheck over every script
mise run clippy                   # Rust lints, warnings as errors
mise run spec-status              # what the specification still asks for
```

---

## ⚖️ License

📄 cygnus is free software, under the **Mozilla Public License 2.0**. A change to one of cygnus's own files stays under it, so what improves cygnus comes back to everyone. A program that uses cygnus — open or closed, linked statically or dynamically, on a server or in a microcontroller's firmware — keeps the license its author picks, and only has to tell its users where cygnus's source is. That suits Rust, where everything is linked statically. The terms are in `LICENSE`. Copyright © 2026 vonmusl.

🤝 A contribution to cygnus is made under the same license.
