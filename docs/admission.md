# Admission

**Whom an endpoint admits is a policy the application plugs in; cygnus checks the proof and the chain, the policy decides the trust.**

---

## 💡 About

🧩 `crates/cygnus-core/src/admission/` is the interface between the transport's mechanisms and the application's judgement (spec 004, FR-028 to FR-030). Right after the handshake, the transport has proved the peer's key, read its chain, checked that every link verifies under the key above it and that the leaf is the proven key ([chain.md](chain.md)). It builds a `Candidate` of the key, the chain and what the connection is for — the application's protocol at a version, or a link of the lookup ([lookup.md](lookup.md)) — and hands it to the endpoint's policy, any implementation of the `Admission` trait.

⚖️ A policy admits the candidate into a `GroupName` or refuses it with a `Refused`: a code from 0 to 65 535, which the other end reads in how its connection closed, and a reason, which stays in this end's error. When it admits, it returns a `Hold` and keeps the `OnVerdict` it was given: for as long as the hold lives — the connection's lifetime —, it may revoke the peer, which closes the connection as revoked, or move it to another group, which the application is told. When the connection ends the hold is dropped, and the policy stops following it.

🥞 **Stack.** `Stack` combines policies in order: every layer must admit, the first refusal ends the judgement and lets go of what the earlier layers held, the first layer's group names the peer, any layer may revoke it later, and only the first layer may move it. An empty stack admits no one — the endpoint fails closed when no policy is given (constitution, Principle II).

🪝 **Judge.** `Judge` turns a function from a candidate to a group or a refusal into a policy that judges once and never revokes. A stack of the lists and a judge adds an application's own condition after the lists.

📋 **The default.** The whitelist and the blacklist ([membership.md](membership.md)) are cygnus's default policy: they refuse with code 1 a chain that fits no group and with code 2 a path that holds a blocked key, and revoke or regroup open connections whenever the lists change. `cygnus-vpn` uses them by default; any application may plug in another scheme over the chains instead — cygnus-core is a meta-protocol here, not a closed program (constitution, Principle I).

🔢 **Codes on the wire.** A policy's code `c` closes the connection with `2^32 + 0x1_0000 + c`, above every code an application closes with and past the endpoint's own: a leaf that is not the proven key (`2^32 + 3`), a garbled admission or a chain whose links do not verify (`+ 5`), a late one (`+ 6`), a revocation (`+ 7`).

> 🚧 **Specified, not built yet.** Spec 004 now asks for the network a peer asks to be admitted to — named by its root key inside the admission message, never in the protocol name — and the side, dialing or accepting, in the candidate (FR-004, FR-009, FR-028); the default policy becomes the revocations and the access rules of spec 003. This document describes the code as it stands.
