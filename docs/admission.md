# Admission

**Whom an endpoint admits is a policy the application plugs in; cygnus checks the proof and the chain, the policy decides the trust.**

---

## 💡 About

🧩 `crates/cygnus-core/src/admission/` is the interface between the transport's mechanisms and the application's judgement (spec 004, FR-028 to FR-030). Right after the handshake, the transport has proved the peer's key, read its chain, checked that every link verifies under the key above it and that the leaf is the proven key ([chain.md](chain.md)). It builds a `Candidate` and hands it to the endpoint's policy, any implementation of the `Admission` trait. A candidate holds the proven key, the chain, the network the peer asks to be admitted to — its root's key, from the admission message ([transport.md](transport.md)) —, what the connection is for — the application's protocol at a version, or the members' protocol —, this end's side, dialing or accepting, and the path the connection takes: direct at an outer address, through a relay, or one cygnus cannot place. A member's record is judged as a candidate too, for the members' protocol, on `Path::Record`: it has no connection, so no rule asks it for a path ([lookup.md](lookup.md)). So is a member whose record announces a relay it serves, for `Purpose::Relay`, before the node goes through it: the hold it gets lives as long as the relay is taken, and a revocation leaves the relay ([relays.md](relays.md)).

⚖️ A policy admits the candidate into a `GroupName` — a text of 1 to 64 bytes — or into none, or refuses it with a `Refused`: a code from 0 to 65 535, which the other end reads in how its connection closed, and a reason, which stays in this end's error. When it admits, it returns a `Hold` and keeps the `OnVerdict` it was given: for as long as the hold lives — the connection's lifetime —, it may revoke the peer, which closes the connection as revoked, or move it to another group or out of every group, which the application is told. A hold made with `Hold::following` is told, too, every move of the connection's path, as the transport sees it (the `Follow` trait; spec 003, FR-011). When the connection ends the hold is dropped, and the policy stops following it.

🥞 **Stack.** `Stack` combines policies in order: every layer must admit, the first refusal ends the judgement and lets go of what the earlier layers held, the first layer's group names the peer, any layer may revoke it later, and only the first layer may move it. An empty stack admits no one — the endpoint fails closed when no policy is given (constitution, Principle II).

🪝 **Judge.** `Judge` turns a function from a candidate to a group or a refusal into a policy that judges once and never revokes. A stack of the lists and a judge adds an application's own condition after the lists.

📋 **The default.** The revocations and the access rules ([access.md](access.md)) are cygnus's default policy: they refuse with code 2 a chain that holds a revoked key or link and with code 1 a peer that asks for another network or that no rule allows, and revoke open connections whenever the rules, the revocations or a path change. The whitelist and the blacklist ([membership.md](membership.md)) stay as a policy cygnus offers. Any application may plug in another scheme over the chains instead — cygnus-core is a meta-protocol here, not a closed program (constitution, Principle I).

🔢 **Codes on the wire.** A policy's code `c` closes the connection with `2^32 + 0x1_0000 + c`, above every code an application closes with and past the endpoint's own: a leaf that is not the proven key (`2^32 + 3`), a garbled admission or a chain whose links do not verify (`+ 5`), a late one (`+ 6`), a revocation (`+ 7`).
