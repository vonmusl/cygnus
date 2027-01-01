# Introductions

**How a member no relay serves is reached from outside its network: on demand, through an introducer, and never through it.**

---

## 💡 About

🤝 Some members never wait at a relay: their owner keeps them on a local network, reachable only there. Sometimes one of them must still be reached from outside, by a node of another network, for as long as one connection lasts. An **introducer** makes that possible: a node that is a member of both networks, on two endpoints of one key, the **outer** in the asker's network and the **inner** in the member's. It tells the member whom to expect and at which relay, the member goes there, and the asker dials it there. The introducer carries nothing of the connection: the relay forwards its packets end to end encrypted, as it forwards every connection's, and the transport opens a direct path when it can (spec 013, US7, FR-020 to FR-025).

🧭 **Where it lives.** `crates/cygnus-core/src/introduce/` holds the protocol's messages: how they are written and read, strictly, with nothing else (pure, `core` and `alloc`). `transport/introductions.rs` speaks them: the member's introductions, the task that moves it to and from the relay, the introducer, and the asker. The endpoint joins them to the rest ([transport.md](transport.md)).

🎯 **Who starts.** Always the asker, and only when it needs to. Nothing is announced beforehand: a member that takes introductions is at no relay until one is asked of it, and leaves once it is over.

---

## 🔀 The flow

1. **The asker reaches the introducer** on the introduction protocol, at its outer endpoint: directly, or through a relay of the asker's own network, as any dial goes. Each end's policy judges the other in the direction `introduce` ([access.md](access.md)).
2. **It asks which members the introducer may introduce.** The answer is the keys of the inner endpoint's members' table, the introducer's own left out, in ascending order, at most 4 096.
3. **It asks for an introduction** to one of them, at a relay it declares itself. A relay it does not declare is refused before anything is asked (`Error::NotDeclared`).
4. **The introducer dials the member** on its inner endpoint, directly on their shared network, and tells it to expect the asker's key at that relay.
5. **The member checks, then goes.** The relay must be one of its own list for introductions, checked as the list says (a pinned key, or the Web PKI). It must be the relay its held introductions are already at, when it holds some. It must hold fewer than its ceiling. It then goes home at that relay, the only one it is at, and its record names it. Once the transport shows it at home there, it answers *there*.
6. **The introducer answers the asker** with the inner network's root.
7. **The asker dials the member at the relay** as a member of that network (`Dial::network`; spec 004, FR-052). The connection starts through the relay, and the transport opens a direct path beside it when it can.

📏 Measured on the Pi, on loopback against iroh's own relay server: from the ask to the open connection, about 1.3 s (SC-008 asks under 5 s).

---

## 🛡️ What the member guards

🚪 **Only the introduced come through.** On a member that takes introductions, a connection that comes through a relay, or from a peer whose chain does not end at the member's network's root, is admitted only when its key is introduced and that introduction holds. Any other is refused before the policy reads it and closed with the code *not introduced*, 2^32 + 8 (FR-023). A member of its own network that reaches it directly on the local network is judged by its policy as before. This holds whether the member is at a relay or not, because iroh as released keeps a relay's connection a minute after leaving it (spec 013, AD-01).

🏷️ **The policy is told.** A candidate admitted under an introduction carries its introducer (`Candidate::introduced`), so a policy of the application's own can judge by it (spec 003, FR-020). The default policy judges it by the rules of `in`, as any peer.

⏳ **An introduction holds until** every connection it let in has ended; or no connection came within the wait (30 s by default) after the member answered *there*; or the member's policy revokes the introducer. Then, holding none, the member leaves the relay, as a relay no longer declared is left: out of iroh's map, named by its record no more. On the Pi the member left 51 ms after the connection ended, and 1.03 s after answering when no dial came within a wait of 1 s.

✂️ **An introduction never outlives its introducer.** When the member takes an introduction, its policy holds the introducer, judged in the direction `introduce`. If the policy later revokes it, every introduction that introducer made ends, and every connection they let in is closed with *not introduced* (research R6 of feature 042). A normal end of the introducer's own connection ends nothing: that connection ends as soon as the member has answered.

🧱 **Limits** (the table *Limits* of spec 013): an introducer makes at most 16 introductions at once; a member holds at most 16 (1 to 64), all at one relay; it lists at most 4 relays for them; the wait is 1 s to 5 min; a list holds at most 4 096 keys.

---

## 📨 The protocol

🏷️ Its ALPN is its configured name followed by `/1`: `cygnus-introduce/1` by default. Each request is a two-way stream the asking end opens with the tag `0`, carrying one message each way, framed as a stream's messages are (its length in 4 bytes, big-endian, then its bytes). The messages are in [wire.md](wire.md) and spec 013's table *The introduction protocol*, with their vectors in `introduce.hex`. An end that does not serve a request answers *refused* with the reason 1, and a message that is none of the protocol's gets the reason 7.

| Reason | Byte |
|---|---|
| not served here | 1 |
| no such member | 2 |
| the member did not answer within the wait | 3 |
| a relay the member does not list | 4 |
| at the ceiling | 5 |
| the member is at another relay | 6 |
| garbled or unexpected | 7 |
| the relay is held by another endpoint of the member's key | 8 |
| the relay not reached within the wait | 9 |

---

## 🧰 Using it

```rust
// The member: its configuration lists the relays it may go to.
options.introductions = Introductions { speaks: true, relays: vec![relay], ..Introductions::default() };

// The introducer: two endpoints of one key, both speaking the protocol.
let introducer = outer.introduce(Arc::clone(&inner))?;   // answers until dropped

// The asker: the relay is one it declares.
let introducing = asker.dial_introducer(introducer_key, &locators).await?;
let members = introducing.members().await?;
let introduction = introducing.introduce(members[0], &relay_url).await?;
let connection = asker.dial_introduced(&introduction, Dial::default()).await?;
```

📝 In TOML ([config.md](config.md)):

```toml
[introductions]
speaks = true
wait = "30s"
held = 16

[[introductions.relays]]             # at most 4; none: the node takes no introduction
url = "https://relay.example"
key = "<64 hexadecimal digits>"
```

A member that lists relays for introductions declares no home relay of its own and does not only measure: the relay of its introductions is its one home while it holds one.

---

## 🌱 Where the idea comes from

🔎 SIP's push notifications (RFC 8599) hold a request and wake its target through a channel the target already keeps, then forward only once the target registers: here the channel is the local network and the registration is the member at home at the relay. libp2p's Circuit Relay v2 and DCUtR start a connection on a relay and upgrade it to a direct path; here iroh does both within one connection, and the relay is kept as its backup path, not left once direct. Syncthing's introducer shares the devices it knows, and removes them when it stops listing them; here only a revocation ends an introduction. Nebula's lighthouse, asked for a host, also tells that host to punch toward the asker, and it checks nothing about the asker; here the introducer answers only an asker its policy admits, and the member checks the introducer again (research R8 of feature 042).
