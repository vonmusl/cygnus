# Wire

**The stable profile `cygnus-stable-v1`: the bytes cygnus writes, which every later release accepts, and their vectors.**

---

## 💡 About

🧊 An application can freeze its own messages with test vectors. It cannot freeze the bytes beneath them, because cygnus writes those: the protocol's name and version, the admission, the codes a connection ends with, a stream's framing, the links, records and lists it signs and reads. So cygnus freezes them itself. Together they are the **stable profile `cygnus-stable-v1`**, and every later release accepts it, cygnus's own client included (constitution, Principle IX; spec 004, FR-050). A device that was away for years still talks with a node built long after it.

🔁 The vectors prove the bytes; `crates/cygnus-releases` proves them on the wire. A node of this release and nodes of the two releases published before it — each taken from crates.io under a name of its own, at its exact version, on the backend published beside it — admit each other both ways, carry a message each way on a stream and a datagram each way, and tell each other their refusals; a revocation by the earlier node reaches this one as the peer's close with the code of a revocation. Each release adds the one before it.

📐 **A change comes beside, never in place.** A byte of the profile that must change comes as a new version next to it: a new version in the ALPN, a new kind of admission message, a new type of signed object, or a new profile. The old one keeps being accepted, and its vectors keep passing. That has happened once already, before the profile existed: links moved to the type `cygnus-link-v2`.

🧪 **Vectors.** The profile's bytes are published in [`crates/cygnus-core/vectors/stable-v1/`](../crates/cygnus-core/vectors/stable-v1/), which ships in `cygnus-core`'s package on crates.io. Every release checks every vector: `cygnus-core` reads each one, validates it and writes it back byte for byte, and `cygnus-chain` makes the signed ones again from the same seeds (spec 002, FR-019). A test goes over every vector of every file and refuses any it does not know, so a vector nobody checks cannot slip in (SC-013). No vector is ever edited to make a test pass.

📌 **Pinning them.** An application relies on a vector by copying it into its own tests: the promise is that the bytes under a name never change. An application that also speaks cygnus's bytes outside cygnus (its own client, a dissector) reads the layouts below.

---

## 📄 The files

🗂️ Each file is text. A line `= name` opens a vector, the lines after it are its bytes in hexadecimal (white space is ignored), and a line starting with `#` is a comment. One file per part:

| File | Vectors |
|---|---|
| `keys.hex` | `<name>-seed` and `<name>` for `root`, `issuer`, `member`, `lists`, `relay` and `revoked`: each key's 32-byte seed, 32 times one byte (`01` to `06`), and its Ed25519 public key |
| `links.hex` | `link-issuer`, `link-member`, `link-lists`: the three links; `chain-issuer`, `chain-member`, `chain-lists`: each key's chain to the root |
| `revocations.hex` | `list`: a revocation list |
| `records.hex` | `record`: a member's record |
| `transport.hex` | `alpn-cygnus-1`, `alpn-cygnus-65535`, `alpn-members-1`; `admission`; `verdict`; `close-normal`, `close-leaf-not-proven`, `close-garbled`, `close-late`, `close-revoked`, `close-too-long`, `close-policy-0`, `close-policy-65535`; `stream` |
| `introduce.hex` | `alpn-introduce-1`; `ask-members`, `members`, `members-none`, `introduce`, `introduced`, `expect`, `there`, `refused-1` to `refused-9`; `close-not-introduced` |

🔑 The keys are throwaway keys made from public seeds, so anyone can make every vector again. Ed25519 signs deterministically (RFC 8032 §5.1.6): the same seed and the same message give the same signature. They are never a network's keys.

---

## 🔌 A connection

🏷️ **The protocol's name and version** travel in the ALPN as `name/version`, with the version in decimal digits: `cygnus/1`. The dialing end offers every version it speaks, newest first, and the handshake agrees on the newest both speak, or fails before any byte of the application (spec 004, FR-007). The members' protocol speaks version 1 under its own name, `cygnus-members/1` by default. The profile has no ALPN of its own: the application's own name keeps choosing (AD-14).

🚪 **The admission** runs on the connection's first two-way stream, which the dialing end opens, so no application stream is ever the first. Each end writes one admission message, then reads the other's:

| Bytes | What |
|---|---|
| 1 | `0x01`: an admission message |
| 32 | the root key of the network it asks to be admitted to |
| 2 | the chain's length, big-endian: never more than 4 096 |
| the length | the chain |

Once it has admitted the other end, each end writes its **verdict**, the byte `0x02`, and ends its half of the stream. A refusing end writes no verdict: it closes the connection with a refusal's code.

🛑 **The close codes** are the application close codes of QUIC's CONNECTION_CLOSE frame (RFC 9000 §19.19), always with an empty reason. The vectors write each as 8 bytes, big-endian:

| Code | When |
|---|---|
| 0 | a normal end: every handle of the connection is gone |
| below 2^32 | the application's own (`Connection::close` takes a `u32`) |
| 2^32 + 3 | the chain's leaf is not the key the handshake proved |
| 2^32 + 5 | the admission message is not one, or a link of its chain does not verify |
| 2^32 + 6 | the opening did not end within its deadline, once its handshake had (before it, no application code can be sent) |
| 2^32 + 7 | the admission policy no longer admits the peer |
| 2^32 + 8 | a member that takes introductions refused a key not introduced to it, come through a relay or from outside its network ([introductions.md](introductions.md)) |
| 2^32 + 0x100 | a message over the ceiling |
| 2^32 + 0x10000 + c | the admission policy's refusal of code c, 0 to 65 535 |

A node hands the application every code the peer closes a connection with, whole, beside the refusal it names; one it does not know — a later release's, another implementation's — comes whole with no refusal, never as a failure of its own ([transport.md](transport.md)).

🧵 **A stream** opens with its tag, one byte, written first by the end that opens it. Then come, in the order written, messages (each as its length in 4 bytes, big-endian, then its bytes) and bytes written as they are, with no framing: a reader that knows what it wrote knows which is which. The vector `stream` is the tag 7, the message `cygnus`, the empty message, then the bytes `raw`:

```text
07  00000006 6379676e7573  00000000  726177
```

📨 **A datagram** carries the application's bytes as they are, with no framing.

🚩 **The fixed bit.** Every packet is sent with QUIC's fixed bit (`0x40` of its first byte) set, as QUIC v1 wants (RFC 9000 §17.2, §17.3). No endpoint ever announces the bit's grease (RFC 9287), so no peer may clear it, and a packet that arrives with it clear is dropped (spec 004, FR-051): a datagram with the bit clear is never one of cygnus's connections, which lets an application share a port with another protocol (RFC 7983). The transport as released already works this way (iroh sets `grease_quic_bit(false)`); cygnus's own client keeps it. A test proves it by carrying a connection through a hop that reads every datagram, between an end bound to IPv4 alone and one bound to IPv6 alone so that the hop is the only path, 2 MiB each way. On the Pi, 1 571 datagrams went up and 1 550 came down, with none clear. A greasing sender would have cleared about half of them.

🤝 **The introduction protocol** (spec 013, FR-020, FR-025; [introductions.md](introductions.md)) speaks version 1 under its own name, `cygnus-introduce/1` by default. It runs after the same admission, and each request is a two-way stream the asking end opens with the tag `0`: one message, framed as above, then one message back. Each message is its kind, one byte, then its fields; a key is its 32 bytes, and a relay's URL is its length in 2 bytes, big-endian, at most 256, then its UTF-8 in its canonical form (`https://host[:port]`, lowercase, no port 443, no final `/`):

| Message | Direction | Bytes |
|---|---|---|
| Members? | asker → introducer | `01` |
| Members | introducer → asker | `02` ‖ count, 2 bytes ‖ the keys, in ascending order, each once, at most 4 096 |
| Introduce | asker → introducer | `03` ‖ the member's key ‖ the relay's URL |
| Introduced | introducer → asker | `04` ‖ the member's network's root |
| Expect | introducer → member | `05` ‖ the asker's key ‖ the relay's URL |
| There | member → introducer | `06` |
| Refused | any end that answers | `07` ‖ the reason, 1 byte, 1 to 9 |

A reader refuses a message of another kind, one cut short or with bytes after it, a list out of order or over its bound, a key cygnus refuses, and a URL that is not one or not in its canonical form. The vectors use the keys of `keys.hex` and the relay `https://relay.example.net`.

---

## ✍️ What cygnus signs

🔏 Links, revocation lists and members' records are COSE_Sign1 messages (RFC 9052) signed with Ed25519, their claims in CBOR's deterministic encoding (RFC 8949 §4.2.1), each under a type of its own so that a signature for one never passes as another. Their layouts are in the specifications' tables:

| Object | Type | Layout |
|---|---|---|
| A link | `cygnus-link-v2` | spec 002, the tables *The bytes of a link* and *The claims of a link*; [chain.md](chain.md) |
| A chain | — | the CBOR array of its links' bytes, the leaf first, at most four links and 4 096 bytes |
| A revocation list | `cygnus-revocations-v1` | spec 003, the table *The bytes of a revocation list*; [access.md](access.md) |
| A member's record | `cygnus-record-v1` | spec 007, the table *The record*; [lookup.md](lookup.md) |

🧾 The vectors give one of each, every field used:
- **The links.** The root issues the issuer (role `issuer`, group `ops`, issuing `member` and `relay` in `ops` at depth 1, identifier `00…0f`) and the lists key (role `lists`, identifier `20…2f`). The issuer issues the member (roles `member` and `relay`, group `ops`, the application claim `an application's claim`, identifier `10…1f`).
- **The list.** The lists key revokes the key `revoked` and the link `30…3f`, in the root's network, with the order (1, 2).
- **The record.** The member's record has the order (1, 1). It is reached at `192.0.2.1:7523` and `[2001:db8::1]:7523`, is at home at the relay of the key `relay`, serves `https://relay.example.org/`, and carries its chain.

A chain's text form (`Chain::to_text`), which a configuration carries, never crosses the wire, and is not in the profile.

---

## 🚧 What the profile does not hold

- **QUIC v1 and TLS 1.3.** They are the standards' own, already stable.
- **The cryptography.** The key exchange and the cipher suite are the backend's, which the application chooses ([backend.md](backend.md)). An application that needs them to stay pins its own backend.
- **The transport's own protocol beneath cygnus's bytes.** Its several paths at once, the frames that coordinate hole punching and the paths' changes, and its relay protocol are iroh's to change between its releases. While cygnus uses the transport as released, two nodes of releases far apart may not reach each other where that protocol changed, through a relay above all (spec 004, AD-14). They still reach each other directly, over QUIC v1 and TLS 1.3, with cygnus's bytes unchanged. cygnus's own client may add them, one path per connection and the relay hop, as a new profile beside this one.
