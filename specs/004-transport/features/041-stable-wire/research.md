# Research: A wire that stays

**Plan**: [plan.md](plan.md) | **Specification**: [spec.md](../../spec.md)

## R1 — What the profile holds, in the code

Every byte cygnus writes on a connection, read from the code at `master` 649476f:

| Part | Where | Bytes |
|---|---|---|
| The protocol's name and version | `transport/admit.rs`, `alpn` | `name`, `/`, the version in decimal digits; the dialing end offers its versions newest first; the members' protocol at `MEMBERS_VERSION` 1 (`members/mod.rs:64`) |
| The admission message | `transport/admit.rs`, `message` | `0x01` ‖ the network's root key (32) ‖ the chain's length (2, big-endian) ‖ the chain |
| The verdict | `transport/admit.rs`, `ADMITTED` | `0x02`, then the end of the sender's half |
| The close codes | `transport/error.rs`, `Refusal::code`; `transport/mod.rs`, `DONE`, `TOO_LONG` | 0; the application's below 2^32; 2^32 + 3, 5, 6, 7; 2^32 + 0x100; 2^32 + 0x10000 + the policy's code |
| A stream | `transport/mod.rs`, `open`, `open_one_way`; `transport/stream.rs` | the tag (1) first, then each message as its length (4, big-endian) and its bytes; bytes as they are |
| A datagram | `transport/mod.rs`, `send_datagram` | the application's bytes, unframed |
| A link, a chain | `chain/mod.rs` | COSE_Sign1 of type `cygnus-link-v2`; a chain, the CBOR array of its links' bytes, leaf first |
| A revocation list | `access/revocation.rs` | COSE_Sign1 of type `cygnus-revocations-v1` |
| A member's record | `record/mod.rs` | COSE_Sign1 of type `cygnus-record-v1` |

The admission runs on the connection's first stream both ways, which the dialing end opens
(`admit.rs`, `quic.open_bi`): so an application's stream is never the first.

What the profile does not hold: the TLS 1.3 and QUIC v1 bytes (the standards'), the key exchange and
the suite (the backend's), the transport's own protocol beneath (AD-14) — and the chain's text form,
`Chain::to_text`, which a configuration carries, never the wire.

## R2 — The vectors' form

**Decision**: text files of named vectors. A line `= name` starts a vector; the lines after it, up to
the next `=` or the end, are its bytes in hex, white space ignored; a line starting with `#` is a
comment, and a blank line is nothing.

**Why**: a person reads them, a diff shows a changed byte, `sh` and `awk` read them as easily as Rust;
one file per domain keeps the names short. A binary file per vector would be unreadable in review.

**Alternatives**: JSON (quotes and escapes for bytes; no comment), a Rust module of constants
(an application outside Rust could not read it).

**How an application pins them**: it copies the vectors it relies on into its own tests. The promise is
that the bytes under a name never change.

## R3 — The vectors' content

Keys from public seeds — each seed 32 times one byte —, so anyone can make them again:

| Key | Seed | Its part |
|---|---|---|
| `root` | `0x01` × 32 | the network's root, an authority |
| `issuer` | `0x02` × 32 | issued by the root: `issuer`, of the group `ops`, issuing at depth 1 `member` and `relay` in `ops` |
| `member` | `0x03` × 32 | issued by the issuer: `member` and `relay`, of the group `ops`, with an application claim |
| `lists` | `0x04` × 32 | issued by the root: `lists` |
| `relay` | `0x05` × 32 | a relay the record names by its key |
| `revoked` | `0x06` × 32 | the key the list revokes |

The links' identifiers are fixed: the issuer's `00…0f`, the member's `10…1f`, the lists key's `20…2f`;
the list revokes the link `30…3f`. The list is of order (1, 2); the record of order (1, 1), reached at
`192.0.2.1:7523` and `[2001:db8::1]:7523` (the documentation ranges, RFC 5737 and RFC 3849), at home at
the relay `relay`, serving `https://relay.example.org/`.

Ed25519 signs deterministically (RFC 8032 §5.1.6), so the same seed and message give the same bytes:
`cygnus-core` signs the record again, `cygnus-chain` signs the links and the list again, and both must
give the vectors.

The vectors were first written from `cygnus-chain`'s and `cygnus-core`'s output at `master` 649476f,
then checked by the other maker: no byte of today's wire changed.

## R4 — The fixed bit in the transport as released

- iroh builds its QUIC endpoint's configuration with `grease_quic_bit(false)` (`socket.rs:1016–1023`),
  so that the packets of its own it hands to noq with a first byte of zero are dropped.
- With it false, noq announces no `grease_quic_bit` transport parameter
  (`transport_parameters.rs:188`) and drops a packet whose fixed bit is clear (`packet.rs:645`).
- noq clears the bit of a packet it sends only toward a peer that announced the grease, at random
  (`connection/packet_builder.rs:140`, RFC 9287 §3.1). Since no cygnus endpoint announces it, no
  cygnus endpoint clears it toward another.

## R5 — What a test can show

- **Sending**: were either end to announce the grease, the other would clear the bit on about half of
  its packets. A hop that reads every datagram of a connection, at least 1 000 each way, and finds the
  bit set on each shows that neither end announced it, and that each sends with it set: the chance of
  1 000 set bits from a greasing sender is 2^-1000.
- **Receiving**: a packet whose bit a hop clears fails its authentication anyway, the first byte being
  in its associated data (RFC 9001 §5.3) — so a test that clears bits on the way cannot tell a discard
  for the bit from one for the tag. The discard for the bit stands on R4's reading of the code, and on
  the profile: cygnus's own client keeps it.
- Only the first packet of a datagram is read: packets coalesced behind it (RFC 9000 §12.2) occur while
  the handshake runs; the 1-RTT packets that carry the data go one per datagram.

## R6 — A hop every packet must cross

iroh probes every address a peer reports, so a hop between two ends on one loopback would soon be
left for the direct path. An end bound to IPv4 alone and one bound to IPv6 alone share no path but the
hop — an IPv4 socket toward the dialer, an IPv6 one toward the acceptor —: every datagram of the
connection crosses it, and the hop counts each way, and the packets with the bit clear. Each end sends
1.5 MiB on a stream of one way to the other, well over 1 000 packets each way.
