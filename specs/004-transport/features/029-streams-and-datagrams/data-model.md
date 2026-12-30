# Data Model: Streams read as they come, datagrams in batches

**Plan**: [plan.md](plan.md) · **Contract**: [api.md](contracts/api.md)

| Type | Holds | Made |
|---|---|---|
| `Packet` | Bytes shared without a copy: a datagram, or a chunk of a stream; `cygnus-core`'s own type, transparent over `bytes::Bytes` | from a `Vec<u8>` (no copy), a static slice, or a copy of a slice; by the transport for what it receives |
| `Packets` | A batch of packets, in order, over a `Vec<Bytes>` the application keeps and reuses | by the application, once; filled by it to send, or by a read |
| `Full` | What a send does when the datagrams waiting fill their buffer: `Wait`, `Refuse`, `ReplaceOldest` | by the application, per call |
| `Sent` | How many datagrams of the call went, and whether older ones waiting were replaced to make room | by a send |
| `Sender` | The sending half of a stream, both ways or one way: whole messages, bytes, chunks | by `open`, `open_one_way`, `Stream::split` |
| `Receiver` | The receiving half: the bytes of a length read so far (0 to 4), the message being gathered and its length, or nothing between messages | by `accept`, `accept_one_way`, `Stream::split` |
| `Options::one_way` | The one-way streams the peer may keep open at once; 32 by default, 0 to 255, 0 for none | by the application |
| `Options::datagrams_out` | The bytes of datagrams given and not yet sent a connection holds; 1 MiB by default, 64 KiB at least, so the largest datagram always fits | by the application |

## A receiver's states

| State | `receive` | `read`, `read_chunk` |
|---|---|---|
| Between messages | reads the 4 bytes of a length, then exactly that many; a length over the cap ends the connection | read the stream |
| A length or a message half read, the receive given up | goes on where it stopped | give the bytes read so far first — the length's, then the message's —, and the stream is between messages again |
| Finished by the peer | `None` between messages; `Cut` within one | `None` once every byte is given |

## A send of datagrams

| `Full` | When the buffer cannot take a datagram | What the call gives |
|---|---|---|
| `Wait` | waits for room, datagram by datagram, in order | every datagram sent; the batch empty |
| `Refuse` | stops at that datagram, which is not queued | how many went; those that did not stay in the batch, in order |
| `ReplaceOldest` | the oldest waiting are dropped to make room | every datagram sent, the batch empty, and `replaced` when the buffer had less room than the batch |

A datagram over the connection's current maximum refuses the whole call before any goes, naming the
maximum.
