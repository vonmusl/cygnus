# Contract: streams and datagrams

**Plan**: [plan.md](../plan.md) · **Requirements**: 004 FR-010, FR-011, FR-012

```rust
// crates/cygnus-core/src/transport/packet.rs

/// Bytes handed over without a copy: a datagram, or a chunk of a stream.
#[derive(Clone, Default, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct Packet(/* bytes::Bytes */);

impl Packet {
    /// A copy of `bytes`.
    pub fn copy_from(bytes: &[u8]) -> Packet;
    /// `bytes`, never copied.
    pub const fn from_static(bytes: &'static [u8]) -> Packet;
    /// A part of the packet, without a copy.
    pub fn slice(&self, range: impl core::ops::RangeBounds<usize>) -> Packet;
    /// The bytes as a vector: without a copy when no other packet shares them.
    pub fn into_vec(self) -> Vec<u8>;
}
impl From<Vec<u8>> for Packet;            // the vector's own allocation, no copy
impl core::ops::Deref for Packet { type Target = [u8]; }
impl AsRef<[u8]> for Packet;
impl core::fmt::Debug for Packet;         // its length

/// A batch of packets, in order, which the application keeps and reuses.
#[derive(Default)]
pub struct Packets(/* Vec<bytes::Bytes> */);

impl Packets {
    pub fn new() -> Packets;
    pub fn with_capacity(packets: usize) -> Packets;
    pub fn push(&mut self, packet: Packet);
    pub fn len(&self) -> usize;
    pub fn is_empty(&self) -> bool;
    pub fn clear(&mut self);
    /// Each packet's bytes, in order.
    pub fn iter(&self) -> impl Iterator<Item = &[u8]>;
    /// Takes every packet out, in order.
    pub fn drain(&mut self) -> impl Iterator<Item = Packet> + '_;
}

// crates/cygnus-core/src/transport/mod.rs

/// What a send does when the datagrams waiting to be sent fill their buffer (FR-012).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Full {
    /// Waits for room, datagram by datagram, in order.
    Wait,
    /// Sends what fits and stops at the first datagram that does not, leaving it and the rest.
    Refuse,
    /// Drops the oldest datagrams waiting to make room, and says so.
    ReplaceOldest,
}

/// What a send of datagrams did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sent {
    /// The datagrams of the call that went.
    pub sent: usize,
    /// Whether older datagrams waiting were dropped to make room (`Full::ReplaceOldest` alone).
    pub replaced: bool,
}

impl Connection {
    /// Opens a one-way stream with `tag`; waits while the peer allows no more (FR-010).
    pub async fn open_one_way(&self, tag: u8) -> Result<Sender, Error>;
    /// The next one-way stream the other end opened, with its tag (FR-010).
    pub async fn accept_one_way(&self) -> Result<(u8, Receiver), Error>;
    /// The largest datagram the connection carries now (unchanged).
    pub fn max_datagram_size(&self) -> Option<usize>;
    /// Sends `packet` as one datagram (FR-012).
    pub async fn send_datagram(&self, packet: Packet, full: Full) -> Result<Sent, Error>;
    /// Sends the batch, several datagrams at once; what went is drained from it (FR-012).
    pub async fn send_datagrams(&self, packets: &mut Packets, full: Full) -> Result<Sent, Error>;
    /// The next datagram the other end sent (now a `Packet`, no copy).
    pub async fn read_datagram(&self) -> Result<Packet, Error>;
    /// Waits for at least one datagram, then appends to `into` up to `max` of those that have come
    /// (FR-012).
    pub async fn read_datagrams(&self, into: &mut Packets, max: usize) -> Result<usize, Error>;
}

// crates/cygnus-core/src/transport/stream.rs

impl Sender {
    /// Writes `bytes`, all of them, as the peer's window allows (FR-011).
    pub async fn write(&mut self, bytes: &[u8]) -> Result<(), Error>;
    /// Writes the batch's packets, all of them, without a copy; the batch is left empty (FR-011).
    pub async fn write_chunks(&mut self, chunks: &mut Packets) -> Result<(), Error>;
}

impl Receiver {
    /// Fills `into` with the bytes that have come, and says how many; `None` once the peer finished
    /// the stream and every byte is given (FR-011).
    pub async fn read(&mut self, into: &mut [u8]) -> Result<Option<usize>, Error>;
    /// The bytes that have come, at most `max`, without a copy; `None` as `read` (FR-011).
    pub async fn read_chunk(&mut self, max: usize) -> Result<Option<Packet>, Error>;
}

impl Stream { /* write, write_chunks, read, read_chunk: the halves' */ }

// crates/cygnus-core/src/config/mod.rs

pub struct Options {
    // …
    /// The one-way streams the peer may keep open at once on one connection; 32 by default, 0 for none.
    pub one_way: u8,
    /// The bytes of datagrams given and not yet sent a connection holds; 1 MiB by default, 64 KiB at
    /// least.
    pub datagrams_out: usize,
}
```

`Connection::send_datagram(&self, &[u8])` and `read_datagram -> Vec<u8>` change signature: a breaking
change, released as `cygnus-core` 0.3.0.

In TOML, both sit under `[endpoint.limits]`: `one-way = 32`, `datagrams-out = 1048576`; a
`datagrams-out` under 65536 is refused, naming `endpoint.limits.datagrams-out`.
