//! # Packets — bytes handed over without a copy (spec 004, FR-011, FR-012).
//!
//! A [`Packet`] is a datagram or a chunk of a stream: bytes the transport and the application share by
//! a count of handles, never by copying them. A vector made a packet keeps its own allocation, and a
//! packet turns back into a vector without a copy when nothing else shares it. [`Packets`] is a batch,
//! in order, which the application keeps and reuses: a send drains it, a read fills it, so after its
//! first use a batch costs no allocation either (research R4 of feature 029).

use core::fmt;
use core::ops::{Deref, RangeBounds};

use bytes::Bytes;

/// Bytes handed over without a copy: a datagram, or a chunk of a stream.
#[derive(Clone, Default, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct Packet(Bytes);

impl Packet {
    /// A copy of `bytes`.
    pub fn copy_from(bytes: &[u8]) -> Packet {
        Packet(Bytes::copy_from_slice(bytes))
    }

    /// `bytes`, never copied.
    pub const fn from_static(bytes: &'static [u8]) -> Packet {
        Packet(Bytes::from_static(bytes))
    }

    /// A part of the packet, sharing its bytes. A range beyond the packet panics, as slicing does.
    pub fn slice(&self, range: impl RangeBounds<usize>) -> Packet {
        Packet(self.0.slice(range))
    }

    /// The bytes as a vector: without a copy when no other packet shares them.
    pub fn into_vec(self) -> Vec<u8> {
        Vec::from(self.0)
    }

    /// The transport's own bytes.
    pub(super) fn bytes(self) -> Bytes {
        self.0
    }

    /// The packet of the transport's `bytes`.
    pub(super) fn of(bytes: Bytes) -> Packet {
        Packet(bytes)
    }
}

impl From<Vec<u8>> for Packet {
    /// The vector's own allocation, not copied.
    fn from(bytes: Vec<u8>) -> Packet {
        Packet(Bytes::from(bytes))
    }
}

impl Deref for Packet {
    type Target = [u8];

    /// The packet's bytes.
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for Packet {
    /// The packet's bytes.
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Packet {
    /// Its length: the bytes may be anything, and are the application's.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Packet({} bytes)", self.0.len())
    }
}

/// A batch of packets, in order, which the application keeps and reuses.
#[derive(Default)]
pub struct Packets(Vec<Bytes>);

impl Packets {
    /// An empty batch.
    pub fn new() -> Packets {
        Packets(Vec::new())
    }

    /// An empty batch with room for `packets` before it grows.
    pub fn with_capacity(packets: usize) -> Packets {
        Packets(Vec::with_capacity(packets))
    }

    /// Puts `packet` last.
    pub fn push(&mut self, packet: Packet) {
        self.0.push(packet.0);
    }

    /// How many packets the batch holds.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the batch holds none.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Takes every packet out, keeping the room.
    pub fn clear(&mut self) {
        self.0.clear();
    }

    /// Each packet's bytes, in order.
    pub fn iter(&self) -> impl Iterator<Item = &[u8]> {
        self.0.iter().map(|bytes| &bytes[..])
    }

    /// Takes every packet out, in order, keeping the room.
    pub fn drain(&mut self) -> impl Iterator<Item = Packet> + '_ {
        self.0.drain(..).map(Packet)
    }

    /// The transport's own bytes, for a call that takes them all.
    pub(super) fn all(&mut self) -> &mut [Bytes] {
        &mut self.0
    }

    /// Takes the first `count` packets out.
    pub(super) fn sent(&mut self, count: usize) {
        self.0.drain(..count);
    }

    /// Makes room for `count` more packets at the end, each empty, and gives them, for a read that
    /// fills them; [`Packets::keep`] then keeps those filled.
    pub(super) fn room(&mut self, count: usize) -> &mut [Bytes] {
        let start = self.0.len();
        self.0.resize(start + count, Bytes::new());
        &mut self.0[start..]
    }

    /// Keeps `filled` of the `count` packets [`Packets::room`] made, dropping the rest.
    pub(super) fn keep(&mut self, count: usize, filled: usize) {
        let len = self.0.len();
        self.0.truncate(len - count + filled);
    }
}

impl fmt::Debug for Packets {
    /// Its count of packets.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Packets({})", self.0.len())
    }
}

#[cfg(test)]
mod tests {
    use super::{Packet, Packets};

    /// R4: a vector made a packet keeps its allocation, and so does the packet turned back into one.
    #[test]
    fn a_vector_is_never_copied() {
        let bytes = vec![7u8; 4096];
        let at = bytes.as_ptr();
        let packet = Packet::from(bytes);
        assert_eq!(packet.as_ptr(), at);
        let back = packet.into_vec();
        assert_eq!(back.as_ptr(), at);
    }

    /// R4: a part shares the packet's bytes; a copy does not.
    #[test]
    fn a_slice_shares_and_a_copy_does_not() {
        let packet = Packet::from(b"the swan".to_vec());
        let part = packet.slice(4..);
        assert_eq!(&part[..], b"swan");
        assert_eq!(part.as_ptr(), packet[4..].as_ptr());
        let copy = Packet::copy_from(&packet);
        assert_eq!(copy, packet);
        assert_ne!(copy.as_ptr(), packet.as_ptr());
        assert_eq!(format!("{packet:?}"), "Packet(8 bytes)");
    }

    /// R4: a batch keeps its order, drains in it, and keeps its room.
    #[test]
    fn a_batch_keeps_its_order() {
        let mut batch = Packets::with_capacity(4);
        for byte in 0..3u8 {
            batch.push(Packet::from(vec![byte; 2]));
        }
        assert_eq!(batch.len(), 3);
        assert_eq!(batch.iter().map(|bytes| bytes[0]).collect::<Vec<_>>(), [0, 1, 2]);
        batch.sent(1);
        assert_eq!(batch.drain().map(|packet| packet[0]).collect::<Vec<_>>(), [1, 2]);
        assert!(batch.is_empty());
        let room = batch.room(3);
        room[0] = bytes::Bytes::from_static(b"a");
        batch.keep(3, 1);
        assert_eq!(batch.iter().collect::<Vec<_>>(), [&b"a"[..]]);
        batch.clear();
        assert!(batch.is_empty());
    }
}
