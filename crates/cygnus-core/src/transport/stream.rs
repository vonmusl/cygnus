//! # A stream — whole messages under a ceiling, and bytes as they come (spec 004, FR-010, FR-011).
//!
//! Either end of a connection opens streams, both ways or one way; the end that opens one writes its
//! tag first (the connection does that, `super::Connection::open`, `super::Connection::open_one_way`).
//! On a stream, a message goes as its length in 4 bytes, in network order, then the message:
//! [`Sender::send`] writes every message it is given, after checking each against the ceiling — a
//! longer one is refused and nothing goes —, gathering lengths and short messages so that they share
//! their packets, and copying no message whole. [`Receiver::receive`] reads the length, then
//! exactly that many bytes, and gives the message only when it has come whole, and the end of the
//! stream when the peer finished it; a length beyond the ceiling ends the whole connection at once, and
//! nothing of that message reaches the application.
//!
//! The same stream carries bytes of any length, too: [`Sender::write`] and [`Sender::write_chunks`]
//! write them as the peer's window allows, and [`Receiver::read`] and [`Receiver::read_chunk`] read
//! what has come, at most what they are asked for, into the application's own room or without a copy.
//! A receive reads no byte past its message, so messages and bytes follow one another on a stream in
//! the order they were written; the transport gives the peer room to send only as the application
//! reads, so a reader that reads into room of its own paces the sender to its own rate (RFC 9308 §4.4).
//!
//! Every read keeps what it has read across calls, so an application may give up waiting on one — in a
//! `select!`, say — without losing a byte: a receive given up halfway goes on where it stopped, and a
//! read after it gives first the bytes the receive had read. A stream both ways splits into its two
//! halves ([`Stream::split`]), so one task can send while another receives.

use std::sync::Arc;

use iroh::endpoint::{RecvStream, SendStream, VarInt};

use super::packet::{Packet, Packets};
use super::{Error, Link, Op, DONE, TOO_LONG};

/// The length of a message's frame header: its length in 4 bytes.
pub(super) const HEADER: usize = 4;

/// The most a send gathers before it writes — lengths, and the messages short enough to go with them:
/// under the 1 200 bytes every QUIC path carries (RFC 9000 §14), so a gather fills about one packet.
pub(super) const GATHER: usize = 1024;

/// The most a receive reads from the stream at once: a message's buffer grows by this much at most,
/// as its bytes come.
const CHUNK: usize = 64 * 1024;

/// The error of `op` on a stream of `link` that failed with `error`.
pub(super) fn failed(link: &Link, op: Op, error: impl std::error::Error + Send + Sync + 'static) -> Error {
    Error::Stream { at: link.at, op, reason: error.to_string() }
}

/// The sending half of a stream.
pub struct Sender {
    send: SendStream,
    link: Arc<Link>,
    limit: usize,
}

impl Sender {
    /// The sending half of `send`, whose messages are `limit` bytes at most.
    pub(super) fn new(send: SendStream, link: Arc<Link>, limit: usize) -> Sender {
        Sender { send, link, limit }
    }

    /// The stream's priority: when several streams of the connection have something to send, the one
    /// of the highest goes first.
    pub fn priority(&self, priority: i32) {
        let _ = self.send.set_priority(priority);
    }

    /// Sends `messages`, each after its length. A message longer than the ceiling is refused, and then
    /// nothing goes. Nothing is copied whole (FR-044): lengths and the messages that fit go gathered,
    /// 1 KiB at most a write, so no length goes alone and small messages share their
    /// packets; a message that does not fit goes with its length and its first bytes, the rest written
    /// from the application's own bytes.
    pub async fn send(&mut self, messages: &[&[u8]]) -> Result<(), Error> {
        if let Some(message) = messages.iter().find(|message| message.len() > self.limit) {
            return Err(Error::TooLong { at: self.link.at, len: message.len(), limit: self.limit });
        }
        let mut gathered = Vec::new();
        for message in messages {
            if gathered.len() + HEADER > GATHER {
                self.write(&std::mem::take(&mut gathered)).await?;
            }
            if gathered.capacity() == 0 {
                gathered.reserve_exact(GATHER);
            }
            let len = u32::try_from(message.len()).unwrap_or(u32::MAX);
            gathered.extend_from_slice(&len.to_be_bytes());
            let (head, rest) = message.split_at(message.len().min(GATHER - gathered.len()));
            gathered.extend_from_slice(head);
            if !rest.is_empty() {
                self.write(&std::mem::take(&mut gathered)).await?;
                self.write(rest).await?;
            }
        }
        if gathered.is_empty() { Ok(()) } else { self.write(&gathered).await }
    }

    /// Writes `bytes`, all of them, with no length before them: waits while the peer's window is
    /// full.
    pub async fn write(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.send.write_all(bytes).await.map_err(|error| failed(&self.link, Op::Send, error))
    }

    /// Writes the packets of `chunks`, all of them, in order and without a copy, as [`Sender::write`]
    /// does; the batch is left empty, its room kept.
    pub async fn write_chunks(&mut self, chunks: &mut Packets) -> Result<(), Error> {
        let written = self.send.write_all_chunks(chunks.all()).await;
        chunks.clear();
        written.map_err(|error| failed(&self.link, Op::Send, error))
    }

    /// Ends this side of the stream: the peer's reads give the end once they have read what came
    /// before.
    pub fn finish(&mut self) -> Result<(), Error> {
        self.send.finish().map_err(|error| failed(&self.link, Op::Finish, error))
    }
}

/// The receiving half of a stream.
pub struct Receiver {
    recv: RecvStream,
    link: Arc<Link>,
    limit: usize,
    /// The bytes of a message's length read so far.
    length: [u8; HEADER],
    /// How many of them: [`HEADER`] once the length is whole.
    got: usize,
    /// The message being gathered, once its length is whole.
    message: Vec<u8>,
    /// Bytes read and not yet given: those of a receive given up, once a read asked for bytes.
    pending: Vec<u8>,
    /// How many of `pending` are given.
    given: usize,
}

impl Receiver {
    /// The receiving half of `recv`, whose messages are `limit` bytes at most.
    pub(super) fn new(recv: RecvStream, link: Arc<Link>, limit: usize) -> Receiver {
        Receiver { recv, link, limit, length: [0; HEADER], got: 0, message: Vec::new(), pending: Vec::new(), given: 0 }
    }

    /// The length of the message being gathered; meant once [`Receiver::got`] is [`HEADER`].
    fn len(&self) -> usize {
        u32::from_be_bytes(self.length) as usize
    }

    /// The next whole message, when its bytes have all come. A length beyond the ceiling ends the
    /// connection.
    fn take(&mut self) -> Result<Option<Vec<u8>>, Error> {
        if self.got < HEADER {
            return Ok(None);
        }
        let len = self.len();
        if len > self.limit {
            self.link.fail(TOO_LONG);
            return Err(Error::TooLong { at: self.link.at, len, limit: self.limit });
        }
        if self.message.len() < len {
            return Ok(None);
        }
        self.got = 0;
        Ok(Some(core::mem::take(&mut self.message)))
    }

    /// How many bytes the message being received still needs, [`CHUNK`] at most: those of the length
    /// first, then those of the message. Meant after [`Receiver::take`] found the length within the
    /// ceiling.
    fn wanted(&self) -> usize {
        if self.got < HEADER { HEADER - self.got } else { (self.len() - self.message.len()).min(CHUNK) }
    }

    /// Puts `bytes`, never more than [`Receiver::wanted`], into the length or the message.
    fn gather(&mut self, bytes: &[u8]) {
        if self.got < HEADER {
            self.length[self.got..self.got + bytes.len()].copy_from_slice(bytes);
            self.got += bytes.len();
        } else {
            self.message.extend_from_slice(bytes);
        }
    }

    /// Gathers, from the bytes read and not yet given, as many as the message still needs; whether
    /// there were any.
    fn gather_pending(&mut self) -> bool {
        if self.given == self.pending.len() {
            return false;
        }
        let pending = core::mem::take(&mut self.pending);
        let end = (self.given + self.wanted()).min(pending.len());
        self.gather(&pending[self.given..end]);
        self.given = end;
        if end < pending.len() {
            self.pending = pending;
        } else {
            self.given = 0;
        }
        true
    }

    /// Moves the bytes a receive given up had read — the length's, then the message's — to those a
    /// read gives first, so the stream is between messages again.
    fn spill(&mut self) {
        if self.got == 0 {
            return;
        }
        let mut spilled = Vec::with_capacity(self.got + self.message.len() + self.pending.len() - self.given);
        spilled.extend_from_slice(&self.length[..self.got]);
        spilled.extend_from_slice(&self.message);
        spilled.extend_from_slice(&self.pending[self.given..]);
        self.pending = spilled;
        self.given = 0;
        self.got = 0;
        self.message = Vec::new();
    }

    /// The next message, whole; `None` once the peer has finished the stream. Giving up waiting loses
    /// nothing: what was read stays for the next call.
    pub async fn receive(&mut self) -> Result<Option<Vec<u8>>, Error> {
        loop {
            if let Some(message) = self.take()? {
                return Ok(Some(message));
            }
            if self.gather_pending() {
                continue;
            }
            match self.recv.read_chunk(self.wanted()).await {
                Ok(Some(chunk)) => self.gather(&chunk),
                Ok(None) if self.got == 0 => return Ok(None),
                Ok(None) => return Err(Error::Cut { at: self.link.at }),
                Err(error) => return Err(failed(&self.link, Op::Receive, error)),
            }
        }
    }

    /// Fills `into` with the bytes that have come, and says how many: first those a receive given up
    /// had read. `None` once the peer has finished the stream and every byte is given.
    pub async fn read(&mut self, into: &mut [u8]) -> Result<Option<usize>, Error> {
        self.spill();
        if self.given < self.pending.len() {
            let count = into.len().min(self.pending.len() - self.given);
            into[..count].copy_from_slice(&self.pending[self.given..self.given + count]);
            self.given += count;
            if self.given == self.pending.len() {
                self.pending.clear();
                self.given = 0;
            }
            return Ok(Some(count));
        }
        self.recv.read(into).await.map_err(|error| failed(&self.link, Op::Receive, error))
    }

    /// The bytes that have come, `max` at most, without a copy: first those a receive given up had
    /// read. `None` once the peer has finished the stream and every byte is given.
    pub async fn read_chunk(&mut self, max: usize) -> Result<Option<Packet>, Error> {
        self.spill();
        if self.given < self.pending.len() {
            let end = (self.given + max).min(self.pending.len());
            let chunk = if self.given == 0 && end == self.pending.len() {
                Packet::from(core::mem::take(&mut self.pending))
            } else {
                Packet::copy_from(&self.pending[self.given..end])
            };
            self.given = end;
            if self.given >= self.pending.len() {
                self.pending.clear();
                self.given = 0;
            }
            return Ok(Some(chunk));
        }
        let chunk = self.recv.read_chunk(max).await.map_err(|error| failed(&self.link, Op::Receive, error))?;
        Ok(chunk.map(Packet::of))
    }

    /// Tells the peer this end reads no more of the stream.
    pub fn stop(&mut self) {
        let _ = self.recv.stop(VarInt::from_u32(DONE));
    }
}

/// A stream of a connection both ways: whole messages and bytes, each way.
pub struct Stream {
    sender: Sender,
    receiver: Receiver,
}

impl Stream {
    /// The stream of `send` and `recv` on `link`, whose messages are `limit` bytes at most.
    pub(super) fn new(send: SendStream, recv: RecvStream, link: Arc<Link>, limit: usize) -> Stream {
        Stream { sender: Sender::new(send, link.clone(), limit), receiver: Receiver::new(recv, link, limit) }
    }

    /// The stream's priority ([`Sender::priority`]).
    pub fn priority(&self, priority: i32) {
        self.sender.priority(priority);
    }

    /// Sends `messages`, each after its length ([`Sender::send`]).
    pub async fn send(&mut self, messages: &[&[u8]]) -> Result<(), Error> {
        self.sender.send(messages).await
    }

    /// Writes `bytes`, all of them ([`Sender::write`]).
    pub async fn write(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.sender.write(bytes).await
    }

    /// Writes the packets of `chunks`, without a copy ([`Sender::write_chunks`]).
    pub async fn write_chunks(&mut self, chunks: &mut Packets) -> Result<(), Error> {
        self.sender.write_chunks(chunks).await
    }

    /// The next message, whole, or `None` once the peer finished the stream ([`Receiver::receive`]).
    pub async fn receive(&mut self) -> Result<Option<Vec<u8>>, Error> {
        self.receiver.receive().await
    }

    /// The bytes that have come, into `into` ([`Receiver::read`]).
    pub async fn read(&mut self, into: &mut [u8]) -> Result<Option<usize>, Error> {
        self.receiver.read(into).await
    }

    /// The bytes that have come, `max` at most, without a copy ([`Receiver::read_chunk`]).
    pub async fn read_chunk(&mut self, max: usize) -> Result<Option<Packet>, Error> {
        self.receiver.read_chunk(max).await
    }

    /// Ends this side of the stream ([`Sender::finish`]).
    pub fn finish(&mut self) -> Result<(), Error> {
        self.sender.finish()
    }

    /// The two halves, for one task to send while another receives.
    pub fn split(self) -> (Sender, Receiver) {
        (self.sender, self.receiver)
    }
}
