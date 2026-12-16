//! # A stream — whole messages, each after its length, under a ceiling (spec 004, FR-010, FR-011).
//!
//! Either end of a connection opens streams; the end that opens one writes its tag first (the
//! connection does that, `super::Connection::open`). On a stream, each message goes as its length in
//! 4 bytes, in network order, then the message. [`Sender::send`] writes every message it is given in
//! one write, after checking each against the ceiling — a longer one is refused and nothing goes.
//! [`Receiver::receive`] gives a message only when it has come whole, and the end of the stream when
//! the peer finished it; a length beyond the ceiling ends the whole connection at once, and nothing of
//! that message reaches the application.
//!
//! A receive keeps what it has read of a message across calls, so an application may give up waiting on
//! one — in a `select!`, say — without losing a byte. A stream splits into its two halves
//! ([`Stream::split`]), so one task can send while another receives.

use std::sync::Arc;

use iroh::endpoint::{RecvStream, SendStream, VarInt};

use super::{Error, Link, Op, DONE, TOO_LONG};

/// The length of a message's frame header: its length in 4 bytes.
const HEADER: usize = 4;

/// The most a receive reads from the stream at once.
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
    fn new(send: SendStream, link: Arc<Link>, limit: usize) -> Sender {
        Sender { send, link, limit }
    }

    /// The stream's priority: when several streams of the connection have something to send, the one
    /// of the highest goes first.
    pub fn priority(&self, priority: i32) {
        let _ = self.send.set_priority(priority);
    }

    /// Sends `messages`, all in one write, each after its length. A message longer than the ceiling
    /// is refused, and then nothing goes.
    pub async fn send(&mut self, messages: &[&[u8]]) -> Result<(), Error> {
        let mut total = 0usize;
        for message in messages {
            if message.len() > self.limit {
                return Err(Error::TooLong { at: self.link.at, len: message.len(), limit: self.limit });
            }
            total += HEADER + message.len();
        }
        let mut frames = Vec::with_capacity(total);
        for message in messages {
            // The ceiling is a u32 at most (`super::Options::usable`), so the length always fits.
            let len = u32::try_from(message.len()).unwrap_or(u32::MAX);
            frames.extend_from_slice(&len.to_be_bytes());
            frames.extend_from_slice(message);
        }
        self.send.write_all(&frames).await.map_err(|error| failed(&self.link, Op::Send, error))
    }

    /// Ends this side of the stream: the peer's receive gives the end once it has read what came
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
    /// What has been read and not yet given: a message's start, or more than one message.
    read: Vec<u8>,
}

impl Receiver {
    /// The receiving half of `recv`, whose messages are `limit` bytes at most.
    fn new(recv: RecvStream, link: Arc<Link>, limit: usize) -> Receiver {
        Receiver { recv, link, limit, read: Vec::new() }
    }

    /// The next whole message, when what has been read holds one. A length beyond the ceiling ends
    /// the connection.
    fn take(&mut self) -> Result<Option<Vec<u8>>, Error> {
        let Some(header) = self.read.first_chunk::<HEADER>() else {
            return Ok(None);
        };
        let len = u32::from_be_bytes(*header) as usize;
        if len > self.limit {
            self.link.fail(TOO_LONG);
            return Err(Error::TooLong { at: self.link.at, len, limit: self.limit });
        }
        if self.read.len() < HEADER + len {
            return Ok(None);
        }
        let message = self.read[HEADER..HEADER + len].to_vec();
        self.read.drain(..HEADER + len);
        Ok(Some(message))
    }

    /// The next message, whole; `None` once the peer has finished the stream. Giving up waiting
    /// loses nothing: what was read stays for the next call.
    pub async fn receive(&mut self) -> Result<Option<Vec<u8>>, Error> {
        loop {
            if let Some(message) = self.take()? {
                return Ok(Some(message));
            }
            match self.recv.read_chunk(CHUNK).await {
                Ok(Some(chunk)) => self.read.extend_from_slice(&chunk),
                Ok(None) if self.read.is_empty() => return Ok(None),
                Ok(None) => return Err(Error::Cut { at: self.link.at }),
                Err(error) => return Err(failed(&self.link, Op::Receive, error)),
            }
        }
    }

    /// Tells the peer this end reads no more of the stream.
    pub fn stop(&mut self) {
        let _ = self.recv.stop(VarInt::from_u32(DONE));
    }
}

/// A stream of a connection: whole messages both ways, under a ceiling.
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

    /// Sends `messages`, all in one write ([`Sender::send`]).
    pub async fn send(&mut self, messages: &[&[u8]]) -> Result<(), Error> {
        self.sender.send(messages).await
    }

    /// The next message, whole, or `None` once the peer finished the stream ([`Receiver::receive`]).
    pub async fn receive(&mut self) -> Result<Option<Vec<u8>>, Error> {
        self.receiver.receive().await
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
