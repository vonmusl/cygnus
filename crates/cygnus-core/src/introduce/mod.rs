//! # The introduction protocol's messages (spec 013, FR-020, FR-025; the table *The introduction
//! protocol*).
//!
//! An asker reaches a member of a network no relay serves through an introducer, a member of two
//! networks: the asker asks it for the members of its other network ([`Message::AskMembers`],
//! [`Message::Members`]), then for an introduction to one of them at a relay ([`Message::Introduce`]);
//! the introducer tells that member whom to expect and where ([`Message::Expect`]); the member goes to
//! the relay and answers once it is there ([`Message::There`]); the introducer then gives the asker the
//! member's network ([`Message::Introduced`]), and the asker dials the member at the relay. Any end
//! that answers may refuse instead, saying why ([`Message::Refused`], [`Why`]). The introducer carries
//! nothing of what the asker and the member then say to each other.
//!
//! Each request is a stream of its own, which the asking end opens with the tag [`TAG`]: one message
//! each way, framed as a stream's messages are. This module reads and writes the messages, strictly —
//! every kind, length and field bounded, keys in ascending order, a relay's URL in its canonical form —;
//! the endpoint speaks them (`crate::transport`). The bytes are part of the stable profile
//! `cygnus-stable-v1` (constitution, Principle IX): a change to them is a new version beside.
//!
//! Pure: no lock, no I/O and no clock, on `core` and `alloc` (constitution, Principle XV).

#![warn(clippy::std_instead_of_core, clippy::std_instead_of_alloc)]

#[cfg(test)]
mod tests;

use alloc::string::ToString;
use alloc::vec::Vec;
use core::fmt;

use crate::identity::PublicKey;
use crate::relay::{RelayUrl, MAX_URL};

/// The protocol's name, as both ends name it in the handshake with its version, unless the
/// configuration names it otherwise (spec 005, FR-007).
pub const ALPN: &[u8] = b"cygnus-introduce";

/// The protocol's version in the handshake.
pub const VERSION: u16 = 1;

/// The tag of every stream of the protocol.
pub const TAG: u8 = 0;

/// The most keys a list of members holds (the table *Limits*).
pub const MAX_KEYS: usize = 4096;

/// The most bytes a message may be: a list of [`MAX_KEYS`] keys, its kind and its count.
pub const MAX_MESSAGE: usize = 1 + 2 + MAX_KEYS * KEY;

/// The length of a key.
const KEY: usize = 32;

/// The first byte of each kind of message.
const ASK_MEMBERS: u8 = 0x01;
const MEMBERS: u8 = 0x02;
const INTRODUCE: u8 = 0x03;
const INTRODUCED: u8 = 0x04;
const EXPECT: u8 = 0x05;
const THERE: u8 = 0x06;
const REFUSED: u8 = 0x07;

/// Why an end refuses a request (the table *The introduction protocol*, `Refused`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Why {
    /// The end does not serve this request: it is no introducer, or takes no introduction.
    Unserved,
    /// The introducer's other network holds no such member.
    NoSuchMember,
    /// The member did not answer the introducer within the wait.
    NoAnswer,
    /// The relay is not one the member lists for introductions.
    NotListed,
    /// The end holds as many introductions as it may.
    Full,
    /// The member holds introductions at another relay.
    OtherRelay,
    /// The request was not one the end could read, or not one it expects.
    Garbled,
    /// Another endpoint of the member's key holds the relay (spec 013, FR-012).
    Held,
    /// The member did not reach the relay within the wait.
    Unreached,
}

/// Every reason, in the order of their bytes.
const WHYS: [Why; 9] = [Why::Unserved, Why::NoSuchMember, Why::NoAnswer, Why::NotListed, Why::Full, Why::OtherRelay, Why::Garbled, Why::Held, Why::Unreached];

impl Why {
    /// The reason's byte: 1 to 9.
    pub fn byte(self) -> u8 {
        match self {
            Why::Unserved => 1,
            Why::NoSuchMember => 2,
            Why::NoAnswer => 3,
            Why::NotListed => 4,
            Why::Full => 5,
            Why::OtherRelay => 6,
            Why::Garbled => 7,
            Why::Held => 8,
            Why::Unreached => 9,
        }
    }

    /// The reason of `byte`, when it names one.
    pub fn of_byte(byte: u8) -> Option<Why> {
        WHYS.into_iter().find(|why| why.byte() == byte)
    }
}

impl fmt::Display for Why {
    /// The reason in words.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Why::Unserved => "the request is not served here",
            Why::NoSuchMember => "no such member",
            Why::NoAnswer => "the member did not answer",
            Why::NotListed => "the relay is not one the member lists for introductions",
            Why::Full => "at the ceiling of introductions",
            Why::OtherRelay => "the member holds introductions at another relay",
            Why::Garbled => "the request was garbled or unexpected",
            Why::Held => "another endpoint of the member's key holds the relay",
            Why::Unreached => "the member did not reach the relay within the wait",
        })
    }
}

/// One message of the protocol.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Message {
    /// Asker → introducer: which members does your other network hold?
    AskMembers,
    /// Introducer → asker: the keys of those members, in ascending order, at most [`MAX_KEYS`].
    Members(Vec<PublicKey>),
    /// Asker → introducer: introduce me to `member` at the relay `relay`.
    Introduce {
        /// The member.
        member: PublicKey,
        /// The relay.
        relay: RelayUrl,
    },
    /// Introducer → asker: the member is at the relay, and is a member of the network of this root.
    Introduced {
        /// The member's network's root key.
        network: PublicKey,
    },
    /// Introducer → member: expect `asker` at the relay `relay`.
    Expect {
        /// The asker.
        asker: PublicKey,
        /// The relay.
        relay: RelayUrl,
    },
    /// Member → introducer: I am at the relay.
    There,
    /// Any end that answers: the request is refused, for this reason.
    Refused(Why),
}

/// Why bytes are not one message of the protocol.
///
/// A later release may add a kind.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Unreadable {
    /// No byte at all.
    #[error("it is empty")]
    Empty,
    /// A first byte no kind of message begins with.
    #[error("it begins with the byte {byte:#04x}, which begins no message of the protocol")]
    Kind {
        /// The byte.
        byte: u8,
    },
    /// Fewer or more bytes than its kind and its lengths say.
    #[error("it is not one whole message")]
    Cut,
    /// A list of more keys than a list may hold.
    #[error("it lists {count} keys, over the limit of {MAX_KEYS}")]
    TooMany {
        /// The count it gives.
        count: usize,
    },
    /// A list of keys not in ascending order, or a key twice.
    #[error("its keys are not in ascending order, each once")]
    Unordered,
    /// A key cygnus refuses.
    #[error("a key it names is refused: {reason}")]
    Key {
        /// Why.
        reason: &'static str,
    },
    /// A relay's URL that is not one, or not in its canonical form.
    #[error("its relay's URL cannot be taken: {why}")]
    Url {
        /// Why.
        why: &'static str,
    },
    /// A reason no byte of [`Why`] names.
    #[error("it refuses for the reason {byte}, which is none of the protocol's")]
    Why {
        /// The byte.
        byte: u8,
    },
}

/// The key at the start of `bytes`, and the bytes after it.
fn key_of(bytes: &[u8]) -> Result<(PublicKey, &[u8]), Unreadable> {
    let (head, rest) = bytes.split_at_checked(KEY).ok_or(Unreadable::Cut)?;
    let mut key = [0u8; KEY];
    key.copy_from_slice(head);
    let key = PublicKey::from_bytes(key);
    if let Some(reason) = key.refusal() {
        return Err(Unreadable::Key { reason });
    }
    Ok((key, rest))
}

/// The relay's URL `bytes` hold whole: its length in two bytes, big-endian, at most [`MAX_URL`], then
/// its UTF-8, in its canonical form.
fn url_of(bytes: &[u8]) -> Result<RelayUrl, Unreadable> {
    let ([high, low], text) = bytes.split_first_chunk::<2>().map(|(length, text)| (*length, text)).ok_or(Unreadable::Cut)?;
    let length = usize::from(u16::from_be_bytes([high, low]));
    if length > MAX_URL {
        return Err(Unreadable::Url { why: "it is longer than 256 bytes" });
    }
    if text.len() != length {
        return Err(Unreadable::Cut);
    }
    let text = core::str::from_utf8(text).map_err(|_| Unreadable::Url { why: "it is not UTF-8" })?;
    let url = RelayUrl::parse(text).map_err(|_| Unreadable::Url { why: "it is not a relay's URL" })?;
    if url.to_string() != text {
        return Err(Unreadable::Url { why: "it is not in its canonical form" });
    }
    Ok(url)
}

/// The keys of a list `bytes` hold whole: the count in two bytes, big-endian, then each key, in
/// ascending order, each once.
fn keys_of(bytes: &[u8]) -> Result<Vec<PublicKey>, Unreadable> {
    let ([high, low], mut rest) = bytes.split_first_chunk::<2>().map(|(count, rest)| (*count, rest)).ok_or(Unreadable::Cut)?;
    let count = usize::from(u16::from_be_bytes([high, low]));
    if count > MAX_KEYS {
        return Err(Unreadable::TooMany { count });
    }
    if rest.len() != count * KEY {
        return Err(Unreadable::Cut);
    }
    let mut keys: Vec<PublicKey> = Vec::with_capacity(count);
    while !rest.is_empty() {
        let (key, after) = key_of(rest)?;
        if keys.last().is_some_and(|last| last.to_bytes() >= key.to_bytes()) {
            return Err(Unreadable::Unordered);
        }
        keys.push(key);
        rest = after;
    }
    Ok(keys)
}

/// `url` as a message writes it: its length in two bytes, big-endian, then its canonical form.
fn write_url(bytes: &mut Vec<u8>, url: &RelayUrl) {
    let text = url.to_string();
    let length = u16::try_from(text.len()).unwrap_or(u16::MAX);
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(text.as_bytes());
}

/// `keys` as a list writes them, at most [`MAX_KEYS`] of them, in ascending order, each once.
fn write_keys(bytes: &mut Vec<u8>, keys: &[PublicKey]) {
    let mut sorted: Vec<[u8; KEY]> = keys.iter().map(PublicKey::to_bytes).collect();
    sorted.sort_unstable();
    sorted.dedup();
    sorted.truncate(MAX_KEYS);
    let count = u16::try_from(sorted.len()).unwrap_or(u16::MAX);
    bytes.extend_from_slice(&count.to_be_bytes());
    for key in &sorted {
        bytes.extend_from_slice(key);
    }
}

impl Message {
    /// The message's bytes (the table *The introduction protocol*). A list of members is written in
    /// ascending order, each key once, at most [`MAX_KEYS`] of them.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        match self {
            Message::AskMembers => bytes.push(ASK_MEMBERS),
            Message::Members(keys) => {
                bytes.push(MEMBERS);
                write_keys(&mut bytes, keys);
            }
            Message::Introduce { member, relay } => {
                bytes.push(INTRODUCE);
                bytes.extend_from_slice(&member.to_bytes());
                write_url(&mut bytes, relay);
            }
            Message::Introduced { network } => {
                bytes.push(INTRODUCED);
                bytes.extend_from_slice(&network.to_bytes());
            }
            Message::Expect { asker, relay } => {
                bytes.push(EXPECT);
                bytes.extend_from_slice(&asker.to_bytes());
                write_url(&mut bytes, relay);
            }
            Message::There => bytes.push(THERE),
            Message::Refused(why) => bytes.extend_from_slice(&[REFUSED, why.byte()]),
        }
        bytes
    }

    /// The message `bytes` hold, whole and nothing more, read strictly; why not otherwise.
    pub fn from_bytes(bytes: &[u8]) -> Result<Message, Unreadable> {
        let (kind, rest) = bytes.split_first().ok_or(Unreadable::Empty)?;
        let whole = |message: Message| if rest.is_empty() { Ok(message) } else { Err(Unreadable::Cut) };
        match *kind {
            ASK_MEMBERS => whole(Message::AskMembers),
            MEMBERS => keys_of(rest).map(Message::Members),
            INTRODUCE => {
                let (member, rest) = key_of(rest)?;
                Ok(Message::Introduce { member, relay: url_of(rest)? })
            }
            INTRODUCED => {
                let (network, rest) = key_of(rest)?;
                if rest.is_empty() { Ok(Message::Introduced { network }) } else { Err(Unreadable::Cut) }
            }
            EXPECT => {
                let (asker, rest) = key_of(rest)?;
                Ok(Message::Expect { asker, relay: url_of(rest)? })
            }
            THERE => whole(Message::There),
            REFUSED => match rest {
                [byte] => Why::of_byte(*byte).map(Message::Refused).ok_or(Unreadable::Why { byte: *byte }),
                _ => Err(Unreadable::Cut),
            },
            byte => Err(Unreadable::Kind { byte }),
        }
    }
}
