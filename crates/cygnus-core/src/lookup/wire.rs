//! # The lookup's messages on a link, and the record (spec 007, FR-002, FR-007, FR-008, FR-011, FR-012).
//!
//! A link speaks `cygnus-lookup/1`: four messages — an announcement of the root, a filter, a lookup and
//! its answer —, each one message of the link's stream, at most 4 KiB, its first byte its kind,
//! numbers big-endian. Every message is read whole and bounded: one byte too many or too few, an
//! unknown kind, a value out of its range or a key cygnus refuses, and it is refused ([`Garbled`]).
//!
//! Two of them carry a statement a node signs about itself (constitution, Principle VI): the root's
//! announcement — `cygnus-lookup-root-v1\0 ‖ root ‖ sequence` — and the record of a node's locators —
//! `cygnus-lookup-record-v1\0` and every byte of the record before its signature. Each context names
//! what is signed, so no signature of one kind reads as the other's, nor as a link of a chain.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::filter::Filter;
use super::Garbled;
use crate::identity::{NodeId, PublicKey, Subnet};
use crate::tls::Credentials;

/// The largest message on a link.
pub(crate) const MESSAGE: usize = crate::config::LINK_MESSAGE;

/// The most hops a path to the root, or a lookup, may take.
pub(crate) const HOPS: usize = 32;

/// The most locators a record holds.
pub(crate) const LOCATORS: usize = 16;

/// The longest relay a record holds, in bytes.
const RELAY: usize = 255;

/// The kinds of message.
const ANNOUNCEMENT: u8 = 0x01;
const FILTER: u8 = 0x02;
const LOOKUP: u8 = 0x03;
const ANSWER: u8 = 0x04;

/// What a lookup seeks, as its third byte says.
const SEEKS_NODE: u8 = 0x00;
const SEEKS_SUBNET: u8 = 0x01;
const SEEKS_KEY: u8 = 0x02;

/// The record's version byte.
const RECORD: u8 = 0x01;

/// The context a root's announcement is signed under.
const ROOT_CONTEXT: &[u8] = b"cygnus-lookup-root-v1\0";

/// The context a record is signed under.
const RECORD_CONTEXT: &[u8] = b"cygnus-lookup-record-v1\0";

/// What a lookup seeks: the node an address names, the node whose subnet holds an address, or a key.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(crate) enum Sought {
    /// The node of this identifier.
    Node(NodeId),
    /// The node of this subnet.
    Subnet(Subnet),
    /// The node of this key.
    Key(PublicKey),
}

impl Sought {
    /// The subnet a filter is asked about: the subnet of the node sought, so that an address and an
    /// address in its subnet find the same node.
    pub(crate) fn subnet(&self) -> Subnet {
        match self {
            Sought::Node(id) => id.subnet(),
            Sought::Subnet(subnet) => *subnet,
            Sought::Key(key) => key.id().subnet(),
        }
    }

    /// Whether `key` is the node sought: its leading bits are those the identifier or the subnet
    /// carries (spec 001, FR-011), or it is the key sought.
    pub(crate) fn matches(&self, key: &PublicKey) -> bool {
        match self {
            Sought::Node(id) => id.partial_key().matches(key),
            Sought::Subnet(subnet) => subnet.partial_key().matches(key),
            Sought::Key(sought) => sought == key,
        }
    }
}

/// A reader of one message's bytes, refusing to read past the end.
struct Reader<'a> {
    /// The bytes not read yet.
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    /// The next `count` bytes.
    fn take(&mut self, count: usize) -> Result<&'a [u8], Garbled> {
        if self.rest.len() < count {
            return Err(Garbled::Cut);
        }
        let (taken, rest) = self.rest.split_at(count);
        self.rest = rest;
        Ok(taken)
    }

    /// The next `N` bytes, as an array.
    fn array<const N: usize>(&mut self) -> Result<[u8; N], Garbled> {
        let mut array = [0u8; N];
        array.copy_from_slice(self.take(N)?);
        Ok(array)
    }

    /// The next byte.
    fn byte(&mut self) -> Result<u8, Garbled> {
        Ok(self.array::<1>()?[0])
    }

    /// The next eight bytes, as a number.
    fn number(&mut self) -> Result<u64, Garbled> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    /// The next 32 bytes, as a key cygnus takes.
    fn key(&mut self) -> Result<PublicKey, Garbled> {
        let key = PublicKey::from_bytes(self.array()?);
        match key.refusal() {
            Some(_) => Err(Garbled::Key),
            None => Ok(key),
        }
    }

    /// Whatever is left: nothing, or the message ran on past its end.
    fn end(&self) -> Result<(), Garbled> {
        if self.rest.is_empty() { Ok(()) } else { Err(Garbled::Long) }
    }
}

/// A root's announcement, as a link passes it on: the root, its sequence and its signature, and the
/// path from the root to the sender — the root's child first, the sender last, empty from the root.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Announcement {
    /// The root.
    pub(crate) root: PublicKey,
    /// The root's sequence, which grows with each announcement.
    pub(crate) sequence: u64,
    /// The root's signature of its key and sequence.
    pub(crate) signature: [u8; 64],
    /// The path from the root to the sender.
    pub(crate) path: Vec<PublicKey>,
}

/// The bytes a root signs: the context, its key, its sequence.
fn root_statement(root: &PublicKey, sequence: u64) -> Vec<u8> {
    let mut bytes = ROOT_CONTEXT.to_vec();
    bytes.extend_from_slice(&root.to_bytes());
    bytes.extend_from_slice(&sequence.to_be_bytes());
    bytes
}

impl Announcement {
    /// The announcement of the node `credentials` prove, as a root, at `sequence`.
    pub(crate) fn signed(credentials: &Credentials, sequence: u64) -> Announcement {
        let root = credentials.public_key();
        let signature = credentials.sign(&root_statement(&root, sequence));
        Announcement { root, sequence, signature, path: Vec::new() }
    }

    /// Whether the root's signature verifies.
    pub(crate) fn verifies(&self) -> bool {
        self.root.verifies(&root_statement(&self.root, self.sequence), &self.signature)
    }

    /// The announcement's bytes after its kind.
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.root.to_bytes());
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&self.signature);
        out.push(u8::try_from(self.path.len()).unwrap_or(u8::MAX));
        for key in &self.path {
            out.extend_from_slice(&key.to_bytes());
        }
    }

    /// The announcement `reader` holds, its path at most `HOPS` keys.
    fn decode(reader: &mut Reader<'_>) -> Result<Announcement, Garbled> {
        let root = reader.key()?;
        let sequence = reader.number()?;
        let signature = reader.array()?;
        let length = usize::from(reader.byte()?);
        if length > HOPS {
            return Err(Garbled::Range { field: "path" });
        }
        let path = (0..length).map(|_| reader.key()).collect::<Result<Vec<_>, _>>()?;
        Ok(Announcement { root, sequence, signature, path })
    }
}

/// A node's record: its locators, the time they were signed and its key's signature (FR-007, FR-011).
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Record {
    /// The node's key, which signed it.
    pub(crate) key: PublicKey,
    /// When it was made, in microseconds since 1970.
    pub(crate) time: u64,
    /// Its IP addresses and ports.
    pub(crate) locators: Vec<SocketAddr>,
    /// Its relay, empty while it has none.
    pub(crate) relay: String,
    /// The key's signature of the context and every byte before it.
    signature: [u8; 64],
}

/// The bytes of a record before its signature: version, key, time, locators, relay.
fn record_body(key: &PublicKey, time: u64, locators: &[SocketAddr], relay: &str) -> Vec<u8> {
    let mut out = vec![RECORD];
    out.extend_from_slice(&key.to_bytes());
    out.extend_from_slice(&time.to_be_bytes());
    out.push(u8::try_from(locators.len()).unwrap_or(u8::MAX));
    for locator in locators {
        match locator.ip() {
            IpAddr::V4(ip) => {
                out.push(4);
                out.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                out.push(6);
                out.extend_from_slice(&ip.octets());
            }
        }
        out.extend_from_slice(&locator.port().to_be_bytes());
    }
    out.push(u8::try_from(relay.len()).unwrap_or(u8::MAX));
    out.extend_from_slice(relay.as_bytes());
    out
}

/// What a record signs: its context, then its body.
fn record_statement(body: &[u8]) -> Vec<u8> {
    let mut bytes = RECORD_CONTEXT.to_vec();
    bytes.extend_from_slice(body);
    bytes
}

/// One locator of a record, as `reader` holds it.
fn locator(reader: &mut Reader<'_>) -> Result<SocketAddr, Garbled> {
    let ip = match reader.byte()? {
        4 => IpAddr::V4(Ipv4Addr::from(reader.array::<4>()?)),
        6 => IpAddr::V6(Ipv6Addr::from(reader.array::<16>()?)),
        _ => return Err(Garbled::Range { field: "locator's family" }),
    };
    Ok(SocketAddr::new(ip, u16::from_be_bytes(reader.array()?)))
}

impl Record {
    /// The record of the node `credentials` prove: `locators` — the first sixteen — made at `time`.
    pub(crate) fn signed(credentials: &Credentials, time: u64, locators: &[SocketAddr]) -> Record {
        let key = credentials.public_key();
        let locators: Vec<SocketAddr> = locators.iter().take(LOCATORS).copied().collect();
        let signature = credentials.sign(&record_statement(&record_body(&key, time, &locators, "")));
        Record { key, time, locators, relay: String::new(), signature }
    }

    /// Whether the key's signature verifies over the record.
    pub(crate) fn verifies(&self) -> bool {
        let body = record_body(&self.key, self.time, &self.locators, &self.relay);
        self.key.verifies(&record_statement(&body), &self.signature)
    }

    /// The record's bytes.
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&record_body(&self.key, self.time, &self.locators, &self.relay));
        out.extend_from_slice(&self.signature);
    }

    /// The record `reader` holds: at most sixteen locators, a relay of at most 255 bytes of UTF-8.
    fn decode(reader: &mut Reader<'_>) -> Result<Record, Garbled> {
        if reader.byte()? != RECORD {
            return Err(Garbled::Range { field: "record's version" });
        }
        let key = reader.key()?;
        let time = reader.number()?;
        let count = usize::from(reader.byte()?);
        if count > LOCATORS {
            return Err(Garbled::Range { field: "record's locators" });
        }
        let locators = (0..count).map(|_| locator(reader)).collect::<Result<Vec<_>, _>>()?;
        let length = usize::from(reader.byte()?);
        if length > RELAY {
            return Err(Garbled::Range { field: "record's relay" });
        }
        let relay = std::str::from_utf8(reader.take(length)?).map_err(|_| Garbled::Range { field: "record's relay" })?.to_string();
        let signature = reader.array()?;
        Ok(Record { key, time, locators, relay, signature })
    }
}

/// What is sought, as `reader` holds it after its kind byte `kind`.
fn sought(kind: u8, reader: &mut Reader<'_>) -> Result<Sought, Garbled> {
    match kind {
        SEEKS_NODE => NodeId::from_bytes(reader.array()?).map(Sought::Node).map_err(|_| Garbled::Range { field: "identifier sought" }),
        SEEKS_SUBNET => Subnet::from_bytes(reader.array()?).map(Sought::Subnet).ok_or(Garbled::Range { field: "subnet sought" }),
        SEEKS_KEY => reader.key().map(Sought::Key),
        _ => Err(Garbled::Range { field: "what is sought" }),
    }
}

/// One message on a link.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum Message {
    /// The root, as the sender follows it.
    Announcement(Announcement),
    /// The subnets reachable through the sender, as it tells this end.
    Filter(Box<Filter>),
    /// A lookup, `hops` links from where it began.
    Lookup {
        /// Its identifier.
        id: u64,
        /// The links it took.
        hops: u8,
        /// What it seeks.
        sought: Sought,
    },
    /// The answer to the lookup `id`.
    Answer {
        /// The lookup's identifier.
        id: u64,
        /// The record of the node that answered.
        record: Record,
    },
}

impl Message {
    /// The message's bytes.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Message::Announcement(announcement) => {
                out.push(ANNOUNCEMENT);
                announcement.encode(&mut out);
            }
            Message::Filter(filter) => {
                out.push(FILTER);
                filter.encode(&mut out);
            }
            Message::Lookup { id, hops, sought } => {
                out.push(LOOKUP);
                out.extend_from_slice(&id.to_be_bytes());
                out.push(*hops);
                match sought {
                    Sought::Node(node) => {
                        out.push(SEEKS_NODE);
                        out.extend_from_slice(&node.to_bytes());
                    }
                    Sought::Subnet(subnet) => {
                        out.push(SEEKS_SUBNET);
                        out.extend_from_slice(&subnet.to_bytes());
                    }
                    Sought::Key(key) => {
                        out.push(SEEKS_KEY);
                        out.extend_from_slice(&key.to_bytes());
                    }
                }
            }
            Message::Answer { id, record } => {
                out.push(ANSWER);
                out.extend_from_slice(&id.to_be_bytes());
                record.encode(&mut out);
            }
        }
        out
    }

    /// The message `bytes` hold, read whole: at most `MESSAGE` bytes, nothing left over.
    pub(crate) fn decode(bytes: &[u8]) -> Result<Message, Garbled> {
        if bytes.len() > MESSAGE {
            return Err(Garbled::Long);
        }
        let mut reader = Reader { rest: bytes };
        let message = match reader.byte()? {
            ANNOUNCEMENT => Message::Announcement(Announcement::decode(&mut reader)?),
            FILTER => Message::Filter(Box::new(Filter::decode(reader.take(reader.rest.len())?)?)),
            LOOKUP => {
                let id = reader.number()?;
                let hops = reader.byte()?;
                if usize::from(hops) > HOPS {
                    return Err(Garbled::Range { field: "hops" });
                }
                let kind = reader.byte()?;
                Message::Lookup { id, hops, sought: sought(kind, &mut reader)? }
            }
            ANSWER => Message::Answer { id: reader.number()?, record: Record::decode(&mut reader)? },
            byte => return Err(Garbled::Kind { byte }),
        };
        reader.end()?;
        Ok(message)
    }
}
