//! # A member's record (spec 007, FR-011, FR-012, the table *The record*).
//!
//! Every member signs a record about itself: the network it is in, its key, the order the ordering gave
//! it, the locators it is reached at, the home relay it is found at and the relay server it runs, if
//! any (spec 013), and its chain to the network's root. It is a COSE_Sign1 message of
//! the type `cygnus-record-v1` ([`crate::cose`]), its claims in CBOR's deterministic form, every claim
//! known and written once, an empty list left out. Reading a record is strict and costs no signature:
//! the signature is checked apart, once the order shows the record is worth it (research R5).
//!
//! Pure: no lock, no I/O and no clock, on `core` and `alloc` (constitution, Principle XV).

#![warn(clippy::std_instead_of_core, clippy::std_instead_of_alloc)]

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::chain::{self, Chain};
use crate::cose::cbor::{self, Value};
use crate::cose::{self, Kind, SIGNATURE};
use crate::identity::{IdentityKey, PublicKey};
use crate::order::Order;
use crate::relay::{RelayRef, RelayUrl, MAX_HOME};

#[cfg(test)]
pub(crate) mod tests;

/// The most bytes a record handed in may be, checked before anything is read (FR-012).
pub const MAX_RECORD: usize = 65_536;

/// The most locators a record names.
pub const MAX_LOCATORS: usize = 16;

/// The record's type, in its protected header.
const TYPE: Kind = Kind { name: "cygnus-record-v1", wrong: "the type is not cygnus-record-v1" };

/// The claim of the network's root key.
const NETWORK: &str = "cy-network";

/// The claim of the member's key.
const KEY: &str = "cy-key";

/// The claim of the order.
const ORDER: &str = "cy-order";

/// The claim of the locators.
const LOCATORS: &str = "cy-locators";

/// The claim of the home relays.
const RELAYS: &str = "cy-relays";

/// The claim of the relay server the member runs.
const SERVES: &str = "cy-serves";

/// The claim of the member's chain.
const CHAIN: &str = "cy-chain";

/// The length of a key.
const KEY_LENGTH: usize = 32;

/// The length of an IPv4 locator: the address and the port.
const V4: usize = 4 + 2;

/// The length of an IPv6 locator: the address and the port.
const V6: usize = 16 + 2;

/// Why bytes are not a record.
///
/// A later release may add a kind.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Malformed {
    /// More bytes than a record may be.
    #[error("it is {size} bytes, over the {limit} a record may be")]
    TooLarge {
        /// Its size.
        size: usize,
        /// The bound.
        limit: usize,
    },
    /// A part not in the CBOR cygnus reads.
    #[error("its {part} is not in the CBOR cygnus reads: {reason}")]
    Encoding {
        /// The part: the envelope, the protected header, the claims.
        part: &'static str,
        /// Why.
        reason: &'static str,
    },
    /// Not a COSE_Sign1 message of its parts.
    #[error("{reason}")]
    Shape {
        /// Why.
        reason: &'static str,
    },
    /// Headers other than a record's.
    #[error("{reason}")]
    Header {
        /// Why.
        reason: &'static str,
    },
    /// A claim out of its form.
    #[error("its claim {claim}: {reason}")]
    Claim {
        /// The claim.
        claim: String,
        /// Why.
        reason: &'static str,
    },
    /// A key cygnus refuses.
    #[error("its {which} is refused: {reason}")]
    Key {
        /// Which key.
        which: &'static str,
        /// Why.
        reason: &'static str,
    },
    /// A chain that cannot be read.
    #[error("its chain cannot be read: {source}")]
    Chain {
        /// Why.
        #[source]
        source: chain::Error,
    },
}

/// What a node puts in its record (FR-011): exactly the claims of the table, and nothing else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Fields {
    /// The network's root key.
    pub(crate) network: PublicKey,
    /// The order the ordering gave.
    pub(crate) order: Order,
    /// The locators, at most [`MAX_LOCATORS`], each once, in their plain form.
    pub(crate) locators: Vec<SocketAddr>,
    /// The home relays it is at, at most [`MAX_HOME`], each once.
    pub(crate) relays: Vec<RelayRef>,
    /// The relay server it runs, if any.
    pub(crate) serves: Option<RelayUrl>,
    /// The node's chain to the root, the root's own key holding none.
    pub(crate) chain: Chain,
}

/// A record, read: what it says, and its bytes. A store the application plugs into the members' table
/// keeps records and gives them back (`crate::members::Store`); only `cygnus-core` judges one.
#[derive(Clone, PartialEq, Eq)]
pub struct Record {
    /// Its bytes, as read.
    bytes: Vec<u8>,
    /// The network's root key.
    network: PublicKey,
    /// The member's key, which signed it.
    key: PublicKey,
    /// Its order.
    order: Order,
    /// Where the member is reached.
    locators: Vec<SocketAddr>,
    /// The home relays it is at.
    relays: Vec<RelayRef>,
    /// The relay server it runs.
    serves: Option<RelayUrl>,
    /// The member's chain to the root.
    chain: Chain,
}

impl fmt::Debug for Record {
    /// The network, the key, the order, the locators, the relays and what it serves.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Record")
            .field("network", &self.network)
            .field("key", &self.key)
            .field("order", &self.order)
            .field("locators", &self.locators)
            .field("relays", &self.relays)
            .field("serves", &self.serves)
            .finish_non_exhaustive()
    }
}

/// A record read whose signature is not checked yet.
pub(crate) struct Unverified {
    /// What it says.
    record: Record,
    /// The signature structure its signature covers.
    signed: Vec<u8>,
    /// Its signature.
    signature: [u8; SIGNATURE],
}

/// The `N` bytes of the byte string `value`.
fn fixed<const N: usize>(value: &Value<'_>, wrong: &'static str) -> Result<[u8; N], &'static str> {
    let Value::Bytes(bytes) = value else {
        return Err("it is not a byte string");
    };
    <[u8; N]>::try_from(*bytes).map_err(|_| wrong)
}

/// The two numbers of the order `value`: an array of two unsigned integers.
fn order_of(value: &Value<'_>) -> Result<Order, &'static str> {
    match value {
        Value::Array(items) => match items.as_slice() {
            [Value::Unsigned(epoch), Value::Unsigned(count)] => Ok(Order::new(*epoch, *count)),
            _ => Err("it is not two unsigned integers"),
        },
        _ => Err("it is not an array"),
    }
}

/// Why `locator` is not one a member can be reached at: the port 0, an address unspecified or for many
/// hosts, or an IPv4 address mapped into IPv6, which is written as IPv4.
fn unreachable(locator: &SocketAddr) -> Option<&'static str> {
    let ip = locator.ip();
    if locator.port() == 0 {
        Some("a locator's port is 0")
    } else if ip.is_unspecified() || ip.is_multicast() || ip == IpAddr::V4(Ipv4Addr::BROADCAST) {
        Some("a locator's address is unspecified, multicast or broadcast")
    } else if matches!(ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some()) {
        Some("a locator's IPv4 address is mapped into IPv6, and is written as IPv4")
    } else {
        None
    }
}

/// The locator of `bytes`: an IPv4 address and a port, or an IPv6 address and a port, the port in
/// network order.
fn locator_of(bytes: &[u8]) -> Result<SocketAddr, &'static str> {
    let port = |at: usize| u16::from_be_bytes([bytes[at], bytes[at + 1]]);
    let locator = match bytes.len() {
        V4 => SocketAddr::new(IpAddr::V4(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3])), port(4)),
        V6 => {
            let mut octets = [0; 16];
            octets.copy_from_slice(&bytes[..16]);
            SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port(16))
        }
        _ => return Err("a locator is neither 6 bytes nor 18"),
    };
    match unreachable(&locator) {
        Some(reason) => Err(reason),
        None => Ok(locator),
    }
}

/// The bytes of `locator`: its address's octets, then its port in network order.
fn locator_bytes(locator: &SocketAddr) -> Vec<u8> {
    let mut bytes = match locator.ip() {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    };
    bytes.extend_from_slice(&locator.port().to_be_bytes());
    bytes
}

/// The locators a record of `locators` names (research R4): each in its plain form — an IPv4 address
/// mapped into IPv6 written as IPv4 —, those no member could reach left out, sorted, each once, the
/// first [`MAX_LOCATORS`]. The same addresses in any order make the same record.
pub(crate) fn written(locators: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut written: Vec<SocketAddr> = locators
        .iter()
        .map(|locator| SocketAddr::new(locator.ip().to_canonical(), locator.port()))
        .filter(|locator| unreachable(locator).is_none())
        .collect();
    written.sort_unstable();
    written.dedup();
    written.truncate(MAX_LOCATORS);
    written
}

/// The locators of `value`: an array, not empty — none is left out —, at most [`MAX_LOCATORS`], each a
/// byte string of a reachable locator, none twice.
fn locators_of(value: &Value<'_>) -> Result<Vec<SocketAddr>, &'static str> {
    let Value::Array(items) = value else {
        return Err("it is not an array");
    };
    if items.is_empty() {
        return Err("it is empty, and no locator is left out");
    }
    if items.len() > MAX_LOCATORS {
        return Err("it holds more than 16 locators");
    }
    let locators = items
        .iter()
        .map(|item| match item {
            Value::Bytes(bytes) => locator_of(bytes),
            _ => Err("a locator is not a byte string"),
        })
        .collect::<Result<Vec<SocketAddr>, _>>()?;
    let mut sorted = locators.clone();
    sorted.sort_unstable();
    if sorted.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err("a locator is there twice");
    }
    Ok(locators)
}

/// What the claims of a record say, read.
struct Claims<'a> {
    /// The network's root key.
    network: PublicKey,
    /// The member's key.
    key: PublicKey,
    /// The order.
    order: Order,
    /// The locators.
    locators: Vec<SocketAddr>,
    /// The home relays.
    relays: Vec<RelayRef>,
    /// The relay server it runs.
    serves: Option<RelayUrl>,
    /// The chain's bytes.
    chain: &'a [u8],
}

/// The relay URL of the text `value`, written in its canonical form ([`RelayUrl`]'s `Display`), so
/// that one record has one encoding.
fn url_of(value: &Value<'_>) -> Result<RelayUrl, &'static str> {
    let Value::Text(text) = value else {
        return Err("a relay's URL is not a text");
    };
    let url = RelayUrl::parse(text).map_err(|_| "a relay's URL cannot be read")?;
    if url.to_string() != *text {
        return Err("a relay's URL is not written in its canonical form");
    }
    Ok(url)
}

/// The home relays of `value`: an array, not empty — none is left out —, at most [`MAX_HOME`], each a
/// relay's key (32 bytes) or its URL (a text), none twice.
fn relays_of(value: &Value<'_>) -> Result<Vec<RelayRef>, &'static str> {
    let Value::Array(items) = value else {
        return Err("it is not an array");
    };
    if items.is_empty() {
        return Err("it is empty, and no relay is left out");
    }
    if items.len() > MAX_HOME {
        return Err("it names more than 4 relays");
    }
    let mut relays = Vec::with_capacity(items.len());
    for item in items {
        let relay = match item {
            Value::Bytes(_) => {
                let key = PublicKey::from_bytes(fixed::<KEY_LENGTH>(item, "a relay's key is not 32 bytes")?);
                if let Some(reason) = key.refusal() {
                    return Err(reason);
                }
                RelayRef::Key(key)
            }
            _ => RelayRef::Url(url_of(item)?),
        };
        if relays.contains(&relay) {
            return Err("a relay is there twice");
        }
        relays.push(relay);
    }
    Ok(relays)
}

/// The CBOR of `relay`, as [`relays_of`] reads it.
fn relay_value(relay: &RelayRef) -> Vec<u8> {
    match relay {
        RelayRef::Key(key) => cbor::bytes(&key.to_bytes()),
        RelayRef::Url(url) => cbor::text(&url.to_string()),
    }
}

/// The claims of the map `value`, each read by its row of the table *The record*, and any other claim
/// refused. The network, the key, the order and the chain are always there; the locators only when the
/// member has some. An error names the claim and why.
fn claims_of<'a>(value: &Value<'a>) -> Result<Claims<'a>, (String, &'static str)> {
    let Value::Map(entries) = value else {
        return Err(("set".to_string(), "the claims are not a map"));
    };
    let (mut network, mut key, mut order, mut chain, mut locators) = (None, None, None, None, Vec::new());
    let (mut relays, mut serves) = (Vec::new(), None);
    for (name, value) in entries {
        let named = |reason| (match name {
            Value::Text(text) => (*text).to_string(),
            _ => "of a key that is not a text".to_string(),
        }, reason);
        match name {
            Value::Text(NETWORK) => network = Some(PublicKey::from_bytes(fixed::<KEY_LENGTH>(value, "it is not 32 bytes").map_err(named)?)),
            Value::Text(KEY) => key = Some(PublicKey::from_bytes(fixed::<KEY_LENGTH>(value, "it is not 32 bytes").map_err(named)?)),
            Value::Text(ORDER) => order = Some(order_of(value).map_err(named)?),
            Value::Text(LOCATORS) => locators = locators_of(value).map_err(named)?,
            Value::Text(RELAYS) => relays = relays_of(value).map_err(named)?,
            Value::Text(SERVES) => serves = Some(url_of(value).map_err(named)?),
            Value::Text(CHAIN) => match value {
                Value::Bytes(bytes) => chain = Some(*bytes),
                _ => return Err(named("it is not a byte string")),
            },
            _ => return Err(named("the specification does not name it, and every claim is critical")),
        }
    }
    let missing = |claim: &str| (claim.to_string(), "it is missing");
    Ok(Claims {
        network: network.ok_or_else(|| missing(NETWORK))?,
        key: key.ok_or_else(|| missing(KEY))?,
        order: order.ok_or_else(|| missing(ORDER))?,
        locators,
        relays,
        serves,
        chain: chain.ok_or_else(|| missing(CHAIN))?,
    })
}

/// What a COSE fault says, as a record's.
fn malformed(fault: cose::Fault) -> Malformed {
    match fault {
        cose::Fault::Encoding(part, reason) => Malformed::Encoding { part, reason },
        cose::Fault::Shape(reason) => Malformed::Shape { reason },
        cose::Fault::Header(reason) => Malformed::Header { reason },
    }
}

impl Unverified {
    /// The record of `bytes`, read whole and strictly, with no signature checked: its bound; the envelope
    /// and its headers, exactly a record's; the claims, each known and in its bounds; the keys, each one
    /// cygnus accepts; the chain, read, its leaf the member's key, or none for the root itself.
    pub(crate) fn read(bytes: &[u8]) -> Result<Unverified, Malformed> {
        if bytes.len() > MAX_RECORD {
            return Err(Malformed::TooLarge { size: bytes.len(), limit: MAX_RECORD });
        }
        let opened = cose::open(bytes, &TYPE).map_err(malformed)?;
        let claims = claims_of(&opened.claims).map_err(|(claim, reason)| Malformed::Claim { claim, reason })?;
        let signature = opened.signature().map_err(malformed)?;
        if let Some(reason) = claims.network.refusal() {
            return Err(Malformed::Key { which: "network's root key", reason });
        }
        if let Some(reason) = claims.key.refusal() {
            return Err(Malformed::Key { which: "member's key", reason });
        }
        let chain = Chain::from_bytes(claims.chain).map_err(|source| Malformed::Chain { source })?;
        match chain.leaf() {
            Some(leaf) if leaf != claims.key => return Err(Malformed::Claim { claim: CHAIN.to_string(), reason: "its leaf is not the member's key" }),
            None if claims.key != claims.network => return Err(Malformed::Claim { claim: CHAIN.to_string(), reason: "it holds no link, and only the root itself has none" }),
            _ => {}
        }
        let Claims { network, key, order, locators, relays, serves, .. } = claims;
        let record = Record { bytes: bytes.to_vec(), network, key, order, locators, relays, serves, chain };
        Ok(Unverified { record, signed: opened.signed(), signature })
    }

    /// What the record says, its signature not checked.
    pub(crate) fn record(&self) -> &Record {
        &self.record
    }

    /// The record with `chain` in place of its own when the two are the same links: what is known of
    /// `chain`'s signatures — a chain a record held before carried — then comes with it, and none is
    /// checked again (`crate::chain`).
    pub(crate) fn reusing(mut self, chain: &Chain) -> Unverified {
        if self.record.chain == *chain {
            self.record.chain = chain.clone();
        }
        self
    }

    /// The record, when its signature verifies strictly under the key it names (RFC 8032 §5.1.7).
    pub(crate) fn verified(self) -> Option<Record> {
        self.record.key.verifies(&self.signed, &self.signature).then_some(self.record)
    }
}

impl Record {
    /// The record of `bytes`, which a store kept, read whole and strictly as any record is read, its
    /// signature not checked: what a store that keeps bytes gives back. The members' table judges every
    /// record a store holds when the node starts (spec 007, FR-021), and trusts after that only the
    /// records it put in.
    pub fn from_stored(bytes: &[u8]) -> Result<Record, Malformed> {
        Unverified::read(bytes).map(|unverified| unverified.record)
    }

    /// The record of `fields`, signed by `key`: the bytes a node offers (FR-011). Its locators are
    /// written as [`written`] gives them; none is left out.
    pub(crate) fn sign(fields: &Fields, key: &IdentityKey) -> Vec<u8> {
        let mut claims = alloc::vec![
            (cbor::text(NETWORK), cbor::bytes(&fields.network.to_bytes())),
            (cbor::text(KEY), cbor::bytes(&key.public_key().to_bytes())),
            (cbor::text(ORDER), cbor::array(&[cbor::unsigned(fields.order.epoch), cbor::unsigned(fields.order.count)])),
            (cbor::text(CHAIN), cbor::bytes(&fields.chain.to_bytes())),
        ];
        let locators: Vec<Vec<u8>> = written(&fields.locators).iter().map(|locator| cbor::bytes(&locator_bytes(locator))).collect();
        if !locators.is_empty() {
            claims.push((cbor::text(LOCATORS), cbor::array(&locators)));
        }
        if !fields.relays.is_empty() {
            let relays: Vec<Vec<u8>> = fields.relays.iter().map(relay_value).collect();
            claims.push((cbor::text(RELAYS), cbor::array(&relays)));
        }
        if let Some(url) = &fields.serves {
            claims.push((cbor::text(SERVES), cbor::text(&url.to_string())));
        }
        cose::sign(&TYPE, claims, key)
    }

    /// The record of `fields`, signed by `key`, as a reader would read it back: what a node keeps of its
    /// own record.
    pub(crate) fn signed(fields: &Fields, key: &IdentityKey) -> Record {
        let chain = fields.chain.clone();
        let (relays, serves) = (fields.relays.clone(), fields.serves.clone());
        Record { bytes: Record::sign(fields, key), network: fields.network, key: key.public_key(), order: fields.order, locators: written(&fields.locators), relays, serves, chain }
    }

    /// Its bytes, as read.
    pub fn to_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The network's root key it names.
    pub fn network(&self) -> PublicKey {
        self.network
    }

    /// The member's key.
    pub fn key(&self) -> PublicKey {
        self.key
    }

    /// Its order.
    pub fn order(&self) -> Order {
        self.order
    }

    /// Where the member is reached.
    pub fn locators(&self) -> &[SocketAddr] {
        &self.locators
    }

    /// The home relays the member is found at: one on iroh as released (spec 013, FR-002).
    pub fn relays(&self) -> &[RelayRef] {
        &self.relays
    }

    /// The relay server the member runs, if any: where it serves, proving the key that signed the
    /// record (spec 013, FR-001).
    pub fn serves(&self) -> Option<&RelayUrl> {
        self.serves.as_ref()
    }

    /// The member's chain to the root.
    pub fn chain(&self) -> &Chain {
        &self.chain
    }
}
