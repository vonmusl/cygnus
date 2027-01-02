//! # Relays, the peer's side (spec 013).
//!
//! A relay carries what two peers send each other when no direct path joins them, and keeps a node
//! reachable when nothing can reach it directly. The wire is iroh's own, unchanged (FR-015): any stock
//! iroh relay serves a cygnus node.
//!
//! A node keeps two lists:
//! - its **home relays**: up to [`MAX_HOME`] candidates, those its configuration declares, then those
//!   its network announces. The transport keeps the node connected at one of them, the nearest by its
//!   own measure, and moves it when that one is lost. Its record names that relay (FR-002).
//! - its **dial relays**: those it may go through to reach others. When it declares none, its home
//!   relays.
//!
//! The application may replace the declared relays while the endpoint runs (FR-017), and see how the
//! node reaches each home candidate, in the transport's reports ([`Report`], FR-018). A node that only
//! measures ([`Relays::measure`]) names no relay in its record (FR-019).
//!
//! A relay is declared by its URL and how it is checked ([`Check`]):
//! - by the Ed25519 key it proves: its certificate's key must be that key and must sign the handshake,
//!   and nothing else the certificate says is read;
//! - or under the Web PKI, as a stock relay that applies none of the network's rules (FR-011).
//!
//! A relay the network announces is a member whose chain grants it the role `relay`, whose record says
//! where it serves, and which the admission policy allows in the direction `relay` (FR-001). It is
//! checked by the key that signed that record. Any other relay fails its TLS check.
//!
//! This module reads URLs itself, strictly, and holds what a node knows of relays ([`known`]). Only the
//! process-wide registry ([`registry`]) uses `std`. The certificate check sits in `crate::tls`, and the
//! transport's own relay map in `crate::transport`.
//!
//! Pure but for `registry`: no lock, no I/O and no clock, on `core` and `alloc` (constitution,
//! Principle XV).

#![warn(clippy::std_instead_of_core, clippy::std_instead_of_alloc)]

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use core::time::Duration;

use crate::identity::PublicKey;

pub(crate) mod known;
pub(crate) mod registry;

#[cfg(test)]
mod tests;

/// The most home relays a node takes, declared and announced together (the table *Limits*).
pub const MAX_HOME: usize = 4;

/// The most dial relays a node declares.
pub const MAX_DIAL: usize = 16;

/// The most bytes a relay's URL may be.
pub const MAX_URL: usize = 256;

/// The port of an `https` URL that names none.
const HTTPS: u16 = 443;

/// The longest DNS name, without its final dot (RFC 1035 §2.3.4).
const MAX_NAME: usize = 253;

/// The longest label of a DNS name.
const MAX_LABEL: usize = 63;

/// The host of a relay's URL: a DNS name, in lowercase and without a final dot, or an IP address.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[expect(clippy::exhaustive_enums, reason = "closed by its nature: a host is a name or an IP address")]
pub enum Host {
    /// A DNS name.
    Name(String),
    /// An IP address.
    Ip(IpAddr),
}

impl fmt::Display for Host {
    /// The name, or the address, an IPv6 one in brackets as a URL writes it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Host::Name(name) => f.write_str(name),
            Host::Ip(IpAddr::V6(ip)) => write!(f, "[{ip}]"),
            Host::Ip(ip) => write!(f, "{ip}"),
        }
    }
}

/// A relay's URL: `https`, a host, a port, and nothing else — no user, no path but `/`, no query, no
/// fragment —, at most [`MAX_URL`] bytes. Two URLs are the same relay when their canonical forms are
/// equal: the scheme and the name in lowercase, the final dot of a name dropped, the port left out when
/// it is 443.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RelayUrl {
    /// The host.
    host: Host,
    /// The port.
    port: u16,
}

impl RelayUrl {
    /// The relay URL `text` reads as, read strictly.
    pub fn parse(text: &str) -> Result<RelayUrl, Error> {
        let refused = |why| Error::Url { url: shown(text), why };
        if text.len() > MAX_URL {
            return Err(refused("it is longer than 256 bytes"));
        }
        if !text.is_ascii() || text.bytes().any(|byte| byte.is_ascii_control() || byte == b' ') {
            return Err(refused("it holds a character a URL does not"));
        }
        let Some(rest) = strip_prefix_ignoring_case(text, "https://") else {
            return Err(refused("it is not an https URL"));
        };
        let authority = rest.strip_suffix('/').unwrap_or(rest);
        if authority.contains(['/', '?', '#']) {
            return Err(refused("it holds a path, a query or a fragment"));
        }
        if authority.contains('@') {
            return Err(refused("it holds a user"));
        }
        let (host, port) = match authority.strip_prefix('[') {
            Some(bracketed) => {
                let (ip, after) = bracketed.split_once(']').ok_or_else(|| refused("its IPv6 address has no closing bracket"))?;
                let ip: Ipv6Addr = ip.parse().map_err(|_| refused("its IPv6 address cannot be read"))?;
                let port = match after {
                    "" => None,
                    port => Some(port.strip_prefix(':').ok_or_else(|| refused("its port is not after a colon"))?),
                };
                (Host::Ip(IpAddr::V6(ip)), port)
            }
            None => {
                let (host, port) = match authority.split_once(':') {
                    Some((host, port)) => (host, Some(port)),
                    None => (authority, None),
                };
                let host = match host.parse::<Ipv4Addr>() {
                    Ok(ip) => Host::Ip(IpAddr::V4(ip)),
                    Err(_) => Host::Name(name(host).map_err(refused)?),
                };
                (host, port)
            }
        };
        let port = match port {
            None => HTTPS,
            Some(port) if port.is_empty() || port.len() > 5 || !port.bytes().all(|byte| byte.is_ascii_digit()) => {
                return Err(refused("its port is not a number"));
            }
            Some(port) => match port.parse::<u16>() {
                Ok(0) | Err(_) => return Err(refused("its port is not between 1 and 65535")),
                Ok(port) => port,
            },
        };
        Ok(RelayUrl { host, port })
    }

    /// Its host.
    pub fn host(&self) -> &Host {
        &self.host
    }

    /// Its port.
    pub fn port(&self) -> u16 {
        self.port
    }
}

impl fmt::Display for RelayUrl {
    /// Its canonical form: `https://`, the host, and the port when it is not 443.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.port {
            HTTPS => write!(f, "https://{}", self.host),
            port => write!(f, "https://{}:{port}", self.host),
        }
    }
}

/// `text` without `prefix`, matched in any case.
fn strip_prefix_ignoring_case<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix).then(|| &text[prefix.len()..])
}

/// The DNS name `host`, in lowercase and without its final dot: labels of letters, digits and hyphens,
/// none empty, none over 63 bytes, none starting or ending with a hyphen, at most 253 bytes in all.
fn name(host: &str) -> Result<String, &'static str> {
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() {
        return Err("it names no host");
    }
    if host.len() > MAX_NAME {
        return Err("its host is longer than a DNS name may be");
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > MAX_LABEL {
            return Err("a label of its host is empty or longer than 63 bytes");
        }
        if label.starts_with('-') || label.ends_with('-') || !label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-') {
            return Err("its host is not a DNS name");
        }
    }
    Ok(host.to_ascii_lowercase())
}

/// `text` as an error may show it: its first 256 bytes at most, cut at a character's boundary.
fn shown(text: &str) -> String {
    let mut end = text.len().min(MAX_URL);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

/// How a relay's TLS certificate is checked.
///
/// A later release may add a kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Check {
    /// By this Ed25519 key alone: the certificate's key must be it and must sign the handshake; its
    /// names, its issuer and its dates are not read.
    Key(PublicKey),
    /// Under the Web PKI, with the roots the transport embeds: a stock relay, which applies none of the
    /// network's rules (FR-011).
    WebPki,
}

/// A relay the configuration declares: where it serves, and how it is checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Relay {
    /// Its URL.
    pub url: RelayUrl,
    /// How its certificate is checked.
    pub check: Check,
}

impl Relay {
    /// How a record names it: by its key when it is checked by one, by its URL otherwise.
    pub fn reference(&self) -> RelayRef {
        match self.check {
            Check::Key(key) => RelayRef::Key(key),
            Check::WebPki => RelayRef::Url(self.url.clone()),
        }
    }
}

/// The relays an endpoint's configuration declares (spec 005, FR-001). None by default: the node is
/// found at no relay but those its network announces, and reaches others through none but those.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Relays {
    /// Its home relays, at most [`MAX_HOME`], in the order of preference the configuration gives.
    pub home: Vec<Relay>,
    /// Its dial relays, at most [`MAX_DIAL`]; `None` takes the home relays.
    pub dial: Option<Vec<Relay>>,
    /// Whether the node only measures its home candidates (FR-019): its record names none of them, so
    /// that no member looks for it at a relay. The transport as released still keeps it connected at
    /// the nearest (spec 013, AD-02).
    pub measure: bool,
}

impl Relays {
    /// Whether the lists are within their bounds, no URL is in a list twice, and no URL is declared with
    /// two checks; the first refusal otherwise, naming the list and the relay.
    pub fn validate(&self) -> Result<(), Error> {
        let refused = |list, url: &RelayUrl, why| Err(Error::Declare { list, url: url.to_string(), why });
        if let Some(extra) = self.home.get(MAX_HOME) {
            return refused("relays.home", &extra.url, "a node takes at most 4 home relays");
        }
        if let Some(extra) = self.dial.as_deref().and_then(|dial| dial.get(MAX_DIAL)) {
            return refused("relays.dial", &extra.url, "a node declares at most 16 dial relays");
        }
        for (list, relays) in [("relays.home", self.home.as_slice()), ("relays.dial", self.dial.as_deref().unwrap_or_default())] {
            for (at, relay) in relays.iter().enumerate() {
                if relays[..at].iter().any(|other| other.url == relay.url) {
                    return refused(list, &relay.url, "it is in the list twice");
                }
            }
        }
        let all: Vec<&Relay> = self.home.iter().chain(self.dial.iter().flatten()).collect();
        for relay in &all {
            if all.iter().any(|other| other.url == relay.url && other.check != relay.check) {
                return refused("relays", &relay.url, "it is declared with two checks");
            }
        }
        Ok(())
    }

    /// The dial relays: those declared, or the home relays when none is.
    pub fn dial(&self) -> &[Relay] {
        self.dial.as_deref().unwrap_or(&self.home)
    }
}

/// How a member's record names a relay (spec 007, `cy-relays`): by the key it proves, or by its URL
/// for a relay checked under the Web PKI.
///
/// A later release may add a kind.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum RelayRef {
    /// A relay checked by its key.
    Key(PublicKey),
    /// A relay checked under the Web PKI.
    Url(RelayUrl),
}

impl fmt::Display for RelayRef {
    /// The relay of node `key`, or the relay at the URL.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RelayRef::Key(key) => write!(f, "the relay of node {key}"),
            RelayRef::Url(url) => write!(f, "the relay at {url}"),
        }
    }
}

/// A relay as the application is shown it: where, the key it proves when it is pinned, and whether it
/// applies the network's rules — only a member of the network that holds the role `relay` does; a
/// stock relay applies none (FR-011).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayInfo {
    /// Its URL.
    pub url: RelayUrl,
    /// The key it proves, when it is checked by one.
    pub key: Option<PublicKey>,
    /// Whether it applies the network's rules.
    pub rules: bool,
}

/// How the node reaches one of its home candidates, in one report of the transport (FR-018): the
/// round trip of each probe that got an answer — over UDP on IPv4, over UDP on IPv6, over HTTPS —, none
/// for a probe that got none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reached {
    /// The relay.
    pub relay: RelayInfo,
    /// The round trip over UDP on IPv4.
    pub ipv4: Option<Duration>,
    /// The round trip over UDP on IPv6.
    pub ipv6: Option<Duration>,
    /// The round trip over HTTPS.
    pub https: Option<Duration>,
}

impl Reached {
    /// Whether any probe reached the relay.
    pub fn reached(&self) -> bool {
        self.latency().is_some()
    }

    /// Whether a probe reached it over UDP, on either family: `false` for a relay reached over HTTPS
    /// alone, through a network that refuses UDP.
    pub fn udp(&self) -> bool {
        self.ipv4.is_some() || self.ipv6.is_some()
    }

    /// The least round trip of its probes, when one reached it.
    pub fn latency(&self) -> Option<Duration> {
        [self.ipv4, self.ipv6, self.https].into_iter().flatten().min()
    }
}

/// One report of the transport (FR-018): each home candidate, in the node's order, and how the node
/// reached it. A candidate the transport had not yet probed is reported unreached.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// The home candidates.
    pub relays: Vec<Reached>,
}

impl Report {
    /// The candidates reached.
    pub fn reached(&self) -> impl Iterator<Item = &Reached> {
        self.relays.iter().filter(|relay| relay.reached())
    }
}

/// Why a relay was refused or could not be used (FR-014): the operation, the relay, the cause.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Text that is not a relay's URL.
    #[error("reading the relay URL {url:?} failed: {why}")]
    Url {
        /// The text, at most its first 256 bytes.
        url: String,
        /// Why.
        why: &'static str,
    },
    /// A relay the configuration declares that cannot be taken.
    #[error("declaring the relay {url} in {list} failed: {why}")]
    Declare {
        /// The list, as the TOML form names it.
        list: &'static str,
        /// The relay.
        url: String,
        /// Why.
        why: &'static str,
    },
    /// A relay another endpoint of the same key already uses in this process (FR-012).
    #[error("registering node {key} at the relay {url} failed: another endpoint of the same key uses it, and a relay holds one connection per key")]
    Shared {
        /// The relay.
        url: RelayUrl,
        /// The key.
        key: PublicKey,
    },
    /// A relay the network announces that the node's policy does not allow (FR-001).
    #[error("judging the relay {url} that node {key} announces failed: {refused}")]
    Judged {
        /// The member that serves it.
        key: PublicKey,
        /// Where.
        url: RelayUrl,
        /// The policy's refusal.
        #[source]
        refused: crate::admission::Refused,
    },
    /// A member that announces a relay its chain does not grant it to serve (FR-001).
    #[error("taking the relay {url} that node {key} announces failed: its chain does not grant it the role relay")]
    NotRelay {
        /// The member.
        key: PublicKey,
        /// Where it says it serves.
        url: RelayUrl,
    },
    /// A relay's certificate refused at its handshake (FR-001, FR-014): the node does not go through it.
    #[error("checking the certificate of the relay at {host} failed: {why}")]
    Certificate {
        /// The host it was reached at.
        host: String,
        /// Why.
        why: &'static str,
    },
    /// A peer no locator of which answered — or with none —, and whose relays are none this node may
    /// dial through.
    #[error("choosing a relay to reach node {key} failed: its relays ({peer}) are none of this node's dial relays ({dial}), and no locator of it answered")]
    Unreachable {
        /// The peer.
        key: PublicKey,
        /// The relays its record names.
        peer: Listed<RelayRef>,
        /// This node's dial relays.
        dial: Listed<RelayUrl>,
    },
}

/// Items an error lists, written one after another, or "none".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed<T>(pub Vec<T>);

impl<T: fmt::Display> fmt::Display for Listed<T> {
    /// Each item, separated by commas; "none" when there is none.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            return f.write_str("none");
        }
        for (at, item) in self.0.iter().enumerate() {
            if at > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{item}")?;
        }
        Ok(())
    }
}
