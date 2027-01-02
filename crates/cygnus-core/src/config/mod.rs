//! # The configuration cygnus is handed (spec 005).
//!
//! cygnus persists nothing and reads no configuration on its own: the application hands it filled-in
//! structures. [`Options`] are the endpoint's — every one with a good, recommended default, documented
//! where it is declared (FR-003) —; [`Config`] adds what has no safe default, the identity's key and
//! chain, and the admission: the revocations and the access rules, cygnus's default policy, which
//! admit no one until a rule allows (`crate::access`), and the whitelist, a policy of its own, empty
//! unless given (`crate::lists`). A configuration is validated whole before any of it is used (FR-002).
//! With the `toml` feature, [`Config::from_toml`] reads the same structures from TOML text the
//! application hands it, without opening any file (FR-004).

#[cfg(feature = "toml")]
mod toml;

use std::net::{Ipv6Addr, SocketAddr};
use std::time::Duration;

use crate::access::Access;
use crate::identity::PublicKey;
use crate::lists::Whitelist;
use crate::members::MAX_LOCATORS;
use crate::relay::{Relay, RelayUrl, Relays, MAX_HOME};
use crate::tls::Credentials;

/// The port an endpoint listens on by default. Only a fallback: every endpoint may listen
/// on a port of its own, and the recommended practice is for each project built on cygnus — or each node
/// — to choose a random port as its convention.
pub const DEFAULT_PORT: u16 = 7523;

/// The most versions a dialing end offers.
pub const VERSIONS: usize = 16;

/// The receive windows of a connection: what the peer may have sent and this end not yet read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    /// Bytes on the whole connection; 1 MiB by default.
    pub connection: u32,
    /// Bytes on one stream; 256 KiB by default.
    pub stream: u32,
}

impl Default for Window {
    /// 1 MiB per connection, 256 KiB per stream.
    fn default() -> Window {
        Window { connection: 1024 * 1024, stream: 256 * 1024 }
    }
}

/// The least room for datagrams waiting to be sent: a datagram never exceeds a UDP payload, so one
/// always fits, and a send that waits for room always gets it.
pub const DATAGRAMS_OUT: usize = 64 * 1024;

/// The transport's heartbeat: every connection, and each of its paths, hears from the endpoint this
/// often (spec 004, FR-015), so the idle time must be longer.
pub const HEARTBEAT: Duration = Duration::from_secs(5);

/// The endpoint's options. Every one has a recommended default ([`Options::default`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    /// Where the endpoint listens; `[::]:7523` by default (every address of the host).
    pub listen: SocketAddr,
    /// The application protocol both ends name; `cygnus` by default.
    pub alpn: Vec<u8>,
    /// The versions of the protocol spoken, newest first, 1 to [`VERSIONS`]; `[1]` by default.
    pub versions: Vec<u16>,
    /// The ceiling of one message on a stream; 4 MiB by default.
    pub message: usize,
    /// The connections the endpoint holds, those opening included; 64 by default.
    pub connections: usize,
    /// The streams the peer may keep open at once on one connection, admission's apart; 16 by default.
    pub streams: u8,
    /// The one-way streams the peer may keep open at once on one connection; 32 by default, 0 for none
    /// (spec 004, FR-010).
    pub one_way: u8,
    /// The bytes of datagrams received and not yet taken a connection holds; 1 MiB by default.
    pub datagrams: usize,
    /// The bytes of datagrams given and not yet sent a connection holds; 1 MiB by default, and at least
    /// [`DATAGRAMS_OUT`], so the largest datagram always fits (spec 004, FR-012).
    pub datagrams_out: usize,
    /// The receive windows.
    pub window: Window,
    /// The time to dial or accept: the handshake and admission; 10 s by default.
    pub opening: Duration,
    /// With nothing received for this long, a connection ends; 30 s by default, and always longer than
    /// the [`HEARTBEAT`].
    pub idle: Duration,
    /// Whether the endpoint asks the local router to map its port; off by default, for it tells the
    /// router the node is there (spec 004, FR-027, FR-035).
    pub port_mapping: bool,
    /// The network the endpoint asks to be admitted to, by its root's key (spec 004, FR-004); by
    /// default none, which asks for the root the endpoint's chain ends at — the issuer of its last link,
    /// or its own key when it has no link.
    pub network: Option<PublicKey>,
    /// Whether the endpoint serves the members' protocol, which carries its network's records and
    /// revocation lists for the replication the application plugs in (spec 007, FR-001); off by default.
    pub members: bool,
    /// The members' protocol's name, as both ends name it in the handshake with its version (spec 007,
    /// FR-002); `cygnus-members` by default, never the application protocol's.
    pub members_alpn: Vec<u8>,
    /// How the endpoint finds a peer dialed by its key alone (spec 004, FR-025).
    pub found: Found,
    /// The relays it is found at and those it reaches others through (spec 013, FR-001, FR-002); none
    /// by default: the node uses no relay but those its network announces and a rule allows.
    pub relays: Relays,
    /// The relay server the node runs, which its record announces (spec 013, FR-001); none by default.
    pub serves: Option<RelayUrl>,
    /// Whether the endpoint speaks the introduction protocol, and what it takes of it (spec 013, FR-020
    /// to FR-024); off by default.
    pub introductions: Introductions,
}

/// What an endpoint does of introductions (spec 005, FR-007; spec 013, FR-020 to FR-024): whether it
/// speaks the protocol — to ask an introducer, to be one, or to take introductions —, under which name,
/// and, for a member that takes introductions, the relays it may go to for them, how long an
/// introduction waits, and how many it holds at once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Introductions {
    /// Whether the endpoint speaks the introduction protocol; off by default.
    pub speaks: bool,
    /// The protocol's name, as both ends name it in the handshake with its version; `cygnus-introduce`
    /// by default, never the application protocol's nor the members'.
    pub alpn: Vec<u8>,
    /// The relays the node may go to for an introduction, at most [`MAX_HOME`]; none by default, and
    /// with none it takes no introduction. A node that takes introductions declares no home relay of
    /// its own, and does not only measure.
    pub relays: Vec<Relay>,
    /// How long an introduction waits for its answer, and then for its dial; 30 s by default, from
    /// [`Introductions::SHORTEST`] to [`Introductions::LONGEST`].
    pub wait: Duration,
    /// How many introductions the node holds at once, all at one relay; 16 by default, 1 to
    /// [`Introductions::MOST`].
    pub held: u8,
}

impl Introductions {
    /// The shortest wait.
    pub const SHORTEST: Duration = Duration::from_secs(1);

    /// The longest wait.
    pub const LONGEST: Duration = Duration::from_secs(300);

    /// The most introductions a node holds at once.
    pub const MOST: u8 = 64;

    /// Whether the node takes introductions: it speaks the protocol and lists relays for them.
    pub fn takes(&self) -> bool {
        self.speaks && !self.relays.is_empty()
    }
}

impl Default for Introductions {
    /// The protocol not spoken; its name `cygnus-introduce`, no relay, a wait of 30 s, 16 at once.
    fn default() -> Introductions {
        Introductions { speaks: false, alpn: crate::introduce::ALPN.to_vec(), relays: Vec::new(), wait: Duration::from_secs(30), held: 16 }
    }
}

/// How the endpoint finds a peer dialed by its key alone, with no locator given (spec 004, FR-025;
/// spec 005, FR-001).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    /// Whether the dial reads the members' table (spec 007, FR-010); on by default.
    pub records: bool,
    /// The peers the configuration names, each with its locators; none by default.
    pub peers: Vec<Named>,
}

impl Default for Found {
    /// The members' table read, no peer named.
    fn default() -> Found {
        Found { records: true, peers: Vec::new() }
    }
}

/// A peer the configuration names: its key, and where it is reached.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Named {
    /// Its key.
    pub key: PublicKey,
    /// Its locators, 1 to [`MAX_LOCATORS`].
    pub locators: Vec<SocketAddr>,
}

/// The most peers a configuration names.
pub const MAX_NAMED: usize = 4096;

impl Default for Options {
    /// The recommended options (research R7 of feature 001).
    fn default() -> Options {
        Options {
            listen: SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), DEFAULT_PORT),
            alpn: b"cygnus".to_vec(),
            versions: vec![1],
            message: 4 * 1024 * 1024,
            connections: 64,
            streams: 16,
            one_way: 32,
            datagrams: 1024 * 1024,
            datagrams_out: 1024 * 1024,
            window: Window::default(),
            opening: Duration::from_secs(10),
            idle: Duration::from_secs(30),
            port_mapping: false,
            network: None,
            members: false,
            members_alpn: b"cygnus-members".to_vec(),
            found: Found::default(),
            relays: Relays::default(),
            serves: None,
            introductions: Introductions::default(),
        }
    }
}

/// What went wrong with a configuration.
///
/// A later release may add a kind.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// An option is out of its bounds.
    #[error("validating the configuration failed: {path} = {value}: {reason}")]
    Invalid {
        /// The option's path, as the TOML form names it.
        path: &'static str,
        /// The value given.
        value: String,
        /// The bound or the reason.
        reason: &'static str,
    },
    /// The chain of `[identity]` cannot be read (spec 002, FR-011; spec 005, FR-004).
    #[error("validating the configuration failed: identity.chain: {why}")]
    Chain {
        /// Why.
        why: crate::chain::Error,
    },
    /// A rule, a selector or a network of `[access]` cannot be read (spec 003).
    #[error("validating the configuration failed: {path}: {source}")]
    Access {
        /// Where.
        path: &'static str,
        /// Why.
        #[source]
        source: crate::access::Error,
    },
    /// A relay of `[relays]` or `[endpoint] serves` that cannot be taken (spec 013).
    #[error("validating the configuration failed: {source}")]
    Relay {
        /// Why.
        #[source]
        source: crate::relay::Error,
    },
    /// TOML text could not be read.
    #[error("reading the configuration failed at {path} (line {line}): {reason}")]
    Toml {
        /// The key's path, when known.
        path: String,
        /// The line, when known (0 otherwise).
        line: usize,
        /// Why.
        reason: String,
    },
}

impl Options {
    /// Whether the peers named are within their bounds: at most [`MAX_NAMED`], each key once and one
    /// cygnus accepts, each with 1 to [`MAX_LOCATORS`] locators.
    fn found_validate(&self) -> Result<(), Error> {
        let invalid = |value: String, reason| Err(Error::Invalid { path: "found.peers", value, reason });
        let peers = &self.found.peers;
        if peers.len() > MAX_NAMED {
            return invalid(peers.len().to_string(), "at most 4 096 peers");
        }
        for (at, peer) in peers.iter().enumerate() {
            if let Some(reason) = peer.key.refusal() {
                return invalid(peer.key.to_string(), reason);
            }
            if peers[..at].iter().any(|other| other.key == peer.key) {
                return invalid(peer.key.to_string(), "a peer is named twice");
            }
            if peer.locators.is_empty() || peer.locators.len() > MAX_LOCATORS {
                return invalid(format!("{} locators", peer.locators.len()), "1 to 16 locators");
            }
        }
        Ok(())
    }

    /// Whether every option is within its bounds, naming the first that is not (FR-002).
    pub fn validate(&self) -> Result<(), Error> {
        let invalid = |path, value: String, reason| Err(Error::Invalid { path, value, reason });
        let len = self.versions.len();
        if len == 0 || len > VERSIONS {
            return invalid("endpoint.versions", format!("{:?}", self.versions), "1 to 16 versions are spoken");
        }
        for (at, version) in self.versions.iter().enumerate() {
            if self.versions[..at].contains(version) {
                return invalid("endpoint.versions", format!("{:?}", self.versions), "a version is named twice");
            }
        }
        if self.alpn.is_empty() || self.alpn.len() > 255 {
            return invalid("endpoint.alpn", String::from_utf8_lossy(&self.alpn).into_owned(), "1 to 255 bytes");
        }
        if self.streams == 0 {
            return invalid("endpoint.limits.streams", "0".to_string(), "the peer must be able to open a stream");
        }
        if self.connections == 0 {
            return invalid("endpoint.limits.connections", "0".to_string(), "at least one connection");
        }
        if self.message == 0 || self.message > u32::MAX as usize {
            return invalid("endpoint.limits.message", self.message.to_string(), "1 byte to 4 GiB, what a frame's length says");
        }
        if self.datagrams_out < DATAGRAMS_OUT {
            return invalid("endpoint.limits.datagrams-out", self.datagrams_out.to_string(), "64 KiB at least, so the largest datagram fits");
        }
        if self.window.connection == 0 || self.window.stream == 0 {
            return invalid("endpoint.windows", format!("{:?}", self.window), "a window of at least one byte");
        }
        if self.opening.is_zero() {
            return invalid("endpoint.timing.opening", "0s".to_string(), "some time, not none");
        }
        if self.idle <= HEARTBEAT {
            return invalid("endpoint.timing.idle", format!("{:?}", self.idle), "longer than the transport's heartbeat of 5 s");
        }
        if let Some(reason) = self.network.as_ref().and_then(PublicKey::refusal) {
            return invalid("endpoint.network", self.network.map(|key| key.to_string()).unwrap_or_default(), reason);
        }
        if self.members_alpn.is_empty() || self.members_alpn.len() > 255 {
            return invalid("endpoint.members-alpn", String::from_utf8_lossy(&self.members_alpn).into_owned(), "1 to 255 bytes");
        }
        if self.members_alpn == self.alpn {
            return invalid("endpoint.members-alpn", String::from_utf8_lossy(&self.members_alpn).into_owned(), "a name apart from the application protocol's");
        }
        self.found_validate()?;
        self.relays.validate().map_err(|source| Error::Relay { source })?;
        self.introductions_validate()
    }

    /// Whether what the endpoint does of introductions is within its bounds (spec 005, FR-007): a name
    /// apart from the other protocols', at most [`MAX_HOME`] relays, each once and checked one way, a
    /// wait and a ceiling within theirs, relays only on an endpoint that speaks the protocol and
    /// declares no home relay of its own nor only measures.
    fn introductions_validate(&self) -> Result<(), Error> {
        let invalid = |path, value: String, reason| Err(Error::Invalid { path, value, reason });
        let introductions = &self.introductions;
        let name = || String::from_utf8_lossy(&introductions.alpn).into_owned();
        if introductions.alpn.is_empty() || introductions.alpn.len() > 255 {
            return invalid("introductions.alpn", name(), "1 to 255 bytes");
        }
        if introductions.alpn == self.alpn || introductions.alpn == self.members_alpn {
            return invalid("introductions.alpn", name(), "a name apart from the application protocol's and the members'");
        }
        let relays = &introductions.relays;
        if let Some(extra) = relays.get(MAX_HOME) {
            return invalid("introductions.relays", extra.url.to_string(), "at most 4 relays for introductions");
        }
        for (at, relay) in relays.iter().enumerate() {
            if relays[..at].iter().any(|other| other.url == relay.url) {
                return invalid("introductions.relays", relay.url.to_string(), "it is in the list twice");
            }
            let declared = self.relays.home.iter().chain(self.relays.dial.iter().flatten());
            if declared.into_iter().any(|other| other.url == relay.url && other.check != relay.check) {
                return invalid("introductions.relays", relay.url.to_string(), "it is declared with two checks");
            }
        }
        if !relays.is_empty() && !introductions.speaks {
            return invalid("introductions.relays", format!("{} relays", relays.len()), "relays for introductions on an endpoint that does not speak the protocol");
        }
        if !relays.is_empty() && (!self.relays.home.is_empty() || self.relays.measure) {
            return invalid("introductions.relays", format!("{} relays", relays.len()), "relays for introductions on an endpoint that declares home relays of its own or only measures");
        }
        if introductions.wait < Introductions::SHORTEST || introductions.wait > Introductions::LONGEST {
            return invalid("introductions.wait", format!("{:?}", introductions.wait), "from 1 s to 5 min");
        }
        if introductions.held == 0 || introductions.held > Introductions::MOST {
            return invalid("introductions.held", introductions.held.to_string(), "1 to 64 introductions at once");
        }
        Ok(())
    }
}

/// A whole configuration: the endpoint's options, the identity's credentials and the admission.
#[derive(Clone, Debug)]
pub struct Config {
    /// The endpoint's options.
    pub options: Options,
    /// The identity's chain and key.
    pub credentials: Credentials,
    /// The default admission policy: the revocations and the access rules, for the endpoint's network
    /// (FR-003).
    pub access: Access,
    /// The whitelist, for an application that plugs the lists in (`crate::lists`); empty unless given.
    pub whitelist: Whitelist,
}

impl Config {
    /// The network the endpoint asks for: `options.network`, or the root the chain ends at, or the
    /// endpoint's own key when it has no chain.
    pub fn network(options: &Options, credentials: &Credentials) -> PublicKey {
        options.network.or_else(|| credentials.chain().root()).unwrap_or_else(|| credentials.public_key())
    }
}

#[cfg(test)]
mod tests;
