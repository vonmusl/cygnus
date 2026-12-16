//! # The configuration cygnus is handed (spec 005).
//!
//! cygnus persists nothing and reads no configuration on its own: the application hands it filled-in
//! structures. [`Options`] are the endpoint's — every one with a good, recommended default, documented
//! where it is declared (FR-003) —; [`Config`] adds what has no safe default: the identity's key and
//! chain, and the whitelist. A configuration is validated whole before any of it is used (FR-002).
//! With the `toml` feature, [`Config::from_toml`] reads the same structures from TOML text the
//! application hands it, without opening any file (FR-004).

#[cfg(feature = "toml")]
mod toml;

use std::net::{Ipv6Addr, SocketAddr};
use std::time::Duration;

use crate::identity::{Prefix, PublicKey};
use crate::lists::Lists;
use crate::tls::{CipherSuite, Credentials, Profile};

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

/// The public table — the Mainline distributed table — as an endpoint uses it (spec 004, FR-025,
/// FR-026).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Table {
    /// Whether the endpoint publishes its addresses in the table and looks peers up there; on by
    /// default. Off, it publishes nothing and looks nothing up.
    pub enabled: bool,
    /// The table's nodes to enter it by, as `host:port`; none — the default — means the table's
    /// customary entry nodes.
    pub bootstrap: Vec<String>,
}

impl Default for Table {
    /// The table on, entered by its customary nodes.
    fn default() -> Table {
        Table { enabled: true, bootstrap: Vec::new() }
    }
}

/// The transport's heartbeat: every connection, and each of its paths, hears from the endpoint this
/// often (spec 004, FR-015), so the idle time must be longer.
pub const HEARTBEAT: Duration = Duration::from_secs(5);

/// The lookup's protocol name, which no application protocol may take (spec 007, FR-002).
pub(crate) const LOOKUP_PROTOCOL: &[u8] = b"cygnus-lookup";

/// The one version of the lookup's protocol this end speaks: its links name `cygnus-lookup/1`.
pub(crate) const LOOKUP_VERSION: u16 = 1;

/// The longest deadline a lookup may have: how long a node holds a lookup it passed on (spec 007,
/// Limits).
pub const LONGEST_DEADLINE: Duration = Duration::from_secs(10);

/// The shortest deadline a lookup may have.
pub const SHORTEST_DEADLINE: Duration = Duration::from_millis(100);

/// The most locators a lookup peer is given.
pub const PEER_LOCATORS: usize = 16;

/// The largest message on a link of the lookup (spec 007, Limits).
pub(crate) const LINK_MESSAGE: usize = 4096;

/// The intervals and lifetimes of the lookup among nodes (spec 007, Limits) — fixed, and shorter only in
/// the tests.
#[derive(Clone, Copy, Debug)]
#[cfg_attr(not(feature = "lookup"), expect(dead_code, reason = "only the lookup reads its timing; without it the endpoint takes it and leaves it"))]
pub(crate) struct LookupTiming {
    /// The root's interval between announcements.
    pub(crate) interval: Duration,
    /// How long a root, and a link's announcement, count unheard.
    pub(crate) lifetime: Duration,
    /// How long a record found serves.
    pub(crate) lasting: Duration,
    /// The first back-off before dialing a configured peer again.
    pub(crate) first_backoff: Duration,
    /// The longest back-off.
    pub(crate) last_backoff: Duration,
}

/// The lookup's intervals and lifetimes, as the specification gives them.
pub(crate) const LOOKUP_TIMING: LookupTiming = LookupTiming {
    interval: Duration::from_secs(60),
    lifetime: Duration::from_secs(180),
    lasting: Duration::from_secs(300),
    first_backoff: Duration::from_secs(1),
    last_backoff: Duration::from_secs(60),
};

/// A peer the node keeps a link with, for the lookup among nodes (spec 007, FR-001).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LookupPeer {
    /// Its key.
    pub key: PublicKey,
    /// Where to dial it — IP addresses and ports, at most [`PEER_LOCATORS`] —; none: found by the
    /// public table, or by the lookup through other links.
    pub locators: Vec<SocketAddr>,
}

/// The lookup among linked nodes (spec 007).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lookup {
    /// Whether the node takes part: keeps links, answers lookups and sends its own; on by default. Off,
    /// it keeps no link, and finds only the peers it is connected to.
    pub enabled: bool,
    /// The peers to keep links with; none by default — the node then has only the links others open.
    pub peers: Vec<LookupPeer>,
    /// The cap of links, those dialed and those accepted; 32 by default, at least 1. Links also count
    /// against the endpoint's connections.
    pub links: usize,
    /// The deadline of a lookup; 5 s by default, from [`SHORTEST_DEADLINE`] to [`LONGEST_DEADLINE`].
    pub deadline: Duration,
}

impl Default for Lookup {
    /// On, with no peer named, at most 32 links, a 5 s deadline.
    fn default() -> Lookup {
        Lookup { enabled: true, peers: Vec::new(), links: 32, deadline: Duration::from_secs(5) }
    }
}

/// The endpoint's options. Every one has a recommended default ([`Options::default`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    /// Where the endpoint listens; `[::]:7523` by default (every address of the host).
    pub listen: SocketAddr,
    /// The application protocol both ends name; `cygnus` by default.
    pub alpn: Vec<u8>,
    /// The versions of the protocol spoken, newest first, 1 to [`VERSIONS`]; `[1]` by default.
    pub versions: Vec<u16>,
    /// What TLS offers between peers, each list in its order of preference: by default X25519MLKEM768
    /// then X25519, ChaCha20-Poly1305 then AES-256-GCM ([`Profile::peers`]).
    pub peers: Profile,
    /// What TLS offers toward the transport's servers — relays, their address discovery, DNS over
    /// HTTPS —: by default the backend's standard lists less AES-128-GCM, post-quantum first
    /// ([`Profile::servers`]), so that stock servers work.
    pub servers: Profile,
    /// The TLS group number of cygnus's own sntrup761 + X25519 hybrid, when a profile names it; the
    /// private-use 0xFE31 by default.
    pub group: u16,
    /// The ceiling of one message on a stream; 4 MiB by default.
    pub message: usize,
    /// The connections the endpoint holds, those opening included; 64 by default.
    pub connections: usize,
    /// The streams the peer may keep open at once on one connection, admission's apart; 16 by default.
    pub streams: u8,
    /// The bytes of datagrams received and not yet taken a connection holds; 1 MiB by default.
    pub datagrams: usize,
    /// The receive windows.
    pub window: Window,
    /// The time to dial or accept: the handshake and admission; 10 s by default.
    pub opening: Duration,
    /// With nothing received for this long, a connection ends; 30 s by default, and always longer than
    /// the [`HEARTBEAT`].
    pub idle: Duration,
    /// The public table.
    pub table: Table,
    /// Whether the endpoint asks the local router to map its port; on by default (spec 004, FR-027).
    pub port_mapping: bool,
    /// The octet peers' addresses and subnets are named under; `fd`, the Unique Local range, by
    /// default (spec 001, FR-012). Another octet separates networks, or — `02` — gives Yggdrasil's own
    /// addresses; one whose range already has a meaning cannot be built.
    pub prefix: Prefix,
    /// The lookup among linked nodes (spec 007).
    pub lookup: Lookup,
}

impl Default for Options {
    /// The recommended options (research R7 of feature 001).
    fn default() -> Options {
        Options {
            listen: SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), DEFAULT_PORT),
            alpn: b"cygnus".to_vec(),
            versions: vec![1],
            peers: Profile::peers(),
            servers: Profile::servers(),
            group: crate::tls::DEFAULT_GROUP,
            message: 4 * 1024 * 1024,
            connections: 64,
            streams: 16,
            datagrams: 1024 * 1024,
            window: Window::default(),
            opening: Duration::from_secs(10),
            idle: Duration::from_secs(30),
            table: Table::default(),
            port_mapping: true,
            prefix: Prefix::DEFAULT,
            lookup: Lookup::default(),
        }
    }
}

/// What went wrong with a configuration.
#[derive(Debug, thiserror::Error)]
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

/// The longest key a cipher suite may take, in bytes: what the TLS library holds.
const LONGEST_KEY: usize = 32;

/// Where the TOML form names the lists between peers: key exchanges, cipher suites.
const PEERS_PATHS: (&str, &str) = ("endpoint.crypto.key-exchanges", "endpoint.crypto.cipher-suites");

/// Where the TOML form names the lists toward the transport's servers.
const SERVERS_PATHS: (&str, &str) = ("endpoint.crypto.servers.key-exchanges", "endpoint.crypto.servers.cipher-suites");

impl Options {
    /// Whether `profile`, its lists at `exchanges` and `suites`, offers something of each kind, names
    /// each number once, and gives an application's suite a key the TLS library can hold (spec 005,
    /// FR-002).
    fn profile_validate(&self, (exchanges, suites): (&'static str, &'static str), profile: &Profile) -> Result<(), Error> {
        let invalid = |path, value: String, reason| Err(Error::Invalid { path, value, reason });
        let groups: Vec<u16> = profile.key_exchanges.iter().map(|kx| kx.number(self.group)).collect();
        let numbers: Vec<u16> = profile.cipher_suites.iter().map(CipherSuite::number).collect();
        if groups.is_empty() {
            return invalid(exchanges, "[]".to_string(), "at least one key exchange");
        }
        if numbers.is_empty() {
            return invalid(suites, "[]".to_string(), "at least one cipher suite");
        }
        for (at, number) in groups.iter().enumerate() {
            if groups[..at].contains(number) {
                return invalid(exchanges, format!("0x{number:04x}"), "a group number is named twice");
            }
        }
        for (at, number) in numbers.iter().enumerate() {
            if numbers[..at].contains(number) {
                return invalid(suites, format!("0x{number:04x}"), "a suite number is named twice");
            }
        }
        for suite in &profile.cipher_suites {
            if let CipherSuite::Custom(own) = suite
                && (own.key_len() == 0 || own.key_len() > LONGEST_KEY)
            {
                return invalid(suites, own.key_len().to_string(), "a key of 1 to 32 bytes");
            }
        }
        Ok(())
    }

    /// Whether the lookup's options are within their bounds, and the application's protocol is not the
    /// lookup's (spec 007).
    fn lookup_validate(&self) -> Result<(), Error> {
        let invalid = |path, value: String, reason| Err(Error::Invalid { path, value, reason });
        let lookup = &self.lookup;
        if self.alpn == LOOKUP_PROTOCOL {
            return invalid("endpoint.alpn", "cygnus-lookup".to_string(), "cygnus-lookup is the lookup's own protocol");
        }
        if lookup.links == 0 {
            return invalid("endpoint.lookup.links", lookup.links.to_string(), "at least 1 link");
        }
        if lookup.deadline < SHORTEST_DEADLINE || lookup.deadline > LONGEST_DEADLINE {
            return invalid("endpoint.lookup.deadline", format!("{:?}", lookup.deadline), "100 ms to 10 s");
        }
        if lookup.peers.len() > lookup.links {
            return invalid("endpoint.lookup.peers", lookup.peers.len().to_string(), "no more peers than links");
        }
        for (at, peer) in lookup.peers.iter().enumerate() {
            if lookup.peers[..at].iter().any(|earlier| earlier.key == peer.key) {
                return invalid("endpoint.lookup.peers", peer.key.to_string(), "a peer is named twice");
            }
            if peer.locators.len() > PEER_LOCATORS {
                return invalid("endpoint.lookup.peers.locators", peer.locators.len().to_string(), "at most 16 locators");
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
        if self.window.connection == 0 || self.window.stream == 0 {
            return invalid("endpoint.windows", format!("{:?}", self.window), "a window of at least one byte");
        }
        if self.opening.is_zero() {
            return invalid("endpoint.timing.opening", "0s".to_string(), "some time, not none");
        }
        if self.idle <= HEARTBEAT {
            return invalid("endpoint.timing.idle", format!("{:?}", self.idle), "longer than the transport's heartbeat of 5 s");
        }
        self.profile_validate(PEERS_PATHS, &self.peers)?;
        self.profile_validate(SERVERS_PATHS, &self.servers)?;
        for entry in &self.table.bootstrap {
            if entry.rsplit_once(':').is_none_or(|(host, port)| host.is_empty() || port.parse::<u16>().is_err()) {
                return invalid("endpoint.table.bootstrap", entry.clone(), "a host and a port, as host:port");
            }
        }
        self.lookup_validate()
    }
}

/// A whole configuration: the endpoint's options, the identity's credentials and the lists.
#[derive(Clone, Debug)]
pub struct Config {
    /// The endpoint's options.
    pub options: Options,
    /// The identity's chain and key.
    pub credentials: Credentials,
    /// The whitelist and the blacklist.
    pub lists: Lists,
}

#[cfg(test)]
mod tests;
