//! # The TOML form of the configuration (spec 005, FR-004; feature `toml`).
//!
//! TOML is the format cygnus suggests for configuration kept in files. The application reads the file —
//! or decrypts it, or receives it — and hands cygnus the text: this module opens no file, reads no
//! environment variable and resolves no path. The identity key is PEM text inside it, the other keys
//! and the links hexadecimal text. Every
//! option of `[endpoint]` may be left out and takes its recommended default; `[identity]` and at least
//! one `[[whitelist]]` group are required. An unknown key, a value of the wrong type or malformed text
//! is refused, naming where.
//!
//! ```toml
//! [endpoint]
//! listen = "[::]:7523"
//! alpn = "cygnus"
//! versions = [1]
//! group = 0xFE31
//! port-mapping = true
//! prefix = 0xFD                # the octet of addresses; 0x02 gives Yggdrasil's own
//!
//! [endpoint.table]
//! enabled = true
//! bootstrap = []               # or ["host:port", …]
//!
//! [endpoint.limits]
//! message = 4194304
//! connections = 64
//! streams = 16
//! datagrams = 1048576
//!
//! [endpoint.windows]
//! connection = 1048576
//! stream = 262144
//!
//! [endpoint.timing]
//! opening = "10s"
//! idle = "30s"
//!
//! [endpoint.lookup]
//! enabled = true
//! links = 32
//! deadline = "5s"
//!
//! [[endpoint.lookup.peers]]       # one per peer to keep a link with; none by default
//! key = "<64 hexadecimal digits of the peer's Ed25519 public key>"
//! locators = ["192.0.2.1:7523"]   # optional: without, the table or the lookup finds it
//!
//! [identity]
//! key = "-----BEGIN PRIVATE KEY-----\n…"
//! chain = ["<256 hexadecimal digits of the leaf's link>", "<… of the link above it>"]
//!
//! [[whitelist]]
//! name = 0
//! depth = 2
//! authority = "<64 hexadecimal digits of the authority's Ed25519 public key>"
//!
//! [blacklist]
//! keys = ["<64 hexadecimal digits of an Ed25519 public key>"]
//! ```

use std::net::SocketAddr;
use std::time::Duration;

use serde::Deserialize;
use zeroize::Zeroizing;

use super::{Config, Error, Lookup, LookupPeer, Options, Table, Window, PEERS_PATHS, SERVERS_PATHS};
use crate::chain::{Chain, Link};
use crate::identity::{Error as NameError, IdentityKey, Prefix, PublicKey};
use crate::lists::{Blacklist, Group, GroupName, Lists, Whitelist};
use crate::tls::{CipherSuite, Credentials, KeyExchange, Profile};

/// The whole text.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    /// The endpoint's options.
    #[serde(default)]
    endpoint: Endpoint,
    /// The identity.
    identity: Identity,
    /// The whitelist's groups.
    whitelist: Vec<GroupEntry>,
    /// The blacklist.
    #[serde(default)]
    blacklist: BlacklistEntry,
}

/// `[endpoint]`.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Endpoint {
    /// Where to listen.
    listen: Option<String>,
    /// The application protocol.
    alpn: Option<String>,
    /// The versions, newest first.
    versions: Option<Vec<u16>>,
    /// The hybrid's group number.
    group: Option<u16>,
    /// `[endpoint.crypto]`.
    #[serde(default)]
    crypto: CryptoEntry,
    /// Whether to ask the router for a port mapping.
    port_mapping: Option<bool>,
    /// The octet of addresses.
    prefix: Option<u8>,
    /// `[endpoint.table]`.
    #[serde(default)]
    table: TableEntry,
    /// `[endpoint.limits]`.
    #[serde(default)]
    limits: Limits,
    /// `[endpoint.windows]`.
    #[serde(default)]
    windows: Windows,
    /// `[endpoint.timing]`.
    #[serde(default)]
    timing: Timing,
    /// `[endpoint.lookup]`.
    #[serde(default)]
    lookup: LookupEntry,
}

/// `[endpoint.crypto]`: what TLS offers between peers, and `[endpoint.crypto.servers]`.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct CryptoEntry {
    /// The key exchanges, in order.
    key_exchanges: Option<Vec<String>>,
    /// The cipher suites, in order.
    cipher_suites: Option<Vec<String>>,
    /// `[endpoint.crypto.servers]`.
    #[serde(default)]
    servers: ServersEntry,
}

/// `[endpoint.crypto.servers]`: what TLS offers toward the transport's servers.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct ServersEntry {
    /// The key exchanges, in order.
    key_exchanges: Option<Vec<String>>,
    /// The cipher suites, in order.
    cipher_suites: Option<Vec<String>>,
}

/// The profile of the lists given, at `path`, each left out taking its default's; a word cygnus does not
/// offer refused.
fn profile_of(path: (&'static str, &'static str), exchanges: Option<Vec<String>>, suites: Option<Vec<String>>, default: Profile) -> Result<Profile, Error> {
    let key_exchanges = match exchanges {
        Some(words) => words.into_iter().map(|word| KeyExchange::from_word(&word).ok_or_else(|| invalid(path.0, word, "a key exchange cygnus offers"))).collect::<Result<_, _>>()?,
        None => default.key_exchanges,
    };
    let cipher_suites = match suites {
        Some(words) => words.into_iter().map(|word| CipherSuite::from_word(&word).ok_or_else(|| invalid(path.1, word, "a cipher suite cygnus offers"))).collect::<Result<_, _>>()?,
        None => default.cipher_suites,
    };
    Ok(Profile { key_exchanges, cipher_suites })
}

/// `[endpoint.table]`.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct TableEntry {
    /// Whether the table is used.
    enabled: Option<bool>,
    /// Its entry nodes.
    bootstrap: Option<Vec<String>>,
}

/// `[endpoint.lookup]`.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct LookupEntry {
    /// Whether the node takes part.
    enabled: Option<bool>,
    /// The cap of links.
    links: Option<usize>,
    /// The deadline of a lookup.
    deadline: Option<String>,
    /// `[[endpoint.lookup.peers]]`.
    #[serde(default)]
    peers: Vec<PeerEntry>,
}

/// One `[[endpoint.lookup.peers]]`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerEntry {
    /// Its key, in hexadecimal.
    key: String,
    /// Where to dial it, as `address:port`.
    #[serde(default)]
    locators: Vec<String>,
}

/// `[endpoint.limits]`.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Limits {
    /// The ceiling of a message.
    message: Option<usize>,
    /// The connections.
    connections: Option<usize>,
    /// The streams per connection.
    streams: Option<u8>,
    /// The datagram bytes held.
    datagrams: Option<usize>,
}

/// `[endpoint.windows]`.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Windows {
    /// Per connection.
    connection: Option<u32>,
    /// Per stream.
    stream: Option<u32>,
}

/// `[endpoint.timing]`.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Timing {
    /// The opening deadline.
    opening: Option<String>,
    /// The idle time.
    idle: Option<String>,
}

/// `[identity]`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    /// The PKCS #8 PEM of the key.
    key: String,
    /// The links of the chain, leaf first, in hexadecimal.
    #[serde(default)]
    chain: Vec<String>,
}

/// One `[[whitelist]]` group.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupEntry {
    /// The group's number.
    name: u8,
    /// Its depth.
    depth: u8,
    /// Its authority's public key, in hexadecimal.
    authority: String,
}

/// `[blacklist]`.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct BlacklistEntry {
    /// The blocked keys, in hexadecimal.
    #[serde(default)]
    keys: Vec<String>,
}

/// The error of an option at `path` whose value `value` is refused for `reason`.
fn invalid(path: &'static str, value: impl Into<String>, reason: &'static str) -> Error {
    Error::Invalid { path, value: value.into(), reason }
}

/// A duration written as a number and a unit — `500ms`, `10s`, `5m`, `1h` —, read at `path`.
fn duration(path: &'static str, text: &str) -> Result<Duration, Error> {
    let split = text.find(|c: char| !c.is_ascii_digit()).unwrap_or(text.len());
    let (number, unit) = text.split_at(split);
    let number: u64 = number.parse().map_err(|_| invalid(path, text, "a duration is a number and a unit: ms, s, m or h"))?;
    match unit {
        "ms" => Ok(Duration::from_millis(number)),
        "s" => Ok(Duration::from_secs(number)),
        "m" => Ok(Duration::from_secs(number * 60)),
        "h" => Ok(Duration::from_secs(number * 3600)),
        _ => Err(invalid(path, text, "a duration is a number and a unit: ms, s, m or h")),
    }
}

/// The prefix of the octet `octet`, read at `endpoint.prefix`, refused with the range it falls in.
fn prefix_of(octet: u8) -> Result<Prefix, Error> {
    Prefix::new(octet).map_err(|error| match error {
        NameError::Prefix { range, .. } => invalid("endpoint.prefix", format!("{octet:#04x}"), range),
        _ => invalid("endpoint.prefix", format!("{octet:#04x}"), "an octet cygnus can name addresses under"),
    })
}

/// The lookup's options of `[endpoint.lookup]`, each left out taking its default.
fn lookup_of(entry: LookupEntry) -> Result<Lookup, Error> {
    let defaults = Lookup::default();
    let peers = entry
        .peers
        .into_iter()
        .map(|peer| {
            let key = PublicKey::from_text(&peer.key).map_err(|_| invalid("endpoint.lookup.peers.key", peer.key.as_str(), "an Ed25519 public key, 64 hexadecimal digits"))?;
            let locators = peer
                .locators
                .iter()
                .map(|text| text.parse::<SocketAddr>().map_err(|_| invalid("endpoint.lookup.peers.locators", text.as_str(), "an IP address and a port, such as 192.0.2.1:7523")))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(LookupPeer { key, locators })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    Ok(Lookup {
        enabled: entry.enabled.unwrap_or(defaults.enabled),
        peers,
        links: entry.links.unwrap_or(defaults.links),
        deadline: entry.deadline.map_or(Ok(defaults.deadline), |text| duration("endpoint.lookup.deadline", &text))?,
    })
}

/// The options of `[endpoint]`, each left out taking its default.
fn options(endpoint: Endpoint) -> Result<Options, Error> {
    let defaults = Options::default();
    let listen = match endpoint.listen {
        Some(text) => text.parse::<SocketAddr>().map_err(|_| invalid("endpoint.listen", text, "an IP address and a port, such as [::]:7523"))?,
        None => defaults.listen,
    };
    let timing = endpoint.timing;
    let timed = |path, text: Option<String>, default| text.map_or(Ok(default), |text| duration(path, &text));
    let options = Options {
        listen,
        alpn: endpoint.alpn.map_or(defaults.alpn, String::into_bytes),
        versions: endpoint.versions.unwrap_or(defaults.versions),
        peers: profile_of(PEERS_PATHS, endpoint.crypto.key_exchanges, endpoint.crypto.cipher_suites, defaults.peers)?,
        servers: profile_of(SERVERS_PATHS, endpoint.crypto.servers.key_exchanges, endpoint.crypto.servers.cipher_suites, defaults.servers)?,
        group: endpoint.group.unwrap_or(defaults.group),
        message: endpoint.limits.message.unwrap_or(defaults.message),
        connections: endpoint.limits.connections.unwrap_or(defaults.connections),
        streams: endpoint.limits.streams.unwrap_or(defaults.streams),
        datagrams: endpoint.limits.datagrams.unwrap_or(defaults.datagrams),
        window: Window {
            connection: endpoint.windows.connection.unwrap_or(defaults.window.connection),
            stream: endpoint.windows.stream.unwrap_or(defaults.window.stream),
        },
        opening: timed("endpoint.timing.opening", timing.opening, defaults.opening)?,
        idle: timed("endpoint.timing.idle", timing.idle, defaults.idle)?,
        table: Table {
            enabled: endpoint.table.enabled.unwrap_or(defaults.table.enabled),
            bootstrap: endpoint.table.bootstrap.unwrap_or(defaults.table.bootstrap),
        },
        port_mapping: endpoint.port_mapping.unwrap_or(defaults.port_mapping),
        prefix: endpoint.prefix.map_or(Ok(defaults.prefix), prefix_of)?,
        lookup: lookup_of(endpoint.lookup)?,
    };
    options.validate()?;
    Ok(options)
}

/// The key of 64 hexadecimal digits `text`, read at `path`.
fn key_at(path: &'static str, text: &str) -> Result<PublicKey, Error> {
    PublicKey::from_text(text).map_err(|_| invalid(path, text, "an Ed25519 public key, 64 hexadecimal digits"))
}

/// The chain of the links `texts`, read at `identity.chain`.
fn chain_of(texts: &[String]) -> Result<Chain, Error> {
    let links = texts
        .iter()
        .map(|text| Link::from_text(text).map_err(|_| invalid("identity.chain", text.as_str(), "a link, 256 hexadecimal digits")))
        .collect::<Result<Vec<_>, _>>()?;
    Chain::new(links).map_err(|_| invalid("identity.chain", format!("{} links", texts.len()), "at most 4 links, each one's key above the next one's key"))
}

/// The line of the byte at `offset` in `text`, counted from 1.
fn line_of(text: &str, offset: usize) -> usize {
    text.get(..offset).map_or(0, |before| before.matches('\n').count() + 1)
}

impl Config {
    /// The configuration of the TOML `text` (FR-004): parsed, validated whole, the key wiped as soon as
    /// it is read.
    pub fn from_toml(text: &str) -> Result<Config, Error> {
        let file: File = ::toml::from_str(text).map_err(|error| Error::Toml {
            path: String::new(),
            line: error.span().map_or(0, |span| line_of(text, span.start)),
            reason: error.message().to_string(),
        })?;
        let options = options(file.endpoint)?;
        let key_text = Zeroizing::new(file.identity.key);
        let key = IdentityKey::from_pkcs8_pem(&key_text).map_err(|_| invalid("identity.key", "(not shown)", "a PKCS #8 Ed25519 private key in PEM"))?;
        let chain = chain_of(&file.identity.chain)?;
        let credentials = Credentials::new(chain, key).map_err(|_| invalid("identity", "(key and chain)", "the key must be the one of the chain's leaf"))?;
        if file.whitelist.is_empty() {
            return Err(invalid("whitelist", "[]", "at least one group"));
        }
        let mut groups = Vec::with_capacity(file.whitelist.len());
        for entry in file.whitelist {
            let authority = key_at("whitelist.authority", &entry.authority)?;
            groups.push(Group::new(authority, entry.depth, GroupName(entry.name)));
        }
        let blacklist = Blacklist::new(file.blacklist.keys.iter().map(|text| key_at("blacklist.keys", text)).collect::<Result<Vec<_>, _>>()?);
        let lists = Lists::new(Whitelist::new(groups), blacklist);
        Ok(Config { options, credentials, lists })
    }
}
