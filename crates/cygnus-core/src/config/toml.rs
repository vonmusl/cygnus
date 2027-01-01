//! # The TOML form of the configuration (spec 005, FR-004; feature `toml`).
//!
//! TOML is the format cygnus suggests for configuration kept in files. The application reads the file —
//! or decrypts it, or receives it — and hands cygnus the text: this module opens no file, reads no
//! environment variable and resolves no path. The identity key is PEM text inside it, the chain its
//! text armour — left out for a node whose own key is an authority —, the other keys hexadecimal text.
//! Every option of `[endpoint]` may be left out and takes its recommended default; only `[identity]` is
//! required. With no `[[access.rules]]`, the endpoint admits no one: cygnus's default policy, the
//! revocations and the access rules, allows only what a rule names (spec 005, FR-003). The whitelist
//! is offered for an application that plugs the lists in, and is empty unless given. An unknown key, a
//! value of the wrong type or malformed text is refused, naming where.
//!
//! ```toml
//! [endpoint]
//! listen = "[::]:7523"
//! alpn = "cygnus"
//! versions = [1]
//! port-mapping = false       # true asks the local router to map the port
//! network = "<64 hexadecimal digits>"   # the network's root key; by default the root the chain ends at
//! members = false              # true serves the members' protocol (spec 007)
//! members-alpn = "cygnus-members"
//! serves = "https://relay.example.net"   # the relay server this node runs; none by default
//!
//! [endpoint.limits]
//! message = 4194304
//! connections = 64
//! streams = 16
//! one-way = 32               # one-way streams; 0 for none
//! datagrams = 1048576        # received and not yet taken
//! datagrams-out = 1048576    # given and not yet sent; 65536 at least
//!
//! [endpoint.windows]
//! connection = 1048576
//! stream = 262144
//!
//! [endpoint.timing]
//! opening = "10s"
//! idle = "30s"
//!
//! [identity]
//! key = "-----BEGIN PRIVATE KEY-----\n…"
//! chain = '''
//! -----BEGIN CYGNUS CHAIN-----
//! <the chain's bytes in base64: the leaf's link first>
//! -----END CYGNUS CHAIN-----
//! '''
//!
//! [access]
//! roots = ["<64 hexadecimal digits of another network's root key>"]   # what any-root matches beside
//!                                                                    # the network's own
//!
//! [[access.rules]]
//! direction = "in"             # control, in, out, relay or introduce
//! peers = ["root:<64 hexadecimal digits>", "group:staff"]
//! via = "direct"               # optional: direct or relay
//! underlay = ["192.0.2.0/24"]  # optional: the networks the peer's outer address may lie in
//!
//! [blacklist]
//! keys = ["<64 hexadecimal digits of an Ed25519 public key>"]
//! links = ["<32 hexadecimal digits of a link's identifier>"]
//!
//! [[whitelist]]
//! name = "staff"
//! depth = 2
//! authority = "<64 hexadecimal digits of the authority's Ed25519 public key>"
//!
//! [found]
//! records = true               # a dial with no locator reads the members' table
//!
//! [[found.peers]]
//! key = "<64 hexadecimal digits of a peer's Ed25519 public key>"
//! locators = ["192.0.2.7:7523", "[2001:db8::7]:7523"]
//!
//! [relays]
//! measure = false              # true: the node only measures its home relays, its record names none
//!
//! [[relays.home]]              # where the node is found: at most 4, none by default
//! url = "https://relay.example.net"
//! key = "<64 hexadecimal digits of the relay's Ed25519 public key>"   # or: webpki = true
//!
//! [[relays.dial]]              # what it reaches others through: at most 16; left out, the home relays
//! url = "https://relay.example.org"
//! webpki = true                # a stock relay checked under the Web PKI, which applies no rule
//!
//! [introductions]              # spec 013, FR-020 to FR-024
//! speaks = false               # true speaks the introduction protocol
//! alpn = "cygnus-introduce"
//! wait = "30s"                 # an introduction's answer, then its dial; 1s to 5m
//! held = 16                    # introductions held at once; 1 to 64
//!
//! [[introductions.relays]]     # where the node may go for an introduction: at most 4, none by default
//! url = "https://relay.example.org"
//! webpki = true                # or: key = "<64 hexadecimal digits>"
//! ```
//!
//! A node that runs a relay server names it under `[endpoint]`, as `serves = "https://…"`, and its
//! record announces it (spec 013, FR-001).

use std::net::SocketAddr;
use std::time::Duration;

use serde::Deserialize;
use zeroize::Zeroizing;

use super::{Config, Error, Found, Introductions, Named, Options, Window};
use crate::relay::{self, Check, Relay, RelayUrl, Relays};
use crate::access::{Access, Direction, Prefix as Network, Rule, Selector, Via};
use crate::admission::GroupName;
use crate::chain::{Chain, LinkId};
use crate::identity::{hex_bytes, IdentityKey, PublicKey};
use crate::lists::{Blacklist, Group, Whitelist};
use crate::tls::Credentials;

/// The whole text.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    /// The endpoint's options.
    #[serde(default)]
    endpoint: Endpoint,
    /// The identity.
    identity: Identity,
    /// The access rules and the roots beside the network's.
    #[serde(default)]
    access: AccessEntry,
    /// The blacklist.
    #[serde(default)]
    blacklist: BlacklistEntry,
    /// The whitelist's groups.
    #[serde(default)]
    whitelist: Vec<GroupEntry>,
    /// How a peer dialed by its key alone is found.
    #[serde(default)]
    found: FoundEntry,
    /// The relays.
    #[serde(default)]
    relays: RelaysEntry,
    /// The introductions.
    #[serde(default)]
    introductions: IntroductionsEntry,
}

/// `[introductions]`.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct IntroductionsEntry {
    /// Whether the endpoint speaks the introduction protocol.
    speaks: Option<bool>,
    /// The protocol's name.
    alpn: Option<String>,
    /// The wait.
    wait: Option<String>,
    /// How many at once.
    held: Option<u8>,
    /// `[[introductions.relays]]`.
    #[serde(default)]
    relays: Vec<RelayEntry>,
}

/// `[relays]`.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RelaysEntry {
    /// `[[relays.home]]`.
    #[serde(default)]
    home: Vec<RelayEntry>,
    /// `[[relays.dial]]`; left out, the home relays.
    dial: Option<Vec<RelayEntry>>,
    /// `measure`: the node only measures its home relays, and its record names none (spec 013,
    /// FR-019); `false` when left out.
    #[serde(default)]
    measure: bool,
}

/// `[[relays.home]]` or `[[relays.dial]]`: a relay's URL, and its key or the Web PKI.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RelayEntry {
    /// Its URL.
    url: String,
    /// The key it proves, in hexadecimal.
    key: Option<String>,
    /// Whether it is checked under the Web PKI.
    webpki: Option<bool>,
}

/// `[found]`.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct FoundEntry {
    /// Whether a dial reads the members' table.
    records: Option<bool>,
    /// `[[found.peers]]`.
    #[serde(default)]
    peers: Vec<PeerEntry>,
}

/// `[[found.peers]]`: a peer the configuration names.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerEntry {
    /// Its key, in hexadecimal.
    key: String,
    /// Its locators, each an IP address and a port.
    locators: Vec<String>,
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
    /// Whether to ask the router for a port mapping.
    port_mapping: Option<bool>,
    /// The network's root key, in hexadecimal.
    network: Option<String>,
    /// Whether to serve the members' protocol.
    members: Option<bool>,
    /// The members' protocol's name.
    members_alpn: Option<String>,
    /// The relay server the node runs.
    serves: Option<String>,
    /// `[endpoint.limits]`.
    #[serde(default)]
    limits: Limits,
    /// `[endpoint.windows]`.
    #[serde(default)]
    windows: Windows,
    /// `[endpoint.timing]`.
    #[serde(default)]
    timing: Timing,
}

/// `[endpoint.limits]`.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Limits {
    /// The ceiling of a message.
    message: Option<usize>,
    /// The connections.
    connections: Option<usize>,
    /// The streams per connection.
    streams: Option<u8>,
    /// The one-way streams per connection.
    one_way: Option<u8>,
    /// The datagram bytes held, received.
    datagrams: Option<usize>,
    /// The datagram bytes held, to be sent.
    datagrams_out: Option<usize>,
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
    /// The chain's text armour; none for a node whose own key is an authority.
    chain: Option<String>,
}

/// `[access]`.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct AccessEntry {
    /// The roots `any-root` matches beside the network's, in hexadecimal.
    #[serde(default)]
    roots: Vec<String>,
    /// The rules.
    #[serde(default)]
    rules: Vec<RuleEntry>,
}

/// One `[[access.rules]]` rule.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleEntry {
    /// The direction.
    direction: String,
    /// The selectors.
    peers: Vec<String>,
    /// The path asked for.
    via: Option<String>,
    /// The networks the peer's outer address may lie in.
    #[serde(default)]
    underlay: Vec<String>,
}

/// One `[[whitelist]]` group.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupEntry {
    /// The group's name.
    name: String,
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
    /// The blocked links' identifiers, in hexadecimal.
    #[serde(default)]
    links: Vec<String>,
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


/// The key of 64 hexadecimal digits `text`, read at `path`.
fn key_at(path: &'static str, text: &str) -> Result<PublicKey, Error> {
    PublicKey::from_text(text).map_err(|_| invalid(path, text, "an Ed25519 public key, 64 hexadecimal digits"))
}

/// The locator `text`, read at `found.peers.locators`.
fn locator_at(text: &str) -> Result<SocketAddr, Error> {
    text.parse::<SocketAddr>().map_err(|_| invalid("found.peers.locators", text, "an IP address and a port, such as 192.0.2.7:7523"))
}

/// What `[found]` says, its peers each read.
fn found_of(entry: FoundEntry) -> Result<Found, Error> {
    let defaults = Found::default();
    let peers = entry
        .peers
        .iter()
        .map(|peer| Ok(Named { key: key_at("found.peers.key", &peer.key)?, locators: peer.locators.iter().map(|text| locator_at(text)).collect::<Result<Vec<_>, Error>>()? }))
        .collect::<Result<Vec<_>, Error>>()?;
    Ok(Found { records: entry.records.unwrap_or(defaults.records), peers })
}

/// The URL `text`, read at `path`.
fn url_at(text: &str) -> Result<RelayUrl, Error> {
    RelayUrl::parse(text).map_err(|source| Error::Relay { source })
}

/// The relay of `entry`, read in the list `path`: its URL, and exactly one of its key and the Web PKI.
fn relay_of(path: &'static str, entry: &RelayEntry) -> Result<Relay, Error> {
    let url = url_at(&entry.url)?;
    let check = match (&entry.key, entry.webpki) {
        (Some(key), None | Some(false)) => Check::Key(key_at(path, key)?),
        (None, Some(true)) => Check::WebPki,
        _ => return Err(Error::Relay { source: relay::Error::Declare { list: path, url: url.to_string(), why: "a relay names exactly one of key and webpki = true" } }),
    };
    Ok(Relay { url, check })
}

/// What `[relays]` says, each relay read.
fn relays_of(entry: RelaysEntry) -> Result<Relays, Error> {
    let home = entry.home.iter().map(|relay| relay_of("relays.home", relay)).collect::<Result<Vec<_>, _>>()?;
    let dial = entry.dial.map(|dial| dial.iter().map(|relay| relay_of("relays.dial", relay)).collect::<Result<Vec<_>, _>>()).transpose()?;
    Ok(Relays { home, dial, measure: entry.measure })
}

/// What `[introductions]` says, each relay read.
fn introductions_of(entry: IntroductionsEntry) -> Result<Introductions, Error> {
    let defaults = Introductions::default();
    let relays = entry.relays.iter().map(|relay| relay_of("introductions.relays", relay)).collect::<Result<Vec<_>, _>>()?;
    Ok(Introductions {
        speaks: entry.speaks.unwrap_or(defaults.speaks),
        alpn: entry.alpn.map_or(defaults.alpn, String::into_bytes),
        relays,
        wait: entry.wait.map_or(Ok(defaults.wait), |text| duration("introductions.wait", &text))?,
        held: entry.held.unwrap_or(defaults.held),
    })
}

/// The options of `[endpoint]`, `[found]`, `[relays]` and `[introductions]`, each left out taking its
/// default.
fn options(endpoint: Endpoint, found: FoundEntry, relays: RelaysEntry, introductions: IntroductionsEntry) -> Result<Options, Error> {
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
        message: endpoint.limits.message.unwrap_or(defaults.message),
        connections: endpoint.limits.connections.unwrap_or(defaults.connections),
        streams: endpoint.limits.streams.unwrap_or(defaults.streams),
        one_way: endpoint.limits.one_way.unwrap_or(defaults.one_way),
        datagrams: endpoint.limits.datagrams.unwrap_or(defaults.datagrams),
        datagrams_out: endpoint.limits.datagrams_out.unwrap_or(defaults.datagrams_out),
        window: Window {
            connection: endpoint.windows.connection.unwrap_or(defaults.window.connection),
            stream: endpoint.windows.stream.unwrap_or(defaults.window.stream),
        },
        opening: timed("endpoint.timing.opening", timing.opening, defaults.opening)?,
        idle: timed("endpoint.timing.idle", timing.idle, defaults.idle)?,
        port_mapping: endpoint.port_mapping.unwrap_or(defaults.port_mapping),
        network: endpoint.network.as_deref().map(|text| key_at("endpoint.network", text)).transpose()?,
        members: endpoint.members.unwrap_or(defaults.members),
        members_alpn: endpoint.members_alpn.map_or(defaults.members_alpn, String::into_bytes),
        found: found_of(found)?,
        relays: relays_of(relays)?,
        serves: endpoint.serves.as_deref().map(url_at).transpose()?,
        introductions: introductions_of(introductions)?,
    };
    options.validate()?;
    Ok(options)
}

/// The link identifier of 32 hexadecimal digits `text`, read at `blacklist.links`.
fn link_at(text: &str) -> Result<LinkId, Error> {
    let bytes = hex_bytes(text).and_then(|bytes| <[u8; 16]>::try_from(bytes).ok());
    bytes.map(LinkId::from_bytes).ok_or_else(|| invalid("blacklist.links", text, "a link's identifier, 32 hexadecimal digits"))
}

/// The rule of `entry`, each part read in the words of spec 003's tables.
fn rule_of(entry: RuleEntry) -> Result<Rule, Error> {
    let access = |path| move |source| Error::Access { path, source };
    let direction = entry.direction.parse::<Direction>().map_err(access("access.rules.direction"))?;
    let selectors = entry.peers.iter().map(|text| text.parse::<Selector>()).collect::<Result<Vec<_>, _>>().map_err(access("access.rules.peers"))?;
    let via = entry.via.as_deref().map(str::parse::<Via>).transpose().map_err(access("access.rules.via"))?;
    let underlay = entry.underlay.iter().map(|text| text.parse::<Network>()).collect::<Result<Vec<_>, _>>().map_err(access("access.rules.underlay"))?;
    Rule::new(direction, selectors, via, underlay).map_err(access("access.rules"))
}

/// The chain of the armour `text`, read at `identity.chain`; the empty chain when there is none.
fn chain_of(text: Option<&str>) -> Result<Chain, Error> {
    text.map_or(Ok(Chain::empty()), |text| Chain::from_text(text).map_err(|why| Error::Chain { why }))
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
        let options = options(file.endpoint, file.found, file.relays, file.introductions)?;
        let key_text = Zeroizing::new(file.identity.key);
        let key = IdentityKey::from_pkcs8_pem(&key_text).map_err(|_| invalid("identity.key", "(not shown)", "a PKCS #8 Ed25519 private key in PEM"))?;
        let chain = chain_of(file.identity.chain.as_deref())?;
        let credentials = Credentials::new(chain, key).map_err(|_| invalid("identity", "(key and chain)", "the key must be the one of the chain's leaf"))?;
        let mut groups = Vec::with_capacity(file.whitelist.len());
        for entry in file.whitelist {
            let authority = key_at("whitelist.authority", &entry.authority)?;
            let name = GroupName::new(&entry.name).ok_or_else(|| invalid("whitelist.name", entry.name.clone(), "a group's name, 1 to 64 bytes"))?;
            groups.push(Group::new(authority, entry.depth, name));
        }
        let keys = file.blacklist.keys.iter().map(|text| key_at("blacklist.keys", text)).collect::<Result<Vec<_>, _>>()?;
        let links = file.blacklist.links.iter().map(|text| link_at(text)).collect::<Result<Vec<_>, _>>()?;
        let roots = file.access.roots.iter().map(|text| key_at("access.roots", text)).collect::<Result<Vec<_>, _>>()?;
        let rules = file.access.rules.into_iter().map(rule_of).collect::<Result<Vec<_>, _>>()?;
        let network = Config::network(&options, &credentials);
        let access = Access::new(network, roots, rules, Blacklist::new(keys, links));
        Ok(Config { options, credentials, access, whitelist: Whitelist::new(groups) })
    }
}
