//! # The endpoint — bind, dial, accept, close (spec 004, FR-001, FR-007, FR-013, FR-021, FR-025, FR-027;
//! spec 007, FR-001, FR-002, FR-010, FR-013).
//!
//! One endpoint per node, on one UDP port, speaking iroh's protocol: it dials peers by their key and
//! accepts them there. Its TLS is cygnus's narrowed provider ([`crate::tls`]) under the identity's key,
//! with no session ever resumed and no relay; its ALPNs are the application protocol's name with each
//! version spoken (`name/version`). With the `table` feature and the option on, it publishes its
//! addresses in the Mainline table and looks there for a peer dialed with none; with the `portmapper`
//! feature and the option on, it asks the local router to map its port.
//!
//! With the `lookup` feature and the option on, the endpoint also speaks `cygnus-lookup/1`: the links of
//! the lookup among nodes ([`crate::lookup`]), admitted like every connection and counted against the
//! same ceiling, but handed to the lookup's node rather than to the application. A task per configured
//! peer keeps it linked. The lookup's node is also one of the transport's lookups ([`super::found`]).
//!
//! The endpoint accepts on a task of its own: each connection that arrives takes a place of the ceiling
//! — or is refused before its handshake — and opens on a task of its own, within the opening time, so a
//! slow peer holds up no other. Only admitted connections are handed on; every refusal is published as
//! an event, as is every application connection that opens or ends.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use iroh::endpoint::{presets, ConnectOptions, ConnectWithOptsError, IdleTimeout, IncomingAddr, QuicTransportConfig, ServerConfig, ValidationTokenConfig, VarInt};
use iroh::tls::CaTlsConfig;
use iroh::{EndpointAddr, EndpointId, RelayMode, SecretKey};
use tokio::sync::{broadcast, mpsc, Mutex as AsyncMutex};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use super::admit::{self, Admission};
use super::{At, Connection, Ended, Error, Event, Events, Known, Places, Side, EVENTS};
use crate::config::Options;
use crate::identity::PublicKey;
use crate::admission::Admission as Policy;
use crate::random::SharedRandom;
use crate::tls::{self, Credentials};

/// The connections opened and not yet taken by the application, before the endpoint waits.
const WAITING: usize = 64;

/// What the endpoint and its tasks share.
struct Shared {
    /// The admission of the application's peers.
    admission: Admission,
    /// The admission of the lookup's links, when the lookup is on.
    links: Option<Admission>,
    /// The options.
    options: Options,
    /// The places of the ceiling.
    places: Arc<Places>,
    /// The server configuration every accepted connection takes.
    server: Arc<ServerConfig>,
    /// Where the events go.
    events: broadcast::Sender<Event>,
    /// The peers of the application's connections.
    known: Arc<Known>,
    /// The lookup's node, when the lookup is on.
    #[cfg(feature = "lookup")]
    lookup: Option<crate::lookup::Handle>,
}

impl Shared {
    /// Publishes that `connection`, one of the application's, opened; counts its peer as known; and
    /// spawns the watch that publishes how it ends and counts the peer out.
    fn opened(self: &Arc<Self>, connection: &Connection) {
        let peer = connection.peer().clone();
        connection.live.link.judged.publish(self.events.clone(), peer.id());
        self.known.change(peer.public_key(), true);
        let _ = self.events.send(Event::Opened { peer: peer.clone(), remote: connection.remote() });
        let (shared, link) = (Arc::clone(self), Arc::clone(&connection.live.link));
        tokio::spawn(async move {
            let error = link.quic.closed().await;
            let ended: Ended = link.ended(&error);
            shared.known.change(peer.public_key(), false);
            let _ = shared.events.send(Event::Ended { id: peer.id(), ended });
        });
    }

    /// Publishes that the opening of `at` failed with `error`, when it was a refusal either way.
    fn refused(&self, error: &Error, at: At) {
        let refusal = error.refusal();
        if refusal.is_some() || matches!(error, Error::RefusedBy { .. }) {
            let _ = self.events.send(Event::NotAdmitted { at, refusal });
        }
    }
}

/// The plain form of `remote`: an IPv4 address mapped into IPv6 written as IPv4.
fn plain(remote: SocketAddr) -> SocketAddr {
    SocketAddr::new(remote.ip().to_canonical(), remote.port())
}

/// The connection `quic` of `at`, whose handshake has ended, admitted by `admission`; the caller bounds
/// it by the opening time.
async fn open(admission: &Admission, at: At, quic: iroh::endpoint::Connection) -> Result<(super::admit::Opened, At), Error> {
    let mut at = at;
    let opened = admit::open(&mut at, admission, quic).await?;
    at.remote = super::selected(&opened.quic).or(at.remote);
    Ok((opened, at))
}

/// The ALPN of the lookup's links: `cygnus-lookup/1`.
fn link_alpn() -> Vec<u8> {
    admit::alpn(crate::config::LOOKUP_PROTOCOL, crate::config::LOOKUP_VERSION)
}

/// Whether the handshake of `quic` agreed the lookup's protocol, on an endpoint whose lookup is on.
fn is_link(shared: &Shared, quic: &iroh::endpoint::Connection) -> bool {
    shared.links.is_some() && quic.alpn() == link_alpn().as_slice()
}

/// Hands `connection`, a link this end accepted, to the lookup's node.
#[cfg(feature = "lookup")]
async fn hand_link(shared: &Shared, connection: Connection) {
    if let Some(lookup) = &shared.lookup {
        lookup.linked(connection, false).await;
    }
}

/// Without the lookup there is no link to hand on: the connection closes as it drops.
#[cfg(not(feature = "lookup"))]
async fn hand_link(_shared: &Shared, _connection: Connection) {}

/// Opens one connection that arrived, on its place, within the opening time — admitted as a link of the
/// lookup when its handshake agreed the lookup's protocol, as the application's otherwise — and hands
/// it on: a link to the lookup's node, any other to `waiting`.
async fn open_accepted(shared: Arc<Shared>, at: At, incoming: iroh::endpoint::Incoming, place: super::Place, waiting: mpsc::Sender<Connection>) {
    let options = &shared.options;
    let opening = async {
        let accepting = incoming.accept_with(Arc::clone(&shared.server)).map_err(|error| Error::Handshake { at, refusal: None, by_peer: false, reason: error.to_string() })?;
        let quic = accepting.await.map_err(|error| admit::handshake_failed(&at, error, &options.versions))?;
        let link = is_link(&shared, &quic);
        let admission = if link { shared.links.as_ref().unwrap_or(&shared.admission) } else { &shared.admission };
        open(admission, at, quic).await.map(|opened| (opened, link))
    };
    let result = match timeout(options.opening, opening).await {
        Ok(result) => result,
        Err(_) => Err(Error::Timeout { at, limit: options.opening }),
    };
    match result {
        Ok(((opened, at), true)) => {
            let connection = Connection::new(opened, at, crate::config::LINK_MESSAGE, options.opening, place);
            hand_link(&shared, connection).await;
        }
        Ok(((opened, at), false)) => {
            let connection = Connection::new(opened, at, options.message, options.opening, place);
            shared.opened(&connection);
            let _ = waiting.send(connection).await;
        }
        Err(error) => shared.refused(&error, at),
    }
}

/// Takes every connection that arrives on `iroh`: on a place of the ceiling, opened on a task of its
/// own and handed on once admitted; with no place left, refused before its handshake, and the refusal
/// published.
async fn accept_all(iroh: iroh::Endpoint, shared: Arc<Shared>, waiting: mpsc::Sender<Connection>) {
    while let Some(incoming) = iroh.accept().await {
        let remote = match incoming.remote_addr() {
            IncomingAddr::Ip(remote) => Some(plain(remote)),
            _ => None,
        };
        let at = At { peer: None, remote, side: Side::Accepting };
        match shared.places.take() {
            Some(place) => {
                tokio::spawn(open_accepted(Arc::clone(&shared), at, incoming, place, waiting.clone()));
            }
            None => {
                incoming.refuse();
                let _ = shared.events.send(Event::Refused { remote });
            }
        }
    }
}

/// The QUIC transport every connection of `options` takes: the stream cap — the application's and one
/// for admission —, no stream of one direction, the idle time, the windows, and what is held of
/// datagrams; keep-alive is the transport's own heartbeat (FR-015).
fn transport(options: &Options) -> Result<QuicTransportConfig, Error> {
    let idle = IdleTimeout::try_from(options.idle).map_err(|_| Error::Bind { address: options.listen, reason: format!("an idle time of {:?} is too long", options.idle) })?;
    Ok(QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(VarInt::from_u32(u32::from(options.streams) + 1))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        .max_idle_timeout(Some(idle))
        .stream_receive_window(VarInt::from_u32(options.window.stream))
        .receive_window(VarInt::from_u32(options.window.connection))
        .datagram_receive_buffer_size(Some(options.datagrams))
        .build())
}

/// The addresses the endpoint binds for `listen`: an unspecified IPv6 address means every IPv6 and IPv4
/// address of the host, on the same port.
fn binds(listen: SocketAddr) -> Vec<SocketAddr> {
    match listen.ip() {
        IpAddr::V6(ip) if ip.is_unspecified() => vec![SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), listen.port()), listen],
        _ => vec![listen],
    }
}

/// The ALPNs the endpoint speaks: the application protocol's of every version, newest first, and the
/// lookup's when `links` says it is on.
fn alpns(options: &Options, links: bool) -> Vec<Vec<u8>> {
    let mut alpns: Vec<Vec<u8>> = options.versions.iter().map(|version| admit::alpn(&options.alpn, *version)).collect();
    if links {
        alpns.push(link_alpn());
    }
    alpns
}

/// How the transport's servers' certificates are checked (spec 004, FR-034): under the Web PKI's
/// embedded roots, with every signature scheme the backend implements — whatever provider the
/// transport hands in, cygnus's checking Ed25519 alone, for peers.
fn servers() -> CaTlsConfig {
    CaTlsConfig::custom_server_cert_verifier(Arc::new(|_| CaTlsConfig::default().server_cert_verifier(tls::web_pki_provider())))
}

/// The transport's builder for `options`, proving `credentials` and drawing from `random`: cygnus's
/// provider, offered to peers and to the transport's servers alike, the servers checked under the Web
/// PKI, the ALPNs, no relay, the transport of `options`, no ticket kept — so no session resumed and no
/// early data sent (spec 004, FR-006, AD-05) —, the bind addresses, and the port
/// mapping and the table as `options` say; the lookup's node, when given, as one of the transport's
/// lookups.
fn builder(options: &Options, credentials: &Credentials, random: &SharedRandom, links: bool) -> Result<iroh::endpoint::Builder, Error> {
    let address = options.listen;
    let failed = |reason: String| Error::Bind { address, reason };
    let mut builder = iroh::Endpoint::builder(presets::Empty)
        .secret_key(SecretKey::from_bytes(&credentials.seed()))
        .crypto_provider(tls::provider(random, options.group, &options.peers))
        .ca_tls_config(servers())
        .alpns(alpns(options, links))
        .relay_mode(RelayMode::Disabled)
        .transport_config(transport(options)?)
        .max_tls_tickets(0)
        .clear_ip_transports();
    for bind in binds(address) {
        builder = builder.bind_addr(bind).map_err(|error| failed(error.to_string()))?;
    }
    if !options.port_mapping {
        builder = builder.portmapper_config(iroh::endpoint::PortmapperConfig::Disabled);
    }
    #[cfg(feature = "table")]
    if options.table.enabled {
        builder = builder.address_lookup(super::table::lookup(&options.table).map_err(failed)?);
    }
    Ok(builder)
}

/// The transport's endpoint as cygnus builds it, keeping tickets as `resumes` says — for the tests
/// alone, which show that cygnus's setting leaves no session to resume.
#[cfg(test)]
pub(super) async fn raw(options: &Options, credentials: &Credentials, resumes: bool) -> iroh::Endpoint {
    let random: SharedRandom = std::sync::Arc::new(crate::random::OsRandom);
    let tickets = if resumes { 256 } else { 0 };
    builder(options, credentials, &random, false).unwrap().max_tls_tickets(tickets).bind().await.unwrap()
}

/// Dials the node whose key is `key` at `locators` — or, with none, at those the transport's lookups
/// find — under `admission`'s protocol, its newest version first, and opens the connection: the
/// handshake, which ends with no connection when the node there proves another key, then admission,
/// all within the opening time; its messages are `message` bytes at most. A refusal is published.
async fn dial_with(iroh: &iroh::Endpoint, shared: &Arc<Shared>, key: PublicKey, locators: &[SocketAddr], admission: &Admission, message: usize) -> Result<Connection, Error> {
    let at = At { peer: Some(key.id()), remote: locators.first().copied().map(plain), side: Side::Dialing };
    let place = shared.places.take().ok_or(Error::Full { at, limit: shared.options.connections })?;
    let id = EndpointId::from_bytes(&key.to_bytes()).map_err(|error| Error::Dial { at, reason: error.to_string() })?;
    let address = locators.iter().fold(EndpointAddr::new(id), |address, locator| address.with_ip_addr(*locator));
    let alpns: Vec<Vec<u8>> = admission.versions.iter().map(|version| admit::alpn(&admission.alpn, *version)).collect();
    let options = ConnectOptions::new().with_additional_alpns(alpns[1..].to_vec());
    let opening = async {
        let connecting = iroh.connect_with_opts(address, &alpns[0], options).await.map_err(|error| match error {
            ConnectWithOptsError::EndpointClosed { .. } => Error::Closed,
            other => Error::Dial { at, reason: other.to_string() },
        })?;
        let quic = connecting.await.map_err(|error| admit::handshake_failed(&at, error, &admission.versions))?;
        open(admission, at, quic).await
    };
    let result = match timeout(shared.options.opening, opening).await {
        Ok(result) => result,
        Err(_) => Err(Error::Timeout { at, limit: shared.options.opening }),
    };
    match result {
        Ok((opened, at)) => Ok(Connection::new(opened, at, message, shared.options.opening, place)),
        Err(error) => {
            shared.refused(&error, at);
            Err(error)
        }
    }
}

/// Keeps the configured `peer` linked (spec 007, FR-001): while no link with it exists, dials it under
/// the lookup's protocol and hands the link to the node; once the link ends, or a dial fails — the reason
/// told to the node —, waits a back-off before trying again: 1 s, doubling up to 60 s while links fail
/// or end at once — the peer full, or keeping the link it dialed —, and back to 1 s after a link that
/// lasted.
#[cfg(feature = "lookup")]
async fn keep_linked(iroh: iroh::Endpoint, shared: Arc<Shared>, peer: crate::config::LookupPeer, timing: crate::lookup::Timing) {
    let (Some(lookup), Some(admission)) = (shared.lookup.clone(), shared.links.clone()) else {
        return;
    };
    let mut watch = lookup.watch();
    let mut backoff = timing.first_backoff;
    loop {
        while watch.now().links.iter().any(|link| link.key == peer.key) {
            if watch.changed().await.is_none() {
                return;
            }
        }
        let began = std::time::Instant::now();
        match dial_with(&iroh, &shared, peer.key, &peer.locators, &admission, crate::config::LINK_MESSAGE).await {
            Ok(connection) => {
                lookup.unlinked(peer.key, None).await;
                lookup.linked(connection.clone(), true).await;
                connection.closed().await;
            }
            Err(Error::Closed) => return,
            Err(error) => lookup.unlinked(peer.key, Some(error.to_string())).await,
        }
        if began.elapsed() >= timing.last_backoff {
            backoff = timing.first_backoff;
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(timing.last_backoff);
    }
}

/// The lookup's node of `options`, when the feature and the option are on, started for `credentials`
/// with `random` and `timing`.
#[cfg(feature = "lookup")]
fn start_lookup(options: &Options, credentials: &Credentials, random: &SharedRandom, timing: crate::lookup::Timing) -> Option<crate::lookup::Handle> {
    options.lookup.enabled.then(|| {
        crate::lookup::spawn(crate::lookup::Setup {
            credentials: credentials.clone(),
            random: Arc::clone(random),
            timing,
            links: options.lookup.links,
            deadline: options.lookup.deadline,
            opening: options.opening,
        })
    })
}

/// A node's endpoint: one UDP port, both ways.
pub struct Endpoint {
    /// The transport's endpoint.
    iroh: iroh::Endpoint,
    /// What the endpoint and its tasks share.
    shared: Arc<Shared>,
    /// The connections accepted, admitted and not yet taken.
    waiting: AsyncMutex<mpsc::Receiver<Connection>>,
    /// The accepting task, and those that keep the configured peers linked.
    tasks: Vec<JoinHandle<()>>,
}

impl std::fmt::Debug for Endpoint {
    /// The node and where it listens.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Endpoint").field("id", &self.id()).field("local", &self.local()).finish_non_exhaustive()
    }
}

impl Endpoint {
    /// The endpoint of [`Endpoint::bind`], its lookup's intervals and lifetimes `timing` — shorter in the
    /// tests.
    pub(crate) async fn bind_timed(options: Options, credentials: Credentials, policy: Arc<dyn Policy>, random: SharedRandom, timing: crate::config::LookupTiming) -> Result<Endpoint, Error> {
        options.validate()?;
        let address = options.listen;
        #[cfg(feature = "lookup")]
        let lookup = start_lookup(&options, &credentials, &random, timing);
        #[cfg(not(feature = "lookup"))]
        let _ = timing;
        #[cfg(feature = "lookup")]
        let links = lookup.is_some();
        #[cfg(not(feature = "lookup"))]
        let links = false;
        let transport = transport(&options)?;
        let building = builder(&options, &credentials, &random, links)?;
        #[cfg(feature = "lookup")]
        let building = match &lookup {
            Some(lookup) => building.address_lookup(super::found::Found::new(lookup.clone())),
            None => building,
        };
        let iroh = building.bind().await.map_err(|error| Error::Bind { address, reason: error.to_string() })?;
        let mut tokens = ValidationTokenConfig::default();
        tokens.sent(0);
        let server = Arc::new(iroh.create_server_config_builder(alpns(&options, links)).set_transport_config(transport).set_validation_token_config(tokens).build());
        let own = admit::message(credentials.chain()).into();
        let admission = Admission { policy, alpn: options.alpn.clone(), versions: options.versions.clone(), own, prefix: options.prefix, lookup: false };
        let link_admission = links.then(|| Admission { alpn: crate::config::LOOKUP_PROTOCOL.to_vec(), versions: vec![crate::config::LOOKUP_VERSION], lookup: true, ..admission.clone() });
        let (events, _) = broadcast::channel(EVENTS);
        let places = Arc::new(Places::new(options.connections));
        let shared = Arc::new(Shared {
            admission,
            links: link_admission,
            options,
            places,
            server,
            events,
            known: Arc::new(Known::default()),
            #[cfg(feature = "lookup")]
            lookup,
        });
        let (sender, waiting) = mpsc::channel(WAITING);
        let tasks = vec![tokio::spawn(accept_all(iroh.clone(), Arc::clone(&shared), sender))];
        #[cfg(feature = "lookup")]
        let tasks = match &shared.lookup {
            Some(lookup) => {
                lookup.locators(iroh.addr().ip_addrs().copied().collect());
                let keeping = shared.options.lookup.peers.iter().map(|peer| tokio::spawn(keep_linked(iroh.clone(), Arc::clone(&shared), peer.clone(), timing)));
                tasks.into_iter().chain(keeping).collect()
            }
            None => tasks,
        };
        Ok(Endpoint { iroh, shared, waiting: AsyncMutex::new(waiting), tasks })
    }

    /// An endpoint on `options.listen` — every IPv6 and IPv4 address of the host when it is an
    /// unspecified IPv6 address —, proving `credentials`, admitting peers by `policy` — the lists by
    /// default (`crate::lists`) —, drawing every TLS random byte from `random`. Runs on the current tokio
    /// runtime.
    pub async fn bind(options: Options, credentials: Credentials, policy: Arc<dyn Policy>, random: SharedRandom) -> Result<Endpoint, Error> {
        Endpoint::bind_timed(options, credentials, policy, random, crate::config::LOOKUP_TIMING).await
    }

    /// The key of the node the endpoint proves.
    pub fn public_key(&self) -> PublicKey {
        PublicKey::from_bytes(*self.iroh.id().as_bytes())
    }

    /// The identifier of the node the endpoint proves.
    pub fn id(&self) -> crate::identity::NodeId {
        self.public_key().id()
    }

    /// The IP addresses and ports the endpoint is bound to.
    pub fn local(&self) -> Vec<SocketAddr> {
        self.iroh.bound_sockets()
    }

    /// The IP addresses and ports a peer can reach the endpoint at, as far as it knows them now: those of
    /// the host's interfaces, and the router's mapping when there is one.
    pub fn locators(&self) -> Vec<SocketAddr> {
        self.iroh.addr().ip_addrs().copied().collect()
    }

    /// A subscription to the endpoint's events, from now on.
    pub fn events(&self) -> Events {
        Events(self.shared.events.subscribe())
    }

    /// Dials the node whose key is `key` (FR-001, FR-007): at `locators` — IP addresses and ports, always
    /// both — or, with none given, at those the public table or the lookup among nodes finds. The
    /// handshake ends with no connection when the node there proves another key; admission follows; all
    /// within the opening time.
    pub async fn dial(&self, key: PublicKey, locators: &[SocketAddr]) -> Result<Connection, Error> {
        let shared = &self.shared;
        let connection = dial_with(&self.iroh, shared, key, locators, &shared.admission, shared.options.message).await?;
        shared.opened(&connection);
        Ok(connection)
    }

    /// The next connection a peer opened — proven and admitted —; `None` once the endpoint is closed.
    /// What was refused on the way is published as events.
    pub async fn accept(&self) -> Option<Connection> {
        self.waiting.lock().await.recv().await
    }

    /// The whole key of the node `address` names under the endpoint's prefix — a node's address, or one
    /// in its subnet (spec 007, FR-009, FR-013): the node itself, a peer it holds a connection to, a
    /// link's peer, a record found, or a lookup among the nodes within the deadline.
    #[cfg(feature = "lookup")]
    pub async fn lookup(&self, address: std::net::Ipv6Addr) -> Result<PublicKey, crate::lookup::Error> {
        use crate::identity::{NodeId, Subnet};
        use crate::lookup::{Error as LookupError, Failure, Sought};
        let prefix = self.shared.options.prefix;
        let sought = match NodeId::from_address(address, prefix) {
            Ok(id) => Sought::Node(id),
            Err(_) => Sought::Subnet(Subnet::from_address(address, prefix).map_err(|error| LookupError::NotCygnusAddress { address, reason: error.to_string() })?),
        };
        let own = self.public_key();
        if sought.matches(&own) {
            return Ok(own);
        }
        if let Some(key) = self.shared.known.find(|key| sought.matches(key)) {
            return Ok(key);
        }
        let Some(lookup) = &self.shared.lookup else {
            return Err(LookupError::Disabled { address });
        };
        lookup.find(sought).await.map(|found| found.key).map_err(|failure| match failure {
            Failure::NoLink => LookupError::NoLink { address },
            Failure::NotFound => LookupError::NotFound { address, deadline: self.shared.options.lookup.deadline },
            Failure::Ambiguous(first, second) => LookupError::Ambiguous { address, first: first.id(), second: second.id() },
            Failure::Full => LookupError::Full { address, limit: crate::lookup::HELD },
            Failure::Random(reason) => LookupError::Random { address, reason },
            Failure::Closed => LookupError::Closed { address },
        })
    }

    /// The lookup's state — its links, the root, the parent and the distance from it —, the whole picture
    /// now and then each change (spec 007, FR-013); `None` when the lookup is off.
    #[cfg(feature = "lookup")]
    pub fn lookup_state(&self) -> Option<crate::lookup::Watch> {
        self.shared.lookup.as_ref().map(crate::lookup::Handle::watch)
    }

    /// Closes the endpoint: every connection ends, and nothing more is dialed or accepted.
    pub async fn close(&self) {
        for task in &self.tasks {
            task.abort();
        }
        self.iroh.close().await;
    }

    /// The places in use — for the tests alone.
    #[cfg(test)]
    pub(super) fn places_used(&self) -> usize {
        self.shared.places.used()
    }
}

impl Drop for Endpoint {
    /// The endpoint gone, its tasks stop and the transport closes, on the runtime when one is there to
    /// run it.
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
        if !self.iroh.is_closed()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let iroh = self.iroh.clone();
            runtime.spawn(async move { iroh.close().await });
        }
    }
}
