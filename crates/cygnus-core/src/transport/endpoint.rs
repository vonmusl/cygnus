//! # The endpoint — bind, dial, accept, close (spec 004, FR-001, FR-007, FR-013, FR-021, FR-025, FR-027,
//! FR-035, FR-036; spec 007, FR-001, FR-002, FR-010, FR-011).
//!
//! One endpoint per node, on one UDP port, speaking iroh's protocol: it dials peers by their key and
//! accepts them there. Its TLS is cygnus's narrowed provider ([`crate::tls`]) under the identity's key,
//! with no session ever resumed and no relay; its ALPNs are the application protocol's name with each
//! version spoken (`name/version`), and — when the configuration turns it on — the members' protocol's
//! (`crate::members`), whose connections the replication the application plugs in takes apart from the
//! application's. It contacts nothing its configuration does not name: a peer is dialed at the locators
//! the dial gives, or, when it gives none, at those the members' table and the configuration hold for
//! its key, and a dial with none at all fails at once; it publishes its addresses in no public table and
//! announces nothing on the local network; and it asks the local router to map its port only when the
//! `portmapper` feature and the option are both on.
//!
//! The endpoint keeps its network's members' table, and signs the node's own record in it at bind and
//! again each time the transport's addresses change.
//!
//! The endpoint accepts on a task of its own: each connection that arrives takes a place of the ceiling
//! — or is refused before its handshake — and opens on a task of its own, within the opening time, so a
//! slow peer holds up no other. Only admitted connections are handed on, each to the queue of its
//! protocol; every refusal is published as an event, as is every application connection that opens or
//! ends, and the members' table tells of every connection of its protocol.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use iroh::endpoint::{presets, ConnectOptions, ConnectWithOptsError, IdleTimeout, IncomingAddr, QuicTransportConfig, ServerConfig, ValidationTokenConfig, VarInt};
use iroh::tls::CaTlsConfig;
use iroh::{EndpointAddr, EndpointId, RelayMode, SecretKey, Watcher};
use tokio::sync::{broadcast, mpsc, Mutex as AsyncMutex};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use super::admit::{self, Admission};
use super::{At, Connection, Ended, Error, Event, Events, Places, Side, EVENTS};
use crate::admission::Admission as Policy;
use crate::config::Options;
use crate::identity::PublicKey;
use crate::members::{MemoryStore, Members, Store, MAX_MEMBERS, MEMBERS_VERSION};
use crate::order::Ordering;
use crate::random::SharedRandom;
use crate::tls::{self, Credentials};

/// The connections opened and not yet taken by the application, before the endpoint waits.
const WAITING: usize = 64;

/// What the endpoint and its tasks share.
struct Shared<S: Store> {
    /// The admission of the application's peers.
    admission: Admission,
    /// The admission of the members' protocol's peers, when the endpoint serves it.
    served: Option<Admission>,
    /// The network's members' table.
    members: Members<S>,
    /// The options.
    options: Options,
    /// The places of the ceiling.
    places: Arc<Places>,
    /// The server configuration every accepted connection takes.
    server: Arc<ServerConfig>,
    /// Where the events go.
    events: broadcast::Sender<Event>,
}

impl<S: Store> Shared<S> {
    /// Publishes that `connection`, one of the application's, opened, and spawns the watch that
    /// publishes how it ends and the one that tells the policy every move of its path.
    fn opened(self: &Arc<Self>, connection: &Connection) {
        let peer = connection.peer().clone();
        connection.live.link.judged.publish(self.events.clone(), peer.public_key());
        tokio::spawn(super::follow(Arc::downgrade(&connection.live), connection.live.link.quic.path_events()));
        let _ = self.events.send(Event::Opened { peer: peer.clone(), remote: connection.remote() });
        let (shared, link) = (Arc::clone(self), Arc::clone(&connection.live.link));
        tokio::spawn(async move {
            let error = link.quic.closed().await;
            let ended: Ended = link.ended(&error);
            let _ = shared.events.send(Event::Ended { key: peer.public_key(), ended });
        });
    }

    /// Tells the members' table that `connection`, one of the members' protocol, opened, and spawns the
    /// watch that tells it when it ends and the one that tells the policy every move of its path.
    fn linked(self: &Arc<Self>, connection: &Connection) {
        let key = connection.peer().public_key();
        tokio::spawn(super::follow(Arc::downgrade(&connection.live), connection.live.link.quic.path_events()));
        self.members.linked(key, true);
        let (members, link) = (self.members.clone(), Arc::clone(&connection.live.link));
        tokio::spawn(async move {
            link.quic.closed().await;
            members.linked(key, false);
        });
    }

    /// The locators to dial `key` at when the dial gives none (FR-025): those the members' table holds
    /// for it, when the configuration reads the table, then those the configuration names, each once.
    fn found(&self, key: &PublicKey) -> Vec<SocketAddr> {
        let found = &self.options.found;
        let mut locators = if found.records { self.members.locators_of(key) } else { Vec::new() };
        for locator in found.peers.iter().filter(|named| named.key == *key).flat_map(|named| named.locators.iter()) {
            if !locators.contains(locator) {
                locators.push(*locator);
            }
        }
        locators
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

/// Where the connections accepted and admitted go, by protocol.
#[derive(Clone)]
struct Queues {
    /// The application's.
    application: mpsc::Sender<Connection>,
    /// The members' protocol's.
    members: mpsc::Sender<Connection>,
}

/// Opens one connection that arrived, on its place, within the opening time — admitted for the protocol
/// its handshake agreed —, and hands it to that protocol's queue in `queues` once admitted.
async fn open_accepted<S: Store>(shared: Arc<Shared<S>>, at: At, incoming: iroh::endpoint::Incoming, place: super::Place, queues: Queues) {
    let options = &shared.options;
    let opening = async {
        let accepting = incoming.accept_with(Arc::clone(&shared.server)).map_err(|error| Error::Handshake { at, refusal: None, by_peer: false, reason: error.to_string() })?;
        let quic = accepting.await.map_err(|error| admit::handshake_failed(&at, error, &options.versions))?;
        let served = shared.served.as_ref().filter(|served| admit::speaks(served, quic.alpn()));
        let (opened, at) = open(served.unwrap_or(&shared.admission), at, quic).await?;
        Ok((opened, at, served.is_some()))
    };
    let result = match timeout(options.opening, opening).await {
        Ok(result) => result,
        Err(_) => Err(Error::Timeout { at, limit: options.opening }),
    };
    match result {
        Ok((opened, at, members)) => {
            let connection = Connection::new(opened, at, options.message, options.opening, place);
            if members {
                shared.linked(&connection);
                let _ = queues.members.send(connection).await;
            } else {
                shared.opened(&connection);
                let _ = queues.application.send(connection).await;
            }
        }
        Err(error) => shared.refused(&error, at),
    }
}

/// Takes every connection that arrives on `iroh`: on a place of the ceiling, opened on a task of its
/// own and handed on once admitted; with no place left, refused before its handshake, and the refusal
/// published.
async fn accept_all<S: Store>(iroh: iroh::Endpoint, shared: Arc<Shared<S>>, queues: Queues) {
    while let Some(incoming) = iroh.accept().await {
        let remote = match incoming.remote_addr() {
            IncomingAddr::Ip(remote) => Some(plain(remote)),
            _ => None,
        };
        let at = At { peer: None, remote, side: Side::Accepting };
        match shared.places.take() {
            Some(place) => {
                tokio::spawn(open_accepted(Arc::clone(&shared), at, incoming, place, queues.clone()));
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

/// The ALPNs the endpoint speaks: the application protocol's of every version, newest first, then the
/// members' protocol's when the endpoint serves it.
fn alpns(options: &Options) -> Vec<Vec<u8>> {
    let mut alpns: Vec<Vec<u8>> = options.versions.iter().map(|version| admit::alpn(&options.alpn, *version)).collect();
    if options.members {
        alpns.push(admit::alpn(&options.members_alpn, MEMBERS_VERSION));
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
/// PKI, the ALPNs, no relay and no lookup — the empty preset —, the transport of `options`, no ticket
/// kept — so no session resumed and no early data sent (spec 004, FR-006, AD-05) —, the bind
/// addresses, and the port mapping only when `options` turns it on (FR-027, FR-035).
fn builder(options: &Options, credentials: &Credentials, random: &SharedRandom) -> Result<iroh::endpoint::Builder, Error> {
    let address = options.listen;
    let failed = |reason: String| Error::Bind { address, reason };
    let mut builder = iroh::Endpoint::builder(presets::Empty)
        .secret_key(SecretKey::from_bytes(&credentials.seed()))
        .crypto_provider(tls::provider(random, options.group, &options.peers))
        .ca_tls_config(servers())
        .alpns(alpns(options))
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
    Ok(builder)
}

/// The transport's endpoint as cygnus builds it, keeping tickets as `resumes` says — for the tests
/// alone, which show that cygnus's setting leaves no session to resume.
#[cfg(test)]
pub(super) async fn raw(options: &Options, credentials: &Credentials, resumes: bool) -> iroh::Endpoint {
    let random: SharedRandom = std::sync::Arc::new(crate::random::OsRandom);
    let tickets = if resumes { 256 } else { 0 };
    builder(options, credentials, &random).unwrap().max_tls_tickets(tickets).bind().await.unwrap()
}

/// Dials the node whose key is `key` at `locators` under `admission`'s protocol, its newest version
/// first, and opens the connection: the handshake, which ends with no connection when the node there
/// proves another key, then admission, all within the opening time; its messages are `message` bytes at
/// most. With no locator it fails at once, before it takes a place or sends anything, and publishes
/// nothing, since no peer was reached (FR-025). A refusal is published.
async fn dial_with<S: Store>(iroh: &iroh::Endpoint, shared: &Arc<Shared<S>>, key: PublicKey, locators: &[SocketAddr], admission: &Admission, message: usize) -> Result<Connection, Error> {
    if locators.is_empty() {
        return Err(Error::NoLocator { key });
    }
    let at = At { peer: Some(key), remote: locators.first().copied().map(plain), side: Side::Dialing };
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

/// Signs the node's record in `members` at the transport's addresses, now and each time they change,
/// until the endpoint is gone (spec 007, FR-011): the table signs anew only when the locators differ
/// from those its last record names.
async fn locate<S: Store>(mut addresses: impl Watcher<Value = EndpointAddr>, members: Members<S>) {
    loop {
        let locators: Vec<SocketAddr> = addresses.get().ip_addrs().copied().collect();
        members.locate(&locators);
        if addresses.updated().await.is_err() {
            return;
        }
    }
}

/// A node's endpoint: one UDP port, both ways; its members' table kept in the store `S` (spec 007,
/// FR-021), [`MemoryStore`] unless the application plugs in its own.
pub struct Endpoint<S: Store = MemoryStore> {
    /// The transport's endpoint.
    iroh: iroh::Endpoint,
    /// What the endpoint and its tasks share.
    shared: Arc<Shared<S>>,
    /// The application's connections accepted, admitted and not yet taken.
    waiting: AsyncMutex<mpsc::Receiver<Connection>>,
    /// The members' protocol's connections accepted, admitted and not yet taken.
    linking: AsyncMutex<mpsc::Receiver<Connection>>,
    /// The accepting task.
    accepting: JoinHandle<()>,
    /// The task that signs the node's record anew when its addresses change.
    locating: JoinHandle<()>,
}

impl<S: Store> std::fmt::Debug for Endpoint<S> {
    /// The node and where it listens.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Endpoint").field("key", &self.public_key()).field("local", &self.local()).finish_non_exhaustive()
    }
}

impl Endpoint {
    /// An endpoint on `options.listen` — every IPv6 and IPv4 address of the host when it is an
    /// unspecified IPv6 address —, proving `credentials`, asking to be admitted to the network of
    /// `options.network` — or the root its chain ends at —, admitting peers by `policy` — the
    /// revocations and the access rules by default (`crate::access`) —, drawing every TLS random byte
    /// from `random`, its own records ordered by `ordering` (`crate::order`; spec 007, FR-020), its
    /// members' table in memory. Its record is signed before it returns. Runs on the current tokio
    /// runtime.
    pub async fn bind(options: Options, credentials: Credentials, policy: Arc<dyn Policy>, random: SharedRandom, ordering: Box<dyn Ordering>) -> Result<Endpoint, Error> {
        Endpoint::bind_with(options, credentials, policy, random, ordering, MemoryStore::new()).await
    }
}

impl<S: Store> Endpoint<S> {
    /// An endpoint as [`Endpoint::bind`] binds one, its members' table kept in `store` (spec 007,
    /// FR-021): every record `store` holds is judged again first — a signature or three each, on a
    /// blocking thread, off the runtime's —, and each one refused is taken out of it
    /// ([`Members::refused_at_start`]).
    pub async fn bind_with(options: Options, credentials: Credentials, policy: Arc<dyn Policy>, random: SharedRandom, ordering: Box<dyn Ordering>, store: S) -> Result<Endpoint<S>, Error> {
        options.validate()?;
        let address = options.listen;
        let network = crate::config::Config::network(&options, &credentials);
        let members = if store.is_empty() {
            Members::new(network, credentials.clone(), Arc::clone(&policy), ordering, MAX_MEMBERS, store)
        } else {
            let (credentials, policy) = (credentials.clone(), Arc::clone(&policy));
            tokio::task::spawn_blocking(move || Members::new(network, credentials, policy, ordering, MAX_MEMBERS, store))
                .await
                .map_err(|error| Error::Bind { address, reason: format!("judging the records its store held failed: {error}") })?
        };
        let transport = transport(&options)?;
        let iroh = builder(&options, &credentials, &random)?.bind().await.map_err(|error| Error::Bind { address, reason: error.to_string() })?;
        let mut tokens = ValidationTokenConfig::default();
        tokens.sent(0);
        let server = Arc::new(iroh.create_server_config_builder(alpns(&options)).set_transport_config(transport).set_validation_token_config(tokens).build());
        let own: Arc<[u8]> = admit::message(&network, credentials.chain()).into();
        let served = options.members.then(|| Admission {
            policy: Arc::clone(&policy),
            alpn: options.members_alpn.clone(),
            versions: vec![MEMBERS_VERSION],
            own: Arc::clone(&own),
            members: true,
        });
        let admission = Admission { policy, alpn: options.alpn.clone(), versions: options.versions.clone(), own, members: false };
        let (events, _) = broadcast::channel(EVENTS);
        let places = Arc::new(Places::new(options.connections));
        let shared = Arc::new(Shared { admission, served, members: members.clone(), options, places, server, events });
        let (application, waiting) = mpsc::channel(WAITING);
        let (linked, linking) = mpsc::channel(WAITING);
        let accepting = tokio::spawn(accept_all(iroh.clone(), Arc::clone(&shared), Queues { application, members: linked }));
        members.locate(&iroh.addr().ip_addrs().copied().collect::<Vec<_>>());
        let locating = tokio::spawn(locate(iroh.watch_addr(), members));
        Ok(Endpoint { iroh, shared, waiting: AsyncMutex::new(waiting), linking: AsyncMutex::new(linking), accepting, locating })
    }

    /// The key of the node the endpoint proves.
    pub fn public_key(&self) -> PublicKey {
        PublicKey::from_bytes(*self.iroh.id().as_bytes())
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

    /// The network's members' table, which the endpoint keeps and signs the node's record in (spec 007).
    pub fn members(&self) -> &Members<S> {
        &self.shared.members
    }

    /// Dials the node whose key is `key` (FR-001, FR-007, FR-025): at `locators` — IP addresses and
    /// ports, always both, however the application found them —, or, when the dial gives none, at those
    /// the members' table holds for the key — unless the configuration says not to read it — and those
    /// the configuration names for it; with none at all, the dial fails at once, naming the key. The
    /// handshake ends with no connection when the node there proves another key; admission follows;
    /// all within the opening time.
    pub async fn dial(&self, key: PublicKey, locators: &[SocketAddr]) -> Result<Connection, Error> {
        let shared = &self.shared;
        let found = if locators.is_empty() { shared.found(&key) } else { locators.to_vec() };
        let connection = dial_with(&self.iroh, shared, key, &found, &shared.admission, shared.options.message).await?;
        shared.opened(&connection);
        Ok(connection)
    }

    /// Dials the node whose key is `key` on the members' protocol (spec 007, FR-001), at its locators as
    /// [`Endpoint::dial`] finds them, for the replication the application plugs in; fails at once when
    /// the endpoint does not serve the protocol.
    pub async fn dial_members(&self, key: PublicKey, locators: &[SocketAddr]) -> Result<Connection, Error> {
        let shared = &self.shared;
        let served = shared.served.as_ref().ok_or(Error::Unserved)?;
        let found = if locators.is_empty() { shared.found(&key) } else { locators.to_vec() };
        let connection = dial_with(&self.iroh, shared, key, &found, served, shared.options.message).await?;
        shared.linked(&connection);
        Ok(connection)
    }

    /// The next connection a peer opened — proven and admitted —; `None` once the endpoint is closed.
    /// What was refused on the way is published as events.
    pub async fn accept(&self) -> Option<Connection> {
        self.waiting.lock().await.recv().await
    }

    /// The next connection a peer opened on the members' protocol — proven and admitted —, for the
    /// replication (spec 007, FR-001); `None` at once when the endpoint does not serve the protocol, and
    /// once it is closed.
    pub async fn accept_members(&self) -> Option<Connection> {
        self.shared.served.as_ref()?;
        self.linking.lock().await.recv().await
    }

    /// Closes the endpoint: every connection ends, and nothing more is dialed or accepted.
    pub async fn close(&self) {
        self.accepting.abort();
        self.locating.abort();
        self.iroh.close().await;
    }

    /// The places in use — for the tests alone.
    #[cfg(test)]
    pub(super) fn places_used(&self) -> usize {
        self.shared.places.used()
    }
}

impl<S: Store> Drop for Endpoint<S> {
    /// The endpoint gone, its task stops and the transport closes, on the runtime when one is there to
    /// run it.
    fn drop(&mut self) {
        self.accepting.abort();
        self.locating.abort();
        if !self.iroh.is_closed()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let iroh = self.iroh.clone();
            runtime.spawn(async move { iroh.close().await });
        }
    }
}
