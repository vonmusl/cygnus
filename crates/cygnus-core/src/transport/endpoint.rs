//! # The endpoint — bind, dial, accept, close (spec 004, FR-001, FR-007, FR-013, FR-021, FR-025, FR-027,
//! FR-035, FR-036, FR-037, FR-040, FR-047; spec 007, FR-001, FR-002, FR-010, FR-011, FR-022; spec 013,
//! FR-017 to FR-019).
//!
//! One endpoint for each network the node belongs to, on one UDP port, speaking iroh's protocol: it
//! dials peers by their key and accepts them there. Two endpoints of one key in one process share none
//! of their state — their transport, options, policy, relays, table and events are each their own —, so
//! one closes, and another binds, with the other untouched (FR-047). Its TLS runs on the application's backend ([`crate::tls`]), refused before
//! anything is built when it lacks a piece, under the identity's key, with no session ever resumed and
//! no relay; its ALPNs are the application protocol's name with each
//! version spoken (`name/version`), and — when the configuration turns it on — the members' protocol's
//! (`crate::members`), whose connections the replication the application plugs in takes apart from the
//! application's. It contacts nothing its configuration does not name: a peer is dialed at the locators
//! the dial gives, or, when it gives none, at those the members' table and the configuration hold for
//! its key, and a dial with none at all fails at once; it publishes its addresses in no public table and
//! announces nothing on the local network; and it asks the local router to map its port only when the
//! `portmapper` feature and the option are both on.
//!
//! The endpoint keeps its network's members' table — built with it, or before it by the application
//! ([`Members::new`], spec 007 FR-022), and used by no other endpoint while it is open —, and signs the
//! node's own record in it at bind and again each time its place changes: the transport's addresses,
//! the home relay it is at, or the relays it declares.
//!
//! Relays (spec 013): the transport's relay map holds the home candidates, and iroh keeps the node at
//! the nearest; every relay's certificate is checked by what the node knows of relays
//! ([`crate::tls::relay`]); a dial by key alone goes through the relays its record names that this node
//! may dial through, at once beside its locators; the relays the network announces are taken and left
//! on a task of their own ([`super::relays`]); the application may declare others while it runs
//! ([`Endpoint::set_relays`]); and the transport's reports are kept for it ([`Endpoint::reports`]).
//!
//! The endpoint accepts on a task of its own: each connection that arrives takes a place of the ceiling
//! — or is refused before its handshake — and opens on a task of its own, within the opening time, so a
//! slow peer holds up no other. Only admitted connections are handed on, each to the queue of its
//! protocol; every refusal is published as an event, as is every application connection that opens or
//! ends, and the members' table tells of every connection of its protocol.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use iroh::endpoint::{presets, ConnectOptions, ConnectWithOptsError, IdleTimeout, IncomingAddr, NetReportConfig, QuicTransportConfig, QuicTransportConfigBuilder, ServerConfig, ValidationTokenConfig, VarInt};
use iroh::tls::CaTlsConfig;
use iroh::{EndpointAddr, EndpointId, RelayMode, SecretKey, Watcher};
use tokio::sync::{broadcast, mpsc, watch, Mutex as AsyncMutex};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use super::admit::{self, Admission};
use super::relays::{self, Announcing, Relaying};
use super::{At, Connection, Dial, Error, Event, Events, Places, Reports, Side, EVENTS};
use crate::admission::Admission as Policy;
use crate::config::Options;
use crate::identity::PublicKey;
use crate::members::{InUse, MemoryStore, Members, Place, Store, MEMBERS_VERSION};
use crate::relay::{Listed, RelayInfo, RelayRef, RelayUrl};
use crate::order::Ordering;
use crate::backend::{self, Backend};
use crate::relay::{Check, Relays};
use crate::tls::{self, Credentials};

/// The connections opened and not yet taken by the application, before the endpoint waits.
const WAITING: usize = 64;

/// What the endpoint and its tasks share.
struct Shared<S: Store> {
    /// The admission of the application's peers.
    admission: Admission,
    /// The admission of the members' protocol's peers, when the endpoint serves it.
    served: Option<Admission>,
    /// The network's members' table, as the endpoint uses it.
    members: InUse<S>,
    /// The options.
    options: Options,
    /// The places of the ceiling.
    places: Arc<Places>,
    /// The server configuration every accepted connection takes.
    server: Arc<ServerConfig>,
    /// Where the events go.
    events: broadcast::Sender<Event>,
    /// The relays.
    relaying: Arc<Relaying>,
    /// Whether the backend checks a relay under the Web PKI.
    web_pki: bool,
    /// The transport's reports, as the application is shown them.
    reports: watch::Receiver<Option<crate::relay::Report>>,
    /// The QUIC transport of the options, for a dial that starts from a round trip of its own (FR-048).
    tuned: QuicTransportConfigBuilder,
}

/// Where a dial goes: the locators, the relays to go through, and the relays the peer's record names.
#[derive(Default)]
struct Reach {
    /// The IP addresses and ports.
    locators: Vec<SocketAddr>,
    /// The relays in common, this node's dial relays among those the record names.
    relays: Vec<RelayUrl>,
    /// The relays the record names.
    named: Vec<RelayRef>,
}

impl<S: Store> Shared<S> {
    /// Publishes that `connection`, one of the application's, opened, and spawns its watch, which tells
    /// the policy every move of its path and publishes how it ends.
    fn opened(self: &Arc<Self>, connection: &Connection) {
        let peer = connection.peer().clone();
        let key = peer.public_key();
        let live = &connection.live;
        live.link.judged.publish(self.events.clone(), key);
        let _ = self.events.send(Event::Opened { peer, remote: connection.remote() });
        tokio::spawn(super::watch(Arc::downgrade(live), Arc::clone(&live.link), live.link.quic.path_events(), self.events.clone(), move |link, error, published| {
            let _ = published.send(Event::Ended { key, ended: link.ended(error) });
        }));
    }

    /// Tells the members' table that `connection`, one of the members' protocol, opened, and spawns its
    /// watch, which tells the policy every move of its path and the table when it ends.
    fn linked(self: &Arc<Self>, connection: &Connection) {
        let key = connection.peer().public_key();
        let live = &connection.live;
        self.members.linked(key, true);
        let members = self.members.clone();
        tokio::spawn(super::watch(Arc::downgrade(live), Arc::clone(&live.link), live.link.quic.path_events(), self.events.clone(), move |_, _, _| {
            members.linked(key, false);
        }));
    }

    /// Where to dial `key` when the dial gives no locator (FR-025; spec 007, FR-010; spec 013, FR-002):
    /// the locators the members' table holds for it, when the configuration reads the table, then those
    /// the configuration names, each once; and the relays its record names that are this node's dial
    /// relays.
    fn found(&self, key: &PublicKey) -> Reach {
        let found = &self.options.found;
        let (mut locators, named) = if found.records { self.members.reach_of(key) } else { Default::default() };
        for locator in found.peers.iter().filter(|named| named.key == *key).flat_map(|named| named.locators.iter()) {
            if !locators.contains(locator) {
                locators.push(*locator);
            }
        }
        let relays = self.relaying.dial_for(&named);
        Reach { locators, relays, named }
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
            let connection = Connection::new(opened, at, options.message, options.opening, place, Arc::clone(&shared.relaying));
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

/// The QUIC transport every connection of `options` takes: the caps on streams — both ways, the
/// application's and one for admission, and one way (FR-010) —, the idle time, the windows, and what is
/// held of datagrams, received and to be sent (FR-012); keep-alive is the transport's own heartbeat
/// (FR-015). A dial that starts from a round trip builds it again with that round trip (FR-048): the
/// transport takes a dial's configuration whole, in place of the endpoint's.
fn transport(options: &Options) -> Result<QuicTransportConfigBuilder, Error> {
    let idle = IdleTimeout::try_from(options.idle).map_err(|_| Error::Bind { address: options.listen, reason: format!("an idle time of {:?} is too long", options.idle) })?;
    Ok(QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(VarInt::from_u32(u32::from(options.streams) + 1))
        .max_concurrent_uni_streams(VarInt::from_u32(u32::from(options.one_way)))
        .max_idle_timeout(Some(idle))
        .stream_receive_window(VarInt::from_u32(options.window.stream))
        .receive_window(VarInt::from_u32(options.window.connection))
        .datagram_receive_buffer_size(Some(options.datagrams))
        .datagram_send_buffer_size(options.datagrams_out))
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

/// How the transport's servers' certificates are checked (spec 004, FR-034, FR-040; spec 013, FR-001):
/// by what `relaying` knows of the host — a pinned key, checked with the identity's Ed25519, or the
/// Web PKI's roots the transport embeds, the signatures checked by `backend`'s own algorithms alone,
/// the provider the transport hands in carrying the rest —, and a host no relay is known at refused.
fn servers<B: Backend>(relaying: &Arc<Relaying>, backend: &'static B) -> CaTlsConfig {
    let relaying = Arc::clone(relaying);
    CaTlsConfig::custom_server_cert_verifier(Arc::new(move |provider| {
        let checks = tls::web_pki(backend);
        let web_pki = match checks.web_pki {
            Some(algorithms) => Some(CaTlsConfig::default().server_cert_verifier(tls::checking(&provider, algorithms))?),
            None => None,
        };
        let pins: Arc<dyn tls::relay::Pins> = Arc::clone(&relaying) as Arc<dyn tls::relay::Pins>;
        Ok(tls::relay::verifier(pins, web_pki, checks.handshakes))
    }))
}

/// Whether `backend` can serve an endpoint of `relays`: every piece it must give, and a Web PKI check
/// when a relay is declared under the Web PKI (spec 004, FR-037, FR-040). Nothing is built before.
fn usable<B: Backend>(backend: &B, relays: &Relays) -> Result<(), Error> {
    backend::check(backend)?;
    verifiable(!backend.web_pki().is_empty(), relays)
}

/// Whether every relay of `relays` can be checked, by a backend that checks the Web PKI when `web_pki`
/// says so: refused, naming the first relay declared under the Web PKI, when it does not (FR-040).
fn verifiable(web_pki: bool, relays: &Relays) -> Result<(), Error> {
    if !web_pki {
        let declared = relays.home.iter().chain(relays.dial.iter().flatten());
        if let Some(relay) = declared.into_iter().find(|relay| matches!(relay.check, Check::WebPki)) {
            return Err(Error::Unverifiable { url: relay.url.clone() });
        }
    }
    Ok(())
}

/// What the transport probes of its relays: their latency, over HTTPS and QUIC address discovery,
/// and no captive portal — a check over plain HTTP.
fn net_report() -> NetReportConfig {
    let mut config = NetReportConfig::default();
    config.captive_portal_check = false;
    config
}

/// The transport's builder for `options`, proving `credentials`, on `backend`, its relays
/// `relaying`'s: the backend's provider, offered to peers and to the transport's servers alike, the servers
/// checked by what the node knows of relays, the ALPNs, no lookup — the empty preset —, a relay map of
/// the home candidates alone, empty when there is none (spec 013, FR-001), no captive-portal check —
/// a plain HTTP request to port 80 of a relay's host, a service the configuration never named, readable
/// on the wire (spec 013, FR-001; research R9 of feature 022) —, the transport of `options`, no ticket kept — so no
/// session resumed and no early data sent (spec 004, FR-006, AD-05) —, the bind addresses, and the port
/// mapping only when `options` turns it on (FR-027, FR-035).
fn builder<B: Backend>(options: &Options, credentials: &Credentials, backend: &'static B, relaying: &Arc<Relaying>) -> Result<iroh::endpoint::Builder, Error> {
    let address = options.listen;
    let failed = |reason: String| Error::Bind { address, reason };
    let mut builder = iroh::Endpoint::builder(presets::Empty)
        .secret_key(SecretKey::from_bytes(&credentials.seed()))
        .crypto_provider(tls::provider(backend))
        .ca_tls_config(servers(relaying, backend))
        .alpns(alpns(options))
        .relay_mode(RelayMode::Custom(relays::map_of(&relaying.home())))
        .net_report_config(net_report())
        .transport_config(transport(options)?.build())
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
    let tickets = if resumes { 256 } else { 0 };
    let relaying = Arc::new(Relaying::new(credentials.public_key(), options.relays.clone(), broadcast::channel(1).0).unwrap());
    builder(options, credentials, crate::test_backend::backend(), &relaying).unwrap().max_tls_tickets(tickets).bind().await.unwrap()
}

/// Dials the node whose key is `key` at `reach` under `admission`'s protocol, its newest version first,
/// and opens the connection: the handshake — over the relays at once beside the locators, the transport
/// searching for a direct path the while (spec 013, FR-003) —, which ends with no connection when the
/// node there proves another key, then admission, all within the opening time; its messages are
/// `message` bytes at most. With no locator and no relay it fails at once, before it takes a place or
/// sends anything, and publishes nothing, since no peer was reached (FR-025); and when the peer's
/// record names relays none of which this node may dial through, a dial that fails so — at once, or
/// when no locator answered within the opening time — names the relays on both sides (spec 013, edge
/// case 1). A refusal is published. The dial's loss recovery starts from the round trip `dial` hands,
/// within its bounds, or from the transport's own (FR-048).
async fn dialed<S: Store>(iroh: &iroh::Endpoint, shared: &Arc<Shared<S>>, key: PublicKey, reach: &Reach, admission: &Admission, dial: Dial) -> Result<Connection, Error> {
    let locators = &reach.locators;
    if locators.is_empty() && reach.relays.is_empty() {
        if !reach.named.is_empty() {
            return Err(crate::relay::Error::Unreachable { key, peer: Listed(reach.named.clone()), dial: Listed(shared.relaying.dial()) }.into());
        }
        return Err(Error::NoLocator { key });
    }
    let at = At { peer: Some(key), remote: locators.first().copied().map(plain), side: Side::Dialing };
    let place = shared.places.take().ok_or(Error::Full { at, limit: shared.options.connections })?;
    let id = EndpointId::from_bytes(&key.to_bytes()).map_err(|error| Error::Dial { at, reason: error.to_string() })?;
    let address = locators.iter().fold(EndpointAddr::new(id), |address, locator| address.with_ip_addr(*locator));
    let address = reach.relays.iter().filter_map(relays::theirs).fold(address, EndpointAddr::with_relay_url);
    let alpns: Vec<Vec<u8>> = admission.versions.iter().map(|version| admit::alpn(&admission.alpn, *version)).collect();
    let options = match dial.initial_rtt() {
        Some(rtt) => ConnectOptions::new().with_transport_config(shared.tuned.clone().initial_rtt(rtt).build()),
        None => ConnectOptions::new(),
    };
    let options = options.with_additional_alpns(alpns[1..].to_vec());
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
        Ok((opened, at)) => Ok(Connection::new(opened, at, shared.options.message, shared.options.opening, place, Arc::clone(&shared.relaying))),
        Err(error) => {
            shared.refused(&error, at);
            match error {
                Error::Timeout { .. } if reach.relays.is_empty() && !reach.named.is_empty() => Err(crate::relay::Error::Unreachable { key, peer: Listed(reach.named.clone()), dial: Listed(shared.relaying.dial()) }.into()),
                error => Err(error),
            }
        }
    }
}

/// The node's place at the transport's address `address`: its IP addresses and ports, the home relay
/// it is at as its record names it — none while it only measures (spec 013, FR-019) —, and the relay
/// server it runs, `serves`.
pub(super) fn place_of(address: &EndpointAddr, relaying: &Relaying, serves: &Option<RelayUrl>) -> Place {
    let locators = address.ip_addrs().copied().collect();
    let relays = if relaying.measuring() { Vec::new() } else { address.relay_urls().filter_map(|url| relaying.reference(url)).collect() };
    Place { locators, relays, serves: serves.clone() }
}

/// What the task that follows the node's place needs.
struct Locating<S: Store> {
    /// The members' table the record is signed in, as the endpoint uses it.
    members: InUse<S>,
    /// The relays.
    relaying: Arc<Relaying>,
    /// The relay server the node runs.
    serves: Option<RelayUrl>,
    /// Where the events go.
    events: broadcast::Sender<Event>,
}

/// Signs the node's record in the members' table at its place, now and each time the transport's
/// address changes, until the endpoint is gone (spec 007, FR-011): the table signs anew only when the
/// place differs from the one its last record names. Each move to another home relay, or to none, is
/// published (spec 013, FR-002).
async fn locate<S: Store>(mut addresses: impl Watcher<Value = EndpointAddr>, locating: Locating<S>, mut home: Option<RelayInfo>) {
    loop {
        let address = addresses.get();
        locating.members.place(&place_of(&address, &locating.relaying, &locating.serves));
        let now = address.relay_urls().next().and_then(|url| locating.relaying.info(url));
        if now != home {
            let _ = locating.events.send(Event::Home(now.clone()));
            home = now;
        }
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
    /// The task that signs the node's record anew when its place changes.
    locating: JoinHandle<()>,
    /// The task that takes and leaves the relays the network announces.
    announcing: JoinHandle<()>,
    /// The task that keeps the transport's reports.
    reporting: JoinHandle<()>,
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
    /// revocations and the access rules by default (`crate::access`) —, its every primitive but the
    /// identity's Ed25519 the application's `backend`'s (`crate::backend`; spec 004, FR-037) — checked
    /// first, and refused, saying what it lacks, before anything is built —, its own records ordered by
    /// `ordering` (`crate::order`; spec 007, FR-020), its members' table in memory. Its record is signed
    /// before it returns. Runs on the current tokio runtime.
    pub async fn bind<B: Backend>(options: Options, credentials: Credentials, policy: Arc<dyn Policy>, backend: &'static B, ordering: Box<dyn Ordering>) -> Result<Endpoint, Error> {
        Endpoint::bind_with(options, credentials, policy, backend, ordering, MemoryStore::new()).await
    }
}

impl<S: Store> Endpoint<S> {
    /// An endpoint as [`Endpoint::bind`] binds one, its members' table kept in `store` (spec 007,
    /// FR-021): every record `store` holds is judged again first — a signature or three each, on a
    /// blocking thread, off the runtime's —, and each one refused is taken out of it
    /// ([`Members::refused_at_start`]). It is [`Members::new`] followed by [`Endpoint::bind_members`].
    pub async fn bind_with<B: Backend>(options: Options, credentials: Credentials, policy: Arc<dyn Policy>, backend: &'static B, ordering: Box<dyn Ordering>, store: S) -> Result<Endpoint<S>, Error> {
        options.validate()?;
        usable(backend, &options.relays)?;
        let address = options.listen;
        let network = crate::config::Config::network(&options, &credentials);
        let members = if store.is_empty() {
            Members::new(network, credentials, policy, ordering, store)
        } else {
            tokio::task::spawn_blocking(move || Members::new(network, credentials, policy, ordering, store))
                .await
                .map_err(|error| Error::Bind { address, reason: format!("judging the records its store held failed: {error}") })?
        };
        Endpoint::bind_members(options, backend, members).await
    }

    /// An endpoint as [`Endpoint::bind`] binds one, with the members' table `members` the application
    /// built ([`Members::new`]; spec 007, FR-022): the table's credentials — the node's key and chain —
    /// and its policy are the endpoint's, and every record it holds is kept with no second judgement. The
    /// table must be of the network the endpoint asks to be admitted to, and no other open endpoint may
    /// use it; the endpoint uses it until it closes or is dropped, and the table, then as the endpoint
    /// left it, may be bound again.
    pub async fn bind_members<B: Backend>(options: Options, backend: &'static B, members: Members<S>) -> Result<Endpoint<S>, Error> {
        options.validate()?;
        usable(backend, &options.relays)?;
        let network = crate::config::Config::network(&options, members.credentials());
        if network != members.network() {
            return Err(Error::OtherNetwork { table: members.network(), asked: network });
        }
        let used = members.used().ok_or(Error::TableInUse { network })?;
        let bound = Endpoint::bound(options, backend, used.clone()).await;
        if bound.is_err() {
            used.release();
        }
        bound
    }

    /// The endpoint for `options`, on `backend`, with the members' table `members` in use: the
    /// transport bound, its tasks started, and the node's record signed at its first place.
    async fn bound<B: Backend>(options: Options, backend: &'static B, members: InUse<S>) -> Result<Endpoint<S>, Error> {
        let address = options.listen;
        let (credentials, policy) = (members.credentials().clone(), members.policy());
        let network = members.network();
        let tuned = transport(&options)?;
        let (events, _) = broadcast::channel(EVENTS);
        let relaying = Arc::new(Relaying::new(credentials.public_key(), options.relays.clone(), events.clone())?);
        let iroh = builder(&options, &credentials, backend, &relaying)?.bind().await.map_err(|error| Error::Bind { address, reason: error.to_string() })?;
        let mut tokens = ValidationTokenConfig::default();
        tokens.sent(0);
        let server = Arc::new(iroh.create_server_config_builder(alpns(&options)).set_transport_config(tuned.clone().build()).set_validation_token_config(tokens).build());
        let own: Arc<[u8]> = admit::message(&network, credentials.chain()).into();
        let served = options.members.then(|| Admission {
            policy: Arc::clone(&policy),
            alpn: options.members_alpn.clone(),
            versions: vec![MEMBERS_VERSION],
            own: Arc::clone(&own),
            members: true,
        });
        let judge = Arc::clone(&policy);
        let admission = Admission { policy, alpn: options.alpn.clone(), versions: options.versions.clone(), own, members: false };
        let places = Arc::new(Places::new(options.connections));
        let serves = options.serves.clone();
        let (published, reports) = watch::channel(None);
        let web_pki = !backend.web_pki().is_empty();
        let shared = Arc::new(Shared { admission, served, members: members.clone(), options, places, server, events: events.clone(), relaying: Arc::clone(&relaying), web_pki, reports, tuned });
        let (application, waiting) = mpsc::channel(WAITING);
        let (linked, linking) = mpsc::channel(WAITING);
        let accepting = tokio::spawn(accept_all(iroh.clone(), Arc::clone(&shared), Queues { application, members: linked }));
        let reporting = tokio::spawn(relays::report(iroh.net_report(), Arc::clone(&relaying), published));
        let first = iroh.addr();
        members.place(&place_of(&first, &relaying, &serves));
        let home = first.relay_urls().next().and_then(|url| relaying.info(url));
        let announced = Announcing { iroh: iroh.clone(), relaying: Arc::clone(&relaying), members: members.clone(), policy: judge, network, serves: serves.clone(), events: events.clone() };
        let announcing = tokio::spawn(relays::announce(announced));
        let locating = tokio::spawn(locate(iroh.watch_addr(), Locating { members, relaying, serves, events }, home));
        Ok(Endpoint { iroh, shared, waiting: AsyncMutex::new(waiting), linking: AsyncMutex::new(linking), accepting, locating, announcing, reporting })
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

    /// The home relay the node is at now, when it is at one (spec 013, FR-002).
    pub fn home(&self) -> Option<RelayInfo> {
        self.iroh.addr().relay_urls().next().and_then(|url| self.shared.relaying.info(url))
    }

    /// Every relay the node may use now — its home candidates and its dial relays, declared and
    /// announced —, each marked with whether it applies the network's rules (spec 013, FR-011).
    pub fn relays(&self) -> Vec<RelayInfo> {
        self.shared.relaying.all()
    }

    /// Replaces the relays the node declares — its home relays, its dial relays and whether it only
    /// measures — with `relays`, while the endpoint runs (spec 013, FR-017): taken whole, when they are
    /// valid as a configuration's are, the backend can check each of them, and no other endpoint of the
    /// node's key holds one (FR-012); refused whole otherwise, naming the relay and why, and nothing
    /// changed. A relay no longer known is left as a relay the network stops announcing is (AD-01): the
    /// transport gives it up as its home at once, and takes its home among the candidates it measures
    /// anew; the node's record is signed anew where its place changes; no connection to a peer closes.
    pub async fn set_relays(&self, relays: Relays) -> Result<(), Error> {
        relays.validate()?;
        verifiable(self.shared.web_pki, &relays)?;
        self.shared.relaying.declare(relays).ok_or(Error::Closed)??;
        relays::remap(&self.iroh, &self.shared.relaying, &self.shared.members, &self.shared.options.serves).await;
        Ok(())
    }

    /// A subscription to the transport's reports of how the node reaches each home relay — the round
    /// trip over UDP on IPv4, on IPv6 and over HTTPS, or none — (spec 013, FR-018): the latest report
    /// first, then each new one; the first is made as the endpoint binds, and a new one each time the
    /// transport measures again, every 20 to 26 seconds and when the relays change.
    pub fn reports(&self) -> Reports {
        Reports::new(self.shared.reports.clone())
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
        self.dial_with(key, locators, Dial::default()).await
    }

    /// Dials the node whose key is `key` as [`Endpoint::dial`] does, starting as `dial` says: from the
    /// round trip the application measured before over the same network, within its bounds (FR-048).
    pub async fn dial_with(&self, key: PublicKey, locators: &[SocketAddr], dial: Dial) -> Result<Connection, Error> {
        let shared = &self.shared;
        let found = if locators.is_empty() { shared.found(&key) } else { Reach { locators: locators.to_vec(), ..Reach::default() } };
        let connection = dialed(&self.iroh, shared, key, &found, &shared.admission, dial).await?;
        shared.opened(&connection);
        Ok(connection)
    }

    /// Dials the node whose key is `key` on the members' protocol (spec 007, FR-001), at its locators as
    /// [`Endpoint::dial`] finds them, for the replication the application plugs in; fails at once when
    /// the endpoint does not serve the protocol.
    pub async fn dial_members(&self, key: PublicKey, locators: &[SocketAddr]) -> Result<Connection, Error> {
        self.dial_members_with(key, locators, Dial::default()).await
    }

    /// Dials the node whose key is `key` on the members' protocol as [`Endpoint::dial_members`] does,
    /// starting as `dial` says (FR-048).
    pub async fn dial_members_with(&self, key: PublicKey, locators: &[SocketAddr], dial: Dial) -> Result<Connection, Error> {
        let shared = &self.shared;
        let served = shared.served.as_ref().ok_or(Error::Unserved)?;
        let found = if locators.is_empty() { shared.found(&key) } else { Reach { locators: locators.to_vec(), ..Reach::default() } };
        let connection = dialed(&self.iroh, shared, key, &found, served, dial).await?;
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

    /// Closes the endpoint: every connection ends, nothing more is dialed or accepted, its relays are
    /// given back to the process (spec 013, FR-012), its members' table may be bound again (spec 007,
    /// FR-022), and every subscription to its reports ends.
    pub async fn close(&self) {
        self.stop();
        self.iroh.close().await;
    }

    /// The tasks stopped, the relays and the table given back.
    fn stop(&self) {
        self.accepting.abort();
        self.locating.abort();
        self.announcing.abort();
        self.reporting.abort();
        self.shared.relaying.close();
        self.shared.members.release();
    }

    /// The places in use — for the tests alone.
    #[cfg(test)]
    pub(super) fn places_used(&self) -> usize {
        self.shared.places.used()
    }
}

impl<S: Store> Drop for Endpoint<S> {
    /// The endpoint gone, its tasks stop, its relays and its table are given back, and the transport
    /// closes, on the runtime when one is there to run it.
    fn drop(&mut self) {
        self.stop();
        if !self.iroh.is_closed()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let iroh = self.iroh.clone();
            runtime.spawn(async move { iroh.close().await });
        }
    }
}
