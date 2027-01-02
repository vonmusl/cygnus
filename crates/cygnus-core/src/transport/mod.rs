//! # The transport — one endpoint, connections proven and admitted both ways, streams and datagrams
//! (spec 004).
//!
//! A node has an [`Endpoint`] in each network it belongs to — two endpoints of one key in one process
//! share nothing of their state (FR-047) —: one UDP port, from which it dials peers by their key and
//! accepts them, on iroh's protocol. Every [`Connection`] is QUIC whose handshake is mutual TLS 1.3 with raw public
//! keys and cygnus's profile ([`crate::tls`]); right after it, each end sends its chain and judges the
//! other's through the admission policy the application gave (`crate::admission`), and only then is
//! the connection handed to the application.
//! It carries tagged streams, both ways ([`Stream`]) and one way ([`Sender`], [`Receiver`]), of whole
//! messages and of bytes read as they come, and unreliable datagrams, several at once and never copied
//! ([`Packet`], [`Packets`]) — each kind of data on what QUIC gives for it (RFC 9308) —, until silence,
//! a close or a revocation ends it — and the application learns which ([`Ended`]). A peer is dialed by its key, at
//! the IP addresses and ports given — always both —; with none, the dial fails at once. A dial may
//! start from the round trip the application measured before over the same network ([`Dial`],
//! FR-048); a report that a datagram could not be delivered ends nothing (FR-049). The endpoint
//! contacts nothing its configuration does not name, publishes its addresses in no public table, and
//! announces nothing on the local network.
//!
//! The endpoint tells how the node reaches each of its home relays as [`Reports`] (spec 013, FR-018).
//!
//! The endpoint publishes what happens as [`Event`]s, and follows the policy's later verdicts on every open
//! connection: the one no longer admitted is closed as revoked. It tells the policy, too, every move of
//! a connection's path, as the transport publishes it, so a rule that asks for a path is judged again
//! (spec 003, FR-011).

mod admit;
mod endpoint;
mod error;
mod introductions;
mod packet;
#[cfg(test)]
mod introduced;
#[cfg(test)]
mod relayed;
mod relays;
mod stream;
#[cfg(test)]
mod tests;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use bytes::Bytes;
use futures_util::{FutureExt, StreamExt};
use iroh::TransportAddr;
use iroh::endpoint::{Connection as Quic, ConnectionError, PathEvent, PathEventStream, VarInt};
use tokio::sync::{broadcast, watch};

pub use crate::tls::{Credentials, Side};
pub use endpoint::Endpoint;
pub use error::{At, Error, Garbled, Op, Refusal};
pub use introductions::{Introducer, Introducing, Introduction, MAKING};
pub use packet::{Packet, Packets};
pub use stream::{Receiver, Sender, Stream};

use crate::admission::{GroupName, Hold, Path, Refused, Verdict};
use crate::chain::Chain;
use crate::identity::PublicKey;
use crate::relay::RelayInfo;

/// The code a connection is closed with when the application's handles are all gone without closing
/// it: a normal end.
const DONE: u32 = 0;

/// The code of the endpoint's close of a connection on which a message was longer than the ceiling:
/// above every code an application can give ([`Connection::close`] takes a `u32`), apart from the
/// refusals' codes ([`Refusal`]).
const TOO_LONG: u64 = (1 << 32) + 0x100;

/// How many events the subscription keeps for a slow subscriber before it skips the oldest.
const EVENTS: usize = 256;

/// The other end of a connection, as its handshake proved it: the identity an application authorizes
/// with, and the only one (FR-009).
#[derive(Clone, Debug)]
pub struct Peer {
    /// The key its handshake proved.
    key: PublicKey,
    /// The chain it presented, its own link first.
    chain: Chain,
    /// The network it was admitted to: its root's key.
    network: PublicKey,
    /// The group the policy admitted it in when it opened, if any.
    group: Option<GroupName>,
}

impl Peer {
    /// The peer that proved `key` and presented `chain`, admitted to `network` in `group`.
    pub(crate) fn new(key: PublicKey, chain: Chain, network: PublicKey, group: Option<GroupName>) -> Peer {
        Peer { key, chain, network, group }
    }

    /// The chain it presented, its own link first; empty when its key is an authority.
    pub fn chain(&self) -> &Chain {
        &self.chain
    }

    /// The key its handshake proved.
    pub fn public_key(&self) -> PublicKey {
        self.key
    }

    /// The network it was admitted to: the root key it asked for (FR-009).
    pub fn network(&self) -> PublicKey {
        self.network
    }

    /// The group the policy admitted it in when the connection opened, if any ([`Connection::groups`]
    /// follows later changes).
    pub fn group(&self) -> Option<&GroupName> {
        self.group.as_ref()
    }
}

/// How a connection ended (FR-014). A later release may add a kind.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Ended {
    /// Nothing arrived for the idle time.
    Silent,
    /// Closed with `code` — by the peer when `by_peer`, by this end otherwise —, whole, whatever its
    /// range: the application's below 2^32, the endpoint's own from there; and the refusal the code
    /// names, when it is one this release knows (FR-053). A code of a later release comes with no
    /// refusal, never as a failure.
    Closed {
        /// The code, as it was sent.
        code: u64,
        /// Whether the peer closed it.
        by_peer: bool,
        /// The refusal the code names, when this release knows it.
        refusal: Option<Refusal>,
    },
    /// The handshake, the path or the transport failed, and no code closed it.
    Failed,
    /// Closed by this end because the admission policy no longer admits the peer, for this reason.
    Revoked {
        /// Why.
        refused: Refused,
    },
}

/// The path a connection takes now (spec 013, FR-013): directly to the peer, at its IP address and
/// port in their plain form, or through a relay.
///
/// A later release may add a kind.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Route {
    /// Directly, at this address.
    Direct(SocketAddr),
    /// Through this relay.
    Relay(RelayInfo),
}

/// What became of a relay the network announces (spec 013, FR-001).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Announced {
    /// Taken: listed, a dial relay and a home candidate.
    Taken,
    /// Not taken, and why: the policy's rules, a chain that does not grant the role `relay`, or another
    /// endpoint of this key that holds it (FR-012).
    Refused(crate::relay::Error),
    /// Left after it was taken, and why: its record left the table or no longer announces it, or the
    /// policy refused it.
    Left(String),
}

/// What happened on an endpoint (FR-021). New kinds of events may come in a minor release.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum Event {
    /// The node is now found at this home relay, or at none (spec 013, FR-002).
    Home(Option<RelayInfo>),
    /// A connection's path is now this one: at its opening, and at every change (spec 013, FR-013).
    Path {
        /// The key of the peer it is with.
        key: PublicKey,
        /// The path.
        route: Route,
    },
    /// A relay the node knows could not be used, and why: its certificate refused (spec 013, FR-001,
    /// FR-014). iroh tries it again in its own time, and each refusal is told.
    RelayRefused(crate::relay::Error),
    /// What became of a relay the network announces (spec 013, FR-001, FR-014).
    Relay {
        /// The member that serves it.
        key: PublicKey,
        /// Where.
        url: crate::relay::RelayUrl,
        /// Taken, refused or left.
        announced: Announced,
    },
    /// A connection opened, to or from this peer.
    Opened {
        /// The peer.
        peer: Peer,
        /// The IP address and port it speaks from, when the path is a direct one.
        remote: Option<SocketAddr>,
    },
    /// A connection ended.
    Ended {
        /// The key of the peer it was with.
        key: PublicKey,
        /// How it ended.
        ended: Ended,
    },
    /// The admission policy moved a connected peer to another group, or out of every group.
    GroupChanged {
        /// The peer's key.
        key: PublicKey,
        /// Its new group, if any.
        group: Option<GroupName>,
    },
    /// A dial from this address was refused, before its handshake, because the endpoint was full.
    Refused {
        /// The IP address and port it came from, when it came directly.
        remote: Option<SocketAddr>,
    },
    /// A peer was refused at its handshake or its admission, or refused this end.
    NotAdmitted {
        /// The connection.
        at: At,
        /// Why, when it is known.
        refusal: Option<Refusal>,
        /// The code the refusal closed the connection with, when one did: the peer's whole, or this
        /// end's (FR-053).
        code: Option<u64>,
        /// Whether the peer refused this end, rather than this end the peer.
        by_peer: bool,
    },
}

/// A subscription to an endpoint's events.
pub struct Events(broadcast::Receiver<Event>);

impl Events {
    /// The next event; `None` once the endpoint is gone. A subscriber that falls more than 256 events
    /// behind skips the oldest.
    pub async fn next(&mut self) -> Option<Event> {
        loop {
            match self.0.recv().await {
                Ok(event) => return Some(event),
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    }

    /// The subscription as a stream of events.
    pub fn into_stream(self) -> impl futures_util::Stream<Item = Event> + Send {
        futures_util::stream::unfold(self, |mut events| async move { events.next().await.map(|event| (event, events)) })
    }
}

/// How a dial starts (FR-048): by default as the transport starts any, its loss recovery from a round
/// trip of 333 ms until it measures one, asking for the endpoint's own network; or asking for another
/// network the policy declares, as a dial of an introduced member does (FR-052).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Dial {
    /// The round trip the application measured on a previous connection to the peer over the same
    /// network — [`Connection::rtt`] —, for the dial's loss recovery to start from, on each path the
    /// connection opens, until it measures one: taken as [`Dial::SHORTEST`] when shorter and as
    /// [`Dial::LONGEST`] when longer. A round trip measured over another network — a local network's for
    /// a dial that ends at a relay — makes the opening send again sooner than it needs to; it fails
    /// nothing. `None`: the transport's own, 333 ms.
    pub rtt: Option<Duration>,
    /// The root of the network the dial asks to be admitted to, when it is not the endpoint's own: the
    /// peer is admitted only when it presents that network, and the policy judges it as a candidate of
    /// it (spec 003, FR-019). `None`: the endpoint's own network.
    pub network: Option<PublicKey>,
}

impl Dial {
    /// The shortest round trip a dial starts from: the timer granularity RFC 9002 recommends (§6.1.2),
    /// under which no timer of loss recovery goes.
    pub const SHORTEST: Duration = Duration::from_millis(1);

    /// The longest round trip a dial starts from: the one RFC 9002 gives a dial that knows none
    /// (§6.2.2), so that a longer one cannot slow the opening down.
    pub const LONGEST: Duration = Duration::from_millis(333);

    /// A dial that starts from `rtt` (see [`Dial::rtt`]).
    pub fn with_rtt(rtt: Duration) -> Dial {
        Dial { rtt: Some(rtt), network: None }
    }

    /// The dial, asking to be admitted to the network of root `network` (see [`Dial::network`]).
    pub fn in_network(self, network: PublicKey) -> Dial {
        Dial { network: Some(network), ..self }
    }

    /// The round trip the dial starts from, within [`Dial::SHORTEST`] and [`Dial::LONGEST`]; `None` when
    /// it starts from the transport's own.
    pub fn initial_rtt(&self) -> Option<Duration> {
        self.rtt.map(|rtt| rtt.clamp(Self::SHORTEST, Self::LONGEST))
    }
}

/// A subscription to the transport's reports of how the node reaches each home relay (spec 013,
/// FR-018): the latest report first — or, before the first is made, that one —, then each new one.
#[derive(Debug)]
pub struct Reports {
    /// The reports, as the endpoint keeps them.
    reports: watch::Receiver<Option<crate::relay::Report>>,
    /// Whether the report kept now is still to be given.
    first: bool,
}

impl Reports {
    /// The subscription to `reports`.
    fn new(reports: watch::Receiver<Option<crate::relay::Report>>) -> Reports {
        Reports { reports, first: true }
    }

    /// The next report: at first the latest, or the first the transport makes; then each new one as it
    /// comes. `None` once the endpoint is closed and the reports given.
    pub async fn next(&mut self) -> Option<crate::relay::Report> {
        if core::mem::take(&mut self.first)
            && let Some(report) = self.reports.borrow_and_update().clone()
        {
            return Some(report);
        }
        loop {
            self.reports.changed().await.ok()?;
            if let Some(report) = self.reports.borrow_and_update().clone() {
                return Some(report);
            }
        }
    }
}

/// What the policy said of one connection since it opened: the group its peer is in now, and — once it
/// no longer admits it — why, the connection then closed with the endpoint's code for a revocation.
pub(crate) struct Judged {
    /// The group, followed.
    group: watch::Sender<Option<GroupName>>,
    /// Why the policy revoked it, when it did.
    revoked: Mutex<Option<Refused>>,
    /// The connection.
    quic: Quic,
    /// Where the events go, and the peer's key.
    events: Mutex<Option<(broadcast::Sender<Event>, PublicKey)>>,
}

impl Judged {
    /// What `quic`, whose peer the policy admitted in `group`, if any, is told.
    pub(crate) fn new(group: Option<GroupName>, quic: Quic) -> Judged {
        Judged { group: watch::Sender::new(group), revoked: Mutex::new(None), quic, events: Mutex::new(None) }
    }

    /// Takes in a verdict of the policy: a new group, said to whoever follows the connection's groups; or
    /// a revocation, which closes the connection unless it ended already.
    pub(crate) fn hear(&self, verdict: Verdict) {
        match verdict {
            Verdict::Regrouped(group) => {
                self.group.send_replace(group.clone());
                if let Some((events, key)) = self.events.lock().unwrap_or_else(PoisonError::into_inner).as_ref() {
                    let _ = events.send(Event::GroupChanged { key: *key, group });
                }
            }
            Verdict::Revoked(refused) => {
                if self.quic.close_reason().is_none() {
                    *self.revoked.lock().unwrap_or_else(PoisonError::into_inner) = Some(refused);
                    let code = Refusal::Revoked.code().unwrap_or(u64::from(DONE));
                    self.quic.close(VarInt::from_u64(code).unwrap_or(VarInt::MAX), &[]);
                }
            }
        }
    }

    /// Why the policy revoked the connection, when it did.
    fn revoked(&self) -> Option<Refused> {
        self.revoked.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Sends the connection's group changes, from now on, to `events`, naming the peer by its `key`.
    fn publish(&self, events: broadcast::Sender<Event>, key: PublicKey) {
        *self.events.lock().unwrap_or_else(PoisonError::into_inner) = Some((events, key));
    }
}

/// The group a connection's peer is in, followed as the policy changes it.
pub struct Groups(watch::Receiver<Option<GroupName>>);

impl Groups {
    /// The group the peer is in now, if any.
    pub fn now(&self) -> Option<GroupName> {
        self.0.borrow().clone()
    }

    /// Waits until the policy moves the peer to another group, or out of every group, and says which;
    /// once the connection has gone, waits for ever.
    pub async fn changed(&mut self) -> Option<GroupName> {
        match self.0.changed().await {
            Ok(()) => self.0.borrow_and_update().clone(),
            Err(_) => std::future::pending().await,
        }
    }
}

/// The places of an endpoint: how many connections it holds — those open and those opening — against
/// its ceiling (FR-013). Each is held by a [`Place`] and given back
/// when it goes, so the count can be neither lost nor doubled.
pub(crate) struct Places {
    /// The ceiling.
    limit: usize,
    /// The places in use.
    used: AtomicUsize,
}

impl Places {
    /// No place used yet, `limit` in all.
    fn new(limit: usize) -> Places {
        Places { limit, used: AtomicUsize::new(0) }
    }

    /// A place, while one is left.
    fn take(self: &Arc<Self>) -> Option<Place> {
        let mut used = self.used.load(Ordering::Acquire);
        loop {
            if used >= self.limit {
                return None;
            }
            match self.used.compare_exchange_weak(used, used + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Some(Place(Arc::clone(self))),
                Err(now) => used = now,
            }
        }
    }

    /// The places in use.
    #[cfg(test)]
    fn used(&self) -> usize {
        self.used.load(Ordering::Acquire)
    }
}

/// One place of an endpoint, given back when it is dropped.
pub(crate) struct Place(Arc<Places>);

impl Drop for Place {
    /// Gives the place back.
    fn drop(&mut self) {
        self.0.used.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Who closed a connection on this end, and with what code.
#[derive(Clone, Copy)]
enum Closing {
    /// The application, with its code.
    Application(u32),
    /// The endpoint, with one of its own codes.
    Own(u64),
}

/// Who closed a connection on this end, shared from its admission on, so that whatever closes it —
/// its handles, its streams, the introductions it came under — says with what code.
type Closer = Arc<Mutex<Option<Closing>>>;

/// Closes `quic` with `code`, one of the endpoint's own, recording it in `closer` unless something
/// closed the connection already.
fn close_own(quic: &Quic, closer: &Closer, code: u64) {
    if quic.close_reason().is_some() {
        return;
    }
    let mut closing = closer.lock().unwrap_or_else(PoisonError::into_inner);
    if closing.is_none() {
        *closing = Some(Closing::Own(code));
    }
    quic.close(VarInt::from_u64(code).unwrap_or(VarInt::MAX), &[]);
}

/// A connection as its handles and its streams share it: the QUIC connection, where it is, and who
/// closed it on this end.
struct Link {
    /// The QUIC connection.
    quic: Quic,
    /// Where it is.
    at: At,
    /// Who closed it on this end, shared from its admission on.
    closing: Closer,
    /// What the policy said of it.
    judged: Arc<Judged>,
}

impl Link {
    /// Whether the connection has ended already, by either end or by silence.
    fn over(&self) -> bool {
        self.quic.close_reason().is_some()
    }

    /// Closes the connection with `code`, the application's, unless it was closed already.
    fn close(&self, code: u32) {
        if self.over() {
            return;
        }
        let mut closing = self.closing.lock().unwrap_or_else(PoisonError::into_inner);
        if closing.is_none() {
            *closing = Some(Closing::Application(code));
        }
        self.quic.close(VarInt::from_u32(code), &[]);
    }

    /// Closes the connection with `code`, one of the endpoint's own, unless it ended already.
    fn fail(&self, code: u64) {
        close_own(&self.quic, &self.closing, code);
    }
}

/// The end of a connection closed with `code`, by the peer when `by_peer`: the code whole, and the
/// refusal it names when this release knows it (FR-014, FR-053).
fn closed(code: u64, by_peer: bool) -> Ended {
    Ended::Closed { code, by_peer, refusal: Refusal::of_code(code) }
}

/// How a connection ended, from the error QUIC ended it with and what this end did.
fn ended(error: &ConnectionError, closing: Option<Closing>, revoked: Option<Refused>) -> Ended {
    match error {
        ConnectionError::TimedOut => Ended::Silent,
        ConnectionError::ApplicationClosed(close) => closed(close.error_code.into_inner(), true),
        ConnectionError::LocallyClosed => match (closing, revoked) {
            (Some(Closing::Application(code)), _) => closed(u64::from(code), false),
            (Some(Closing::Own(code)), _) => closed(code, false),
            (None, Some(refused)) => Ended::Revoked { refused },
            (None, None) => closed(u64::from(DONE), false),
        },
        _ => Ended::Failed,
    }
}

impl Link {
    /// How the connection ended.
    fn ended(&self, error: &ConnectionError) -> Ended {
        let closing = *self.closing.lock().unwrap_or_else(PoisonError::into_inner);
        ended(error, closing, self.judged.revoked())
    }
}

/// What a connection holds for as long as one of its handles lives.
struct Live {
    /// The shared connection.
    link: Arc<Link>,
    /// The proven peer.
    peer: Peer,
    /// The version agreed.
    version: u16,
    /// The ceiling of a message.
    message: usize,
    /// The opening deadline, for the tag of an accepted stream.
    opening: Duration,
    /// The connection's place on the endpoint.
    _place: Place,
    /// What the policy keeps while it follows the connection, told every move of its path.
    hold: Hold,
    /// The endpoint's relays, which name a relayed path.
    relaying: Arc<relays::Relaying>,
}

impl Drop for Live {
    /// The application's handles are all gone: the connection closes, normally, unless it was closed
    /// already.
    fn drop(&mut self) {
        self.link.close(DONE);
    }
}

/// A connection of the endpoint, with the peer its handshake proved. Clones are handles of the one
/// connection.
#[derive(Clone)]
pub struct Connection {
    /// What the connection holds.
    live: Arc<Live>,
}

impl std::fmt::Debug for Connection {
    /// The peer and where.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connection").field("peer", &self.live.peer.public_key()).field("at", &self.live.link.at).finish()
    }
}

/// What a send does when the datagrams waiting to be sent fill their buffer (FR-012): none is ever
/// dropped without the application's knowing.
///
/// A later release may add a kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Full {
    /// Waits for room, datagram by datagram, in order: what was given first goes first.
    Wait,
    /// Sends the datagrams that fit and stops at the first that does not, leaving it and those after it.
    Refuse,
    /// Drops the oldest datagrams waiting — of earlier calls or of this one — to make room, and says so:
    /// a fresher datagram is worth more than a stale one, as for a tunnel's packets.
    ReplaceOldest,
}

/// What a send of datagrams did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sent {
    /// The datagrams of the call that went.
    pub sent: usize,
    /// Whether older datagrams waiting were dropped to make room ([`Full::ReplaceOldest`] alone).
    pub replaced: bool,
}

/// Refuses a datagram of `len` bytes larger than the connection of `link` carries now, naming the
/// maximum (FR-012).
fn fits(link: &Link, len: usize) -> Result<(), Error> {
    let max = link.quic.max_datagram_size().unwrap_or(0);
    if len > max {
        return Err(Error::DatagramTooLarge { at: link.at, len, max });
    }
    Ok(())
}

/// The error of a datagram the transport of `link` refused with `error`.
fn refused(link: &Link, error: impl std::fmt::Display) -> Error {
    Error::Datagram { at: link.at, reason: error.to_string() }
}

/// Sends `bytes` as one datagram on `link`, as `full` says when the buffer is full: whether it went.
/// `Refuse` tries once, under the transport's own lock, to queue it without dropping any; a datagram
/// that does not fit is never queued (research R5 of feature 029).
async fn send_one(link: &Link, bytes: Bytes, full: Full) -> Result<bool, Error> {
    match full {
        Full::Wait => link.quic.send_datagram_wait(bytes).await.map(|()| true).map_err(|error| refused(link, error)),
        Full::Refuse => match link.quic.send_datagram_wait(bytes).now_or_never() {
            Some(result) => result.map(|()| true).map_err(|error| refused(link, error)),
            None => Ok(false),
        },
        Full::ReplaceOldest => link.quic.send_datagram(bytes).map(|()| true).map_err(|error| refused(link, error)),
    }
}

/// The path `quic` uses now (spec 003, FR-011): direct, at the peer's IP address and port in their
/// plain form; through a relay; or one cygnus cannot place — a custom transport, or no path selected.
fn path_of(quic: &Quic) -> Path {
    let selected = quic.paths().iter().find(|path| path.is_selected()).map(|path| path.remote_addr().clone());
    match selected {
        Some(TransportAddr::Ip(remote)) => Path::Direct(SocketAddr::new(remote.ip().to_canonical(), remote.port())),
        Some(TransportAddr::Relay(_)) => Path::Relayed,
        _ => Path::Unknown,
    }
}

/// The path `quic` uses now, as the application is shown it, when cygnus can place it: a relay named by
/// `relaying`'s knowledge (spec 013, FR-013).
fn route_of(quic: &Quic, relaying: &relays::Relaying) -> Option<Route> {
    let selected = quic.paths().iter().find(|path| path.is_selected()).map(|path| path.remote_addr().clone());
    match selected? {
        TransportAddr::Ip(remote) => Some(Route::Direct(SocketAddr::new(remote.ip().to_canonical(), remote.port()))),
        TransportAddr::Relay(url) => relaying.info(&url).map(Route::Relay),
        _ => None,
    }
}

/// The IP address and port of the path `quic` uses now, in its plain form, when that path is a direct
/// one.
fn selected(quic: &Quic) -> Option<SocketAddr> {
    match path_of(quic) {
        Path::Direct(remote) => Some(remote),
        Path::Relayed | Path::Unknown | Path::Record => None,
    }
}

/// Tells the policy's hold of the connection `live` every move of its path, from the transport's
/// `events`, and publishes the path to `published` at the start and at every change (spec 013, FR-013),
/// until the connection ends — which ends the events — or its handles are all gone. A change of the
/// selected path is a move; so are missed events, after which the path is read anew.
async fn follow(live: Weak<Live>, mut events: PathEventStream, published: &broadcast::Sender<Event>) {
    let route = |live: &Live| route_of(&live.link.quic, &live.relaying);
    let mut last = {
        let Some(live) = live.upgrade() else {
            return;
        };
        let first = route(&live);
        if let Some(route) = first.clone() {
            let _ = published.send(Event::Path { key: live.peer.public_key(), route });
        }
        first
    };
    while let Some(event) = events.next().await {
        if !matches!(event, PathEvent::Selected { .. } | PathEvent::Lagged { .. }) {
            continue;
        }
        let Some(live) = live.upgrade() else {
            return;
        };
        live.hold.moved(&path_of(&live.link.quic));
        let now = route(&live);
        if now != last {
            if let Some(route) = now.clone() {
                let _ = published.send(Event::Path { key: live.peer.public_key(), route });
            }
            last = now;
        }
    }
}

/// Watches a connection of `link`, in one task (FR-044): follows its path from the transport's `events`
/// ([`follow`]) while its handles, `live`, last, and waits for its close all along; then gives `ended`
/// the link, the error it closed with and `published`.
async fn watch(live: Weak<Live>, link: Arc<Link>, events: PathEventStream, published: broadcast::Sender<Event>, ended: impl FnOnce(&Link, &ConnectionError, &broadcast::Sender<Event>)) {
    let error = tokio::select! {
        error = link.quic.closed() => error,
        () = follow(live, events, &published) => link.quic.closed().await,
    };
    ended(&link, &error, &published);
}

impl Connection {
    /// The connection `opened` as `at`, holding `place`, its relayed paths named by `relaying`.
    fn new(opened: admit::Opened, at: At, message: usize, opening: Duration, place: Place, relaying: Arc<relays::Relaying>) -> Connection {
        let link = Arc::new(Link { quic: opened.quic, at, closing: opened.closing, judged: opened.judged });
        let live = Live { link, peer: opened.peer, version: opened.version, message, opening, _place: place, hold: opened.hold, relaying };
        Connection { live: Arc::new(live) }
    }

    /// The group the policy admitted the peer in, and every change of it the policy makes while the
    /// connection is open.
    pub fn groups(&self) -> Groups {
        Groups(self.live.link.judged.group.subscribe())
    }

    /// The peer the handshake proved.
    pub fn peer(&self) -> &Peer {
        &self.live.peer
    }

    /// The path the connection takes now — direct, or through which relay —, when cygnus can place it
    /// (spec 013, FR-013).
    pub fn route(&self) -> Option<Route> {
        route_of(&self.live.link.quic, &self.live.relaying)
    }

    /// The IP address and port the other end speaks from now, in its plain form; `None` while no direct
    /// path is in use.
    pub fn remote(&self) -> Option<SocketAddr> {
        selected(&self.live.link.quic)
    }

    /// The smoothed round trip of the path in use now — the one it starts from, until it measures one
    /// —, to hand to a later dial to the peer over the same network ([`Dial`], FR-048); the path is
    /// [`Connection::route`]'s.
    pub fn rtt(&self) -> Option<Duration> {
        self.live.link.quic.paths().iter().find(|path| path.is_selected()).map(|path| path.rtt())
    }

    /// The version the handshake agreed: the newest both ends speak.
    pub fn version(&self) -> u16 {
        self.live.version
    }

    /// Opens a stream with `tag`, which the other end reads when it takes the stream. Waits while the
    /// peer allows no more streams.
    pub async fn open(&self, tag: u8) -> Result<Stream, Error> {
        let link = &self.live.link;
        let (mut send, recv) = link.quic.open_bi().await.map_err(|error| stream::failed(link, Op::Open, error))?;
        send.write_all(&[tag]).await.map_err(|error| stream::failed(link, Op::Open, error))?;
        Ok(Stream::new(send, recv, Arc::clone(link), self.live.message))
    }

    /// The next stream the other end opened, with its tag. A stream whose tag does not come within the
    /// opening time is closed, and the next one is waited for.
    pub async fn accept(&self) -> Result<(u8, Stream), Error> {
        let link = &self.live.link;
        loop {
            let (mut send, mut recv) = link.quic.accept_bi().await.map_err(|error| stream::failed(link, Op::Accept, error))?;
            let mut tag = [0u8; 1];
            match tokio::time::timeout(self.live.opening, recv.read_exact(&mut tag)).await {
                Ok(Ok(())) => return Ok((tag[0], Stream::new(send, recv, Arc::clone(link), self.live.message))),
                _ => {
                    let _ = recv.stop(VarInt::from_u32(DONE));
                    let _ = send.reset(VarInt::from_u32(DONE));
                }
            }
        }
    }

    /// Opens a one-way stream with `tag`, which the other end reads when it takes the stream. Waits
    /// while the peer allows no more one-way streams (FR-010).
    pub async fn open_one_way(&self, tag: u8) -> Result<Sender, Error> {
        let link = &self.live.link;
        let mut send = link.quic.open_uni().await.map_err(|error| stream::failed(link, Op::Open, error))?;
        send.write_all(&[tag]).await.map_err(|error| stream::failed(link, Op::Open, error))?;
        Ok(Sender::new(send, Arc::clone(link), self.live.message))
    }

    /// The next one-way stream the other end opened, with its tag. A stream whose tag does not come
    /// within the opening time is stopped, and the next one is waited for (FR-010).
    pub async fn accept_one_way(&self) -> Result<(u8, Receiver), Error> {
        let link = &self.live.link;
        loop {
            let mut recv = link.quic.accept_uni().await.map_err(|error| stream::failed(link, Op::Accept, error))?;
            let mut tag = [0u8; 1];
            match tokio::time::timeout(self.live.opening, recv.read_exact(&mut tag)).await {
                Ok(Ok(())) => return Ok((tag[0], Receiver::new(recv, Arc::clone(link), self.live.message))),
                _ => {
                    let _ = recv.stop(VarInt::from_u32(DONE));
                }
            }
        }
    }

    /// The largest datagram the connection carries now, which changes with the path; `None` when the
    /// peer takes none (FR-012).
    pub fn max_datagram_size(&self) -> Option<usize> {
        self.live.link.quic.max_datagram_size()
    }

    /// Sends `packet` as one unreliable datagram — delivered whole, or not at all —, as `full` says when
    /// the datagrams waiting fill their buffer. A datagram larger than the connection carries now is
    /// refused, naming the maximum (FR-012).
    pub async fn send_datagram(&self, packet: Packet, full: Full) -> Result<Sent, Error> {
        let link = &self.live.link;
        fits(link, packet.len())?;
        let replaced = full == Full::ReplaceOldest && link.quic.datagram_send_buffer_space() < packet.len();
        let went = send_one(link, packet.bytes(), full).await?;
        Ok(Sent { sent: usize::from(went), replaced })
    }

    /// Sends the packets of `packets` as datagrams, several at once, as `full` says when the datagrams
    /// waiting fill their buffer; those that went leave the batch, those [`Full::Refuse`] left stay in
    /// it, in order. A datagram larger than the connection carries now refuses the whole call before any
    /// goes, naming the maximum (FR-012).
    pub async fn send_datagrams(&self, packets: &mut Packets, full: Full) -> Result<Sent, Error> {
        let link = &self.live.link;
        let mut total = 0;
        for packet in packets.iter() {
            fits(link, packet.len())?;
            total += packet.len();
        }
        if full == Full::ReplaceOldest {
            let replaced = link.quic.datagram_send_buffer_space() < total;
            let sent = link.quic.send_many_datagrams(packets.all()).map_err(|error| refused(link, error))?;
            packets.clear();
            return Ok(Sent { sent, replaced });
        }
        let mut sent = 0;
        let mut failure = None;
        for bytes in packets.all().iter() {
            match send_one(link, bytes.clone(), full).await {
                Ok(true) => sent += 1,
                Ok(false) => break,
                Err(error) => {
                    failure = Some(error);
                    break;
                }
            }
        }
        packets.sent(sent);
        failure.map_or(Ok(Sent { sent, replaced: false }), Err)
    }

    /// The next datagram the other end sent, never copied.
    pub async fn read_datagram(&self) -> Result<Packet, Error> {
        let link = &self.live.link;
        link.quic.read_datagram().await.map(Packet::of).map_err(|error| refused(link, error))
    }

    /// Waits for a datagram, then puts at the end of `into` the datagrams that have come, `max` at most,
    /// all taken at once; says how many (FR-012).
    pub async fn read_datagrams(&self, into: &mut Packets, max: usize) -> Result<usize, Error> {
        let link = &self.live.link;
        if max == 0 {
            return Ok(0);
        }
        let read = link.quic.read_many_datagrams(into.room(max)).await;
        into.keep(max, *read.as_ref().unwrap_or(&0));
        read.map_err(|error| refused(link, error))
    }

    /// Closes the connection with `code`, which the other end reads in how it ended.
    pub fn close(&self, code: u32) {
        self.live.link.close(code);
    }

    /// Waits until the connection has ended, and says how.
    pub async fn closed(&self) -> Ended {
        let error = self.live.link.quic.closed().await;
        self.live.link.ended(&error)
    }
}
