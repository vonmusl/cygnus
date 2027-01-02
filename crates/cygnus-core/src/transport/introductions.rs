//! # Introductions — the asker, the introducer and the member (spec 013, FR-020 to FR-024; spec 003,
//! FR-018 to FR-020; spec 004, FR-052).
//!
//! A member of a network no relay serves — one its owner keeps on a local network — is reached from
//! outside only on demand, and only through an introducer: a node that is a member of the asker's
//! network on one endpoint, the **outer**, and of the member's on another, the **inner**. The asker
//! asks the introducer which members its inner network holds, and for an introduction to one of them at
//! a relay; the introducer dials that member on the inner endpoint and tells it whom to expect and
//! where; the member goes home at that relay — from its own list for introductions, checked as the
//! list says — and answers once it is there; the introducer tells the asker the inner network's root;
//! and the asker dials the member at the relay, as a member of that network. The connection starts
//! through the relay, end to end encrypted as every connection is, and the transport opens a direct
//! path when it can. The introducer carries nothing of it.
//!
//! Each request is a stream of the introduction protocol's connection, tag `0`, one message each way
//! ([`crate::introduce`]); a request an endpoint does not serve is refused, saying so.
//!
//! **The member** ([`Taking`]): it takes an introduction only from a peer its policy admits on the
//! protocol, only at a relay of its list, only at the one relay its held introductions are at, and
//! only while it holds fewer than its ceiling. While it takes introductions, a connection that comes
//! through a relay or from outside its network is admitted only when its key is introduced and that
//! introduction holds — refused otherwise, before the policy reads it, with the code *not introduced*
//! —, and the policy is told the introducer. An introduction holds until every connection it let in
//! has ended, until none came within the wait, or until the policy revokes the introducer — which ends
//! every introduction it made and closes every connection they let in. Holding none, the member leaves
//! the relay, as a relay no longer declared is left (spec 013, AD-01). One task of the endpoint moves
//! it, every move in order ([`mover`]).
//!
//! **The introducer** ([`Introducer`]): made by the application between two of its endpoints; it
//! answers on the outer, lists the inner table's keys, its own left out, and makes at most
//! [`MAKING`] introductions at once.
//!
//! **The asker** ([`Introducing`], [`Introduction`]): it asks for an introduction only at a relay it
//! declares, then dials the member there (`super::Endpoint::dial_introduced`).

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use iroh::endpoint::{Connection as Quic, VarInt};
use iroh::Watcher;
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

use super::relays::{self, Relaying};
use super::{close_own, path_of, At, Closer, Connection, Error, Peer, Refusal, Stream};
use crate::admission::{Admission as Policy, Candidate, Hold, Path, Purpose, Side, Verdict};
use crate::chain::Chain;
use crate::identity::PublicKey;
use crate::introduce::{Message, Why, TAG};
use crate::members::{InUse, Store};
use crate::relay::{Relay, RelayUrl};

/// The most introductions an introducer makes at once (the table *Limits*).
pub const MAKING: usize = 16;

/// One introduction a member holds.
struct Held {
    /// The key introduced.
    asker: PublicKey,
    /// The introducer.
    introducer: PublicKey,
    /// Whether a connection came under it.
    came: bool,
    /// The connections it let in, open now, each with who closed it on this end.
    open: Vec<(Quic, Closer)>,
    /// The policy's hold on the introducer, which tells of its revocation (FR-022).
    _hold: Option<Hold>,
}

/// What a member holds of introductions.
#[derive(Default)]
struct State {
    /// The number the next introduction takes.
    next: u64,
    /// The introductions held, by number, oldest first.
    held: BTreeMap<u64, Held>,
    /// The relay the held introductions are at, when the member holds one.
    at: Option<RelayUrl>,
}

/// A move of the member's relay, for the task that moves it ([`mover`]).
pub(super) enum Move {
    /// Go home at the relay, and say when it is there, or why not.
    To(Relay, oneshot::Sender<Result<(), Why>>),
    /// Leave the relay of the introductions.
    Leave,
}

/// What a member that takes introductions holds of them, shared by the endpoint's admissions.
pub(super) struct Taking {
    /// The introductions held, behind their lock.
    state: Mutex<State>,
    /// Where the moves of the relay go.
    moves: mpsc::UnboundedSender<Move>,
    /// The relays the member may go to for an introduction.
    listed: Vec<Relay>,
    /// How long an introduction waits for its dial, and the member for its relay.
    wait: Duration,
    /// How many introductions it holds at once.
    ceiling: usize,
    /// The root of the member's network.
    network: PublicKey,
}

/// Closes every connection of `held` with the code *not introduced*, recorded as this end's close.
fn shut(held: &Held) {
    let code = Refusal::NotIntroduced.code().unwrap_or(u64::MAX);
    for (quic, closing) in &held.open {
        close_own(quic, closing, code);
    }
}

impl Taking {
    /// The introductions of a member of the network of root `network`, at the relays `listed`, at most
    /// `ceiling` at once, each waiting `wait`; and the moves of its relay, for the task that makes them.
    pub(super) fn new(network: PublicKey, listed: Vec<Relay>, wait: Duration, ceiling: u8) -> (Arc<Taking>, mpsc::UnboundedReceiver<Move>) {
        let (moves, moving) = mpsc::unbounded_channel();
        let taking = Taking { state: Mutex::new(State::default()), moves, listed, wait, ceiling: usize::from(ceiling), network };
        (Arc::new(taking), moving)
    }

    /// The introductions, locked.
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The introductions `state` holds no more, when it holds none now: the relay left. What was
    /// removed is dropped by the caller once the lock is given back, for a policy's hold may take the
    /// policy's lock as it goes.
    fn settle(&self, state: &mut State) {
        if state.held.is_empty() && state.at.take().is_some() {
            let _ = self.moves.send(Move::Leave);
        }
    }

    /// Whether a connection of `proven`, presenting `chain`, on `path`, must be introduced (FR-023;
    /// research R2): it comes through a relay — or on a path the transport does not name —, or its
    /// peer is not of the member's network: its chain does not end at the root, and it is not the root.
    pub(super) fn needs(&self, path: &Path, chain: &Chain, proven: &PublicKey) -> bool {
        let of_network = match chain.root() {
            Some(root) => root == self.network,
            None => *proven == self.network,
        };
        !matches!(path, Path::Direct(_)) || !of_network
    }

    /// The oldest introduction held of `key`, by its number, and its introducer.
    pub(super) fn introduced(&self, key: &PublicKey) -> Option<(u64, PublicKey)> {
        self.state().held.iter().find(|(_, held)| held.asker == *key).map(|(id, held)| (*id, held.introducer))
    }

    /// The connection `quic` of the key introduced by introduction `id` closed: given back, and the
    /// introduction ended when it let in a connection and none is open now.
    fn left(&self, id: u64, quic: &Quic) {
        let mut state = self.state();
        let Some(held) = state.held.get_mut(&id) else {
            return;
        };
        held.open.retain(|(open, _)| open.stable_id() != quic.stable_id());
        let ended = if held.open.is_empty() { state.held.remove(&id) } else { None };
        self.settle(&mut state);
        drop(state);
        drop(ended);
    }

    /// The connection `quic`, admitted under introduction `id`, counted with it — and followed, so that
    /// its close gives it back —; `false`, and nothing counted, when the introduction no longer holds.
    pub(super) fn came(self: &Arc<Self>, id: u64, quic: &Quic, closing: &Closer) -> bool {
        let mut state = self.state();
        let Some(held) = state.held.get_mut(&id) else {
            return false;
        };
        held.came = true;
        held.open.push((quic.clone(), Arc::clone(closing)));
        drop(state);
        let (taking, quic) = (Arc::downgrade(self), quic.clone());
        tokio::spawn(async move {
            quic.closed().await;
            if let Some(taking) = taking.upgrade() {
                taking.left(id, &quic);
            }
        });
        true
    }

    /// Introduction `id`'s wait over: ended, when no connection came under it.
    fn lapse(&self, id: u64) {
        let mut state = self.state();
        let lapsed = if state.held.get(&id).is_some_and(|held| !held.came) { state.held.remove(&id) } else { None };
        self.settle(&mut state);
        drop(state);
        drop(lapsed);
    }

    /// The policy revoked `introducer` (FR-022): every introduction it made ended, every connection they
    /// let in closed with the code *not introduced*.
    fn revoke(&self, introducer: &PublicKey) {
        let mut state = self.state();
        let ids: Vec<u64> = state.held.iter().filter(|(_, held)| held.introducer == *introducer).map(|(id, _)| *id).collect();
        let ended: Vec<Held> = ids.iter().filter_map(|id| state.held.remove(id)).collect();
        self.settle(&mut state);
        drop(state);
        ended.iter().for_each(shut);
        drop(ended);
    }

    /// Introduction `id` ended before it was answered.
    fn abandon(&self, id: u64) {
        let mut state = self.state();
        let ended = state.held.remove(&id);
        self.settle(&mut state);
        drop(state);
        drop(ended);
    }

    /// Introduction `id` taken in, at `relay`, when the member holds fewer than its ceiling and none at
    /// another relay; why not otherwise.
    fn hold(&self, asker: PublicKey, introducer: PublicKey, relay: &RelayUrl, hold: Hold) -> Result<u64, (Why, Hold)> {
        let mut state = self.state();
        if state.at.as_ref().is_some_and(|at| at != relay) {
            return Err((Why::OtherRelay, hold));
        }
        if state.held.len() >= self.ceiling {
            return Err((Why::Full, hold));
        }
        let id = state.next;
        state.next += 1;
        state.held.insert(id, Held { asker, introducer, came: false, open: Vec::new(), _hold: Some(hold) });
        state.at = Some(relay.clone());
        Ok(id)
    }

    /// The answer to the introducer `from`, come on `quic`, which asks this member to expect `asker` at
    /// `relay` (FR-022): the relay one of the member's list, the introducer held by `policy` — its
    /// revocation ends what it introduced —, the introduction taken in, the member moved there and its
    /// introduction's wait started; why not otherwise.
    async fn expect(self: &Arc<Self>, from: &Peer, quic: &Quic, asker: PublicKey, relay: RelayUrl, policy: &Arc<dyn Policy>) -> Message {
        let Some(listed) = self.listed.iter().find(|listed| listed.url == relay).cloned() else {
            return Message::Refused(Why::NotListed);
        };
        let introducer = from.public_key();
        let candidate = Candidate::new(introducer, from.chain().clone(), from.network(), Purpose::Introduce, Side::Accepting, path_of(quic));
        let told = Arc::downgrade(self);
        let on = Box::new(move |verdict| {
            if let (Verdict::Revoked(_), Some(taking)) = (verdict, told.upgrade()) {
                taking.revoke(&introducer);
            }
        });
        let Ok((_, hold)) = policy.admit(&candidate, on) else {
            return Message::Refused(Why::Unserved);
        };
        let id = match self.hold(asker, introducer, &relay, hold) {
            Ok(id) => id,
            Err((why, hold)) => {
                drop(hold);
                return Message::Refused(why);
            }
        };
        let (reached, there) = oneshot::channel();
        let _ = self.moves.send(Move::To(listed, reached));
        let answer = match there.await {
            Ok(Ok(())) if self.state().held.contains_key(&id) => Message::There,
            Ok(Ok(())) => Message::Refused(Why::Unserved),
            Ok(Err(why)) => Message::Refused(why),
            Err(_) => Message::Refused(Why::Unreached),
        };
        if answer == Message::There {
            let (taking, wait) = (Arc::downgrade(self), self.wait);
            tokio::spawn(async move {
                tokio::time::sleep(wait).await;
                if let Some(taking) = taking.upgrade() {
                    taking.lapse(id);
                }
            });
        } else {
            self.abandon(id);
        }
        answer
    }
}

/// Whether the endpoint of `iroh` is at home at `url` now.
fn at_home(address: &iroh::EndpointAddr, url: &RelayUrl) -> bool {
    address.relay_urls().any(|at| relays::ours(at).as_ref() == Some(url))
}

/// The member of `iroh` moved home to `relay` (FR-022; research R1): the relay held for its key — or
/// refused, held by another endpoint of it (FR-012) —, iroh's map and the member's record brought to
/// it, then the wait for the home, at most `wait`.
async fn go<S: Store>(iroh: &iroh::Endpoint, relaying: &Relaying, members: &InUse<S>, serves: &Option<RelayUrl>, wait: Duration, relay: Relay) -> Result<(), Why> {
    let url = relay.url.clone();
    match relaying.introduce(Some(relay)) {
        None => return Err(Why::Unreached),
        Some(Err(_)) => return Err(Why::Held),
        Some(Ok(())) => {}
    }
    relays::remap(iroh, relaying, members, serves).await;
    let mut addresses = iroh.watch_addr();
    let home = async {
        loop {
            if at_home(&addresses.get(), &url) {
                return true;
            }
            if addresses.updated().await.is_err() {
                return false;
            }
        }
    };
    match timeout(wait, home).await {
        Ok(true) => Ok(()),
        _ => Err(Why::Unreached),
    }
}

/// Moves the member of `iroh` to each relay `moves` names, and away when told to leave, in order,
/// until the endpoint is gone; the endpoint stops it when it closes.
pub(super) async fn mover<S: Store>(iroh: iroh::Endpoint, relaying: Arc<Relaying>, members: InUse<S>, serves: Option<RelayUrl>, wait: Duration, mut moves: mpsc::UnboundedReceiver<Move>) {
    while let Some(next) = moves.recv().await {
        match next {
            Move::To(relay, answer) => {
                let reached = go(&iroh, &relaying, &members, &serves, wait, relay).await;
                let _ = answer.send(reached);
            }
            Move::Leave => {
                if relaying.introduce(None).is_some() {
                    relays::remap(&iroh, &relaying, &members, &serves).await;
                }
            }
        }
    }
}

/// A member's answer to an introducer, on its way: done once the member is there, or why not.
pub(super) type Expecting = Pin<Box<dyn Future<Output = Result<(), Why>> + Send>>;

/// An introducer's inner endpoint, whatever its table's store.
pub(super) trait Inner: Send + Sync {
    /// The root of the inner network.
    fn network(&self) -> PublicKey;

    /// The keys of the inner table's members, its own left out.
    fn members(&self) -> Vec<PublicKey>;

    /// Tells `member`, dialed on the inner endpoint, to expect `asker` at `relay`: done once it is
    /// there, or why not — its refusal passed on, or no answer within the wait.
    fn expect(&self, member: PublicKey, asker: PublicKey, relay: RelayUrl) -> Expecting;
}

/// One of the introductions an introducer makes at once, counted until it is dropped — whether it was
/// answered or given up on the way.
struct Making<'a>(&'a AtomicUsize);

impl<'a> Making<'a> {
    /// One more introduction counted in `making`, when fewer than [`MAKING`] are; none otherwise.
    fn take(making: &'a AtomicUsize) -> Option<Making<'a>> {
        making.fetch_update(Ordering::AcqRel, Ordering::Acquire, |now| (now < MAKING).then_some(now + 1)).ok().map(|_| Making(making))
    }
}

impl Drop for Making<'_> {
    /// Counted no more.
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// What an endpoint that speaks the introduction protocol serves on it.
pub(super) struct Serving {
    /// Its introductions, when it takes them.
    pub(super) taking: Option<Arc<Taking>>,
    /// Its inner endpoint, while the application makes it an introducer.
    introducer: Mutex<Option<Arc<dyn Inner>>>,
    /// The introductions it is making now.
    making: AtomicUsize,
    /// The admission policy.
    policy: Arc<dyn Policy>,
}

impl Serving {
    /// What an endpoint serves: its introductions `taking`, under `policy`, and no introducer yet.
    pub(super) fn new(taking: Option<Arc<Taking>>, policy: Arc<dyn Policy>) -> Serving {
        Serving { taking, introducer: Mutex::new(None), making: AtomicUsize::new(0), policy }
    }

    /// The inner endpoint, while there is one.
    fn inner(&self) -> Option<Arc<dyn Inner>> {
        self.introducer.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// The introducer's answer to `asker`, which asks for an introduction to `member` at `relay`
    /// (FR-021): the inner network's root once the member is there; a refusal past the ceiling, for a
    /// key the inner table does not hold, or passed on from the member.
    async fn introduce(&self, inner: Arc<dyn Inner>, asker: PublicKey, member: PublicKey, relay: RelayUrl) -> Message {
        let Some(_making) = Making::take(&self.making) else {
            return Message::Refused(Why::Full);
        };
        if !inner.members().contains(&member) {
            return Message::Refused(Why::NoSuchMember);
        }
        match inner.expect(member, asker, relay).await {
            Ok(()) => Message::Introduced { network: inner.network() },
            Err(why) => Message::Refused(why),
        }
    }

    /// The answer to `message`, come on `connection`: the members and introductions an introducer
    /// makes, the introductions a member takes, and a refusal for a request the endpoint does not
    /// serve, or one that is no request.
    async fn reply(&self, connection: &Connection, message: Message) -> Message {
        let peer = connection.peer().public_key();
        match (message, self.inner(), &self.taking) {
            (Message::AskMembers, Some(inner), _) => Message::Members(inner.members()),
            (Message::Introduce { member, relay }, Some(inner), _) => self.introduce(inner, peer, member, relay).await,
            (Message::Expect { asker, relay }, _, Some(taking)) => taking.expect(connection.peer(), &connection.live.link.quic, asker, relay, &self.policy).await,
            (Message::AskMembers | Message::Introduce { .. } | Message::Expect { .. }, _, _) => Message::Refused(Why::Unserved),
            _ => Message::Refused(Why::Garbled),
        }
    }

    /// Answers the request on `stream`, opened with `tag`, of `connection`: one message read, one
    /// written back, the stream finished.
    async fn answer(self: Arc<Self>, connection: Arc<Connection>, tag: u8, mut stream: Stream) {
        let Ok(Some(bytes)) = stream.receive().await else {
            return;
        };
        let reply = match Message::from_bytes(&bytes) {
            Ok(message) if tag == TAG => self.reply(&connection, message).await,
            _ => Message::Refused(Why::Garbled),
        };
        if stream.send(&[&reply.to_bytes()]).await.is_ok() {
            let _ = stream.finish();
        }
    }
}

/// Serves every request the peer of `connection` opens, each on a task of its own, until the
/// connection ends.
pub(super) async fn serve(connection: Connection, serving: Arc<Serving>) {
    let connection = Arc::new(connection);
    while let Ok((tag, stream)) = connection.accept().await {
        tokio::spawn(Arc::clone(&serving).answer(Arc::clone(&connection), tag, stream));
    }
}

/// The application's introducer between two of its endpoints (FR-021): the outer answers askers with
/// the inner's members, and introduces them; dropped, the outer answers no more. A later introducer
/// made on the same outer endpoint takes its place, and dropping this one then changes nothing.
pub struct Introducer {
    /// What the outer serves.
    serving: Arc<Serving>,
    /// The inner endpoint it answers for.
    inner: Arc<dyn Inner>,
}

impl std::fmt::Debug for Introducer {
    /// Nothing of its endpoints.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Introducer").finish_non_exhaustive()
    }
}

impl Introducer {
    /// The outer endpoint's `serving` answering for `inner` from now on.
    pub(super) fn new(serving: Arc<Serving>, inner: Arc<dyn Inner>) -> Introducer {
        *serving.introducer.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(&inner));
        Introducer { serving, inner }
    }
}

impl Drop for Introducer {
    /// The outer endpoint answers for no inner one any more — unless a later introducer took its place.
    fn drop(&mut self) {
        let mut answering = self.serving.introducer.lock().unwrap_or_else(PoisonError::into_inner);
        if answering.as_ref().is_some_and(|inner| Arc::ptr_eq(inner, &self.inner)) {
            answering.take();
        }
    }
}

/// The answer to `message`, asked on a stream of `connection` of its own, within `limit`; a refusal
/// it gives, or an answer that is none of the protocol's, as an error.
pub(super) async fn ask(connection: &Connection, message: &Message, limit: Duration) -> Result<Message, Error> {
    let at = connection.live.link.at;
    let asking = async {
        let mut stream = connection.open(TAG).await?;
        stream.send(&[&message.to_bytes()]).await?;
        stream.finish()?;
        let reply = stream.receive().await?.ok_or(Error::Cut { at })?;
        Message::from_bytes(&reply).map_err(|_| Error::Introduction { at, why: Why::Garbled })
    };
    match timeout(limit, asking).await {
        Ok(Ok(Message::Refused(why))) => Err(Error::Introduction { at, why }),
        Ok(answered) => answered,
        Err(_) => Err(Error::Timeout { at, limit }),
    }
}

/// A connection to an introducer, on the introduction protocol (FR-024): ask it for its members, and
/// for introductions to them.
pub struct Introducing {
    /// The connection.
    connection: Connection,
    /// The asking endpoint's relays.
    relaying: Arc<Relaying>,
    /// How long an answer is waited for.
    wait: Duration,
}

impl std::fmt::Debug for Introducing {
    /// The introducer.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Introducing").field("introducer", &self.connection.peer().public_key()).finish_non_exhaustive()
    }
}

/// An introduction the asker holds: the member, its network's root, and the relay it is at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Introduction {
    /// The member.
    member: PublicKey,
    /// The root of its network.
    network: PublicKey,
    /// The relay it is at.
    relay: RelayUrl,
}

impl Introduction {
    /// The member's key.
    pub fn member(&self) -> PublicKey {
        self.member
    }

    /// The root of the member's network, as the introducer named it.
    pub fn network(&self) -> PublicKey {
        self.network
    }

    /// The relay the member is at.
    pub fn relay(&self) -> &RelayUrl {
        &self.relay
    }
}

impl Introducing {
    /// The introducer reached on `connection`, asked within twice `wait` (research R7), the asking
    /// endpoint's relays `relaying`'s.
    pub(super) fn new(connection: Connection, relaying: Arc<Relaying>, wait: Duration) -> Introducing {
        Introducing { connection, relaying, wait }
    }

    /// The introducer, as its handshake proved it and the policy admitted it.
    pub fn peer(&self) -> &Peer {
        self.connection.peer()
    }

    /// The keys of the members the introducer may introduce: its inner table's, its own left out, in
    /// ascending order; refused, saying why, when it is no introducer.
    pub async fn members(&self) -> Result<Vec<PublicKey>, Error> {
        match ask(&self.connection, &Message::AskMembers, self.wait * 2).await? {
            Message::Members(keys) => Ok(keys),
            _ => Err(Error::Introduction { at: self.connection.live.link.at, why: Why::Garbled }),
        }
    }

    /// An introduction to `member` at `relay` (FR-024): refused at once, before anything is asked, when
    /// the node does not declare the relay; then the introducer's answer — the member is there, of the
    /// network it names — or its refusal, saying why, or none within twice the wait.
    pub async fn introduce(&self, member: PublicKey, relay: &RelayUrl) -> Result<Introduction, Error> {
        if !self.relaying.dial().contains(relay) {
            return Err(Error::NotDeclared { url: relay.clone() });
        }
        let asked = Message::Introduce { member, relay: relay.clone() };
        match ask(&self.connection, &asked, self.wait * 2).await? {
            Message::Introduced { network } => Ok(Introduction { member, network, relay: relay.clone() }),
            _ => Err(Error::Introduction { at: self.connection.live.link.at, why: Why::Garbled }),
        }
    }

    /// Closes the connection to the introducer.
    pub fn close(&self) {
        self.connection.close(0);
    }
}

/// The admission of the connection of `at`, whose peer proved `proven` and presented `chain` on
/// `path`, at a member that takes introductions as `taking` holds them (FR-023): the introduction it
/// comes under, by number, and its introducer, when it must be introduced and is; none when it need
/// not be; refused, the connection closed with *not introduced*, when it must and is not.
pub(super) fn introduced(at: &At, taking: &Taking, quic: &Quic, path: &Path, chain: &Chain, proven: &PublicKey) -> Result<Option<(u64, PublicKey)>, Error> {
    if at.side != Side::Accepting || !taking.needs(path, chain, proven) {
        return Ok(None);
    }
    match taking.introduced(proven) {
        Some(found) => Ok(Some(found)),
        None => {
            let code = Refusal::NotIntroduced.code().and_then(|code| VarInt::from_u64(code).ok()).unwrap_or(VarInt::MAX);
            quic.close(code, &[]);
            Err(Error::NotIntroduced { at: *at })
        }
    }
}
