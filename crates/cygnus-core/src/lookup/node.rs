//! # A node of the lookup, on a task of its own (spec 007, FR-001, FR-003 to FR-009, FR-012, FR-013).
//!
//! One task holds everything the node knows — its links, the tree, the lookups under way, the records
//! it found — and changes it one event at a time: a command from the endpoint, a message or the end of
//! a link, a new set of locators, or a lapse. After each event it settles: lookups whose time is up end,
//! the tree is chosen again when something it rests on changed, the node's announcement and filters go
//! where they changed, and the state is published when it changed. Nothing is polled: the task sleeps
//! until the next event or the next lapse.
//!
//! Each link runs on a task of its own, which reads its messages whole, at most `RATE` a second,
//! hands them to the node, and sends what the node queues for it; a message that does not decode ends
//! the link (FR-012).

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::timeout;

use super::filter::Filter;
use super::tree::Tree;
use super::wire::{Announcement, Message, Record, Sought, HOPS};
use super::{Command, Failure, Found, LinkInfo, Setup, State, HELD, KEPT, LONGEST_DEADLINE, QUEUE, RATE, SETTLE};
use crate::identity::{NodeId, PublicKey, Subnet};
use crate::tls::Credentials;
use crate::transport::Connection;

/// The inputs waiting for the node from its links' tasks.
const INPUTS: usize = 1024;

/// The code a link is closed with when it ends normally.
const DONE: u32 = 0;

/// The code a link is closed with when its peer sent a message that does not decode.
const GARBLED: u32 = 1;

/// The code a link is closed with when another link with the same peer stays, or the cap is reached.
const REDUNDANT: u32 = 2;

/// The time since 1970 in microseconds, on the system's clock: what a root's sequence and a record's
/// time count.
fn wall() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| u64::try_from(since.as_micros()).unwrap_or(u64::MAX))
}

/// The next value of a count that grows: the wall clock, never below `last` plus one.
fn after(last: u64) -> u64 {
    wall().max(last.saturating_add(1))
}

/// What a link's task tells the node.
enum Input {
    /// A message arrived on the link.
    Heard {
        /// The link.
        link: u64,
        /// The message.
        message: Message,
    },
    /// The link ended.
    Down {
        /// The link.
        link: u64,
    },
}

/// The messages a link may still send: up to `RATE` at once, filled again at `RATE` a second.
struct Bucket {
    /// The messages it may send now.
    tokens: f64,
    /// When it was last filled.
    at: Instant,
}

impl Bucket {
    /// A full bucket at `at`.
    fn new(at: Instant) -> Bucket {
        Bucket { tokens: f64::from(RATE), at }
    }

    /// Whether one more message may pass at `now`, taking it from the bucket when so.
    fn take(&mut self, now: Instant) -> bool {
        let rate = f64::from(RATE);
        self.tokens = (self.tokens + now.duration_since(self.at).as_secs_f64() * rate).min(rate);
        self.at = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Whether each of the messages a link sends at `times` passes its rate, from a full bucket — for the
/// tests, which show the rate.
#[cfg(test)]
pub(super) fn passes(times: &[Instant]) -> Vec<bool> {
    let mut bucket = Bucket::new(times.first().copied().unwrap_or_else(Instant::now));
    times.iter().map(|at| bucket.take(*at)).collect()
}

/// The stream of a link, opened by the dialing end or taken by the other, within `opening`.
async fn stream_of(connection: &Connection, dialed: bool, opening: Duration) -> Option<crate::transport::Stream> {
    let opened = if dialed {
        timeout(opening, connection.open(0)).await
    } else {
        timeout(opening, async { connection.accept().await.map(|(_, stream)| stream) }).await
    };
    opened.ok().and_then(Result::ok)
}

/// Runs the link `link` on `connection`: its stream opened within `opening`; what `queue` brings sent;
/// every message read whole, at most `RATE` a second — the rest dropped —, and handed to the node; a
/// message that does not decode ends the link. Tells the node when the link ends.
async fn run_link(link: u64, connection: Connection, dialed: bool, opening: Duration, mut queue: mpsc::Receiver<Vec<u8>>, inputs: mpsc::Sender<Input>) {
    if let Some(stream) = stream_of(&connection, dialed, opening).await {
        let (mut sender, mut receiver) = stream.split();
        let writing = tokio::spawn(async move {
            while let Some(bytes) = queue.recv().await {
                if sender.send(&[&bytes]).await.is_err() {
                    break;
                }
            }
        });
        let mut bucket = Bucket::new(Instant::now());
        while let Ok(Some(bytes)) = receiver.receive().await {
            if !bucket.take(Instant::now()) {
                continue;
            }
            match Message::decode(&bytes) {
                Ok(message) => {
                    if inputs.send(Input::Heard { link, message }).await.is_err() {
                        break;
                    }
                }
                Err(_) => {
                    connection.close(GARBLED);
                    break;
                }
            }
        }
        writing.abort();
    }
    connection.close(DONE);
    let _ = inputs.send(Input::Down { link }).await;
}

/// One link, as the node holds it.
struct Link {
    /// Its number, which tells it from an earlier link with the same peer.
    id: u64,
    /// The connection, to close it.
    connection: Connection,
    /// The key of the end that dialed it.
    dialed_by: PublicKey,
    /// Where the messages to send on it go.
    queue: mpsc::Sender<Vec<u8>>,
    /// The filter its peer sent.
    heard: Filter,
    /// The filter last sent to its peer.
    sent: Filter,
}

/// Queues `message` on `link`; dropped when the link's queue is full (research R9).
fn send(link: &Link, message: &Message) {
    let _ = link.queue.try_send(message.encode());
}

/// A lookup of the node's own, under way or answered.
struct Asked {
    /// What it seeks.
    sought: Sought,
    /// Who waits for its answer.
    waiters: Vec<oneshot::Sender<Result<Found, Failure>>>,
    /// When it began.
    began: Instant,
    /// When it lapses.
    lapse: Instant,
    /// The first good answer of a subnet's lookup, while it settles.
    first: Option<Record>,
    /// When a subnet's lookup has settled.
    settle: Option<Instant>,
    /// Whether it was answered already.
    done: bool,
}

/// A lookup the node holds.
enum Held {
    /// One passed on, which came over the link `link` to `from`.
    Passed {
        /// The peer it came from.
        from: PublicKey,
        /// The link it came by.
        link: u64,
        /// When it lapses.
        lapse: Instant,
    },
    /// One of the node's own.
    Mine(Box<Asked>),
}

/// A record kept, when it was found, and when it was last used.
struct KeptRecord {
    /// The record.
    record: Record,
    /// When it was found.
    found: Instant,
    /// When it was last used, on the keeper's count.
    used: u64,
}

/// The records a node found, by key, by identifier and by subnet; at most `KEPT`, the least recently
/// used leaving first.
#[derive(Default)]
struct Kept {
    /// The records, by key.
    records: HashMap<PublicKey, KeptRecord>,
    /// The keys, by identifier.
    nodes: HashMap<NodeId, PublicKey>,
    /// The keys, by subnet.
    subnets: HashMap<Subnet, PublicKey>,
    /// The count each use takes.
    clock: u64,
}

impl Kept {
    /// The time of the record kept for `key`, if any.
    fn time(&self, key: &PublicKey) -> Option<u64> {
        self.records.get(key).map(|kept| kept.record.time)
    }

    /// Forgets the record of `key`.
    fn forget(&mut self, key: &PublicKey) {
        if self.records.remove(key).is_some() {
            let id = key.id();
            if self.nodes.get(&id) == Some(key) {
                self.nodes.remove(&id);
            }
            if self.subnets.get(&id.subnet()) == Some(key) {
                self.subnets.remove(&id.subnet());
            }
        }
    }

    /// The record of the node `sought`, found less than `lasting` before `now`.
    fn find(&mut self, sought: &Sought, now: Instant, lasting: Duration) -> Option<Record> {
        let key = match sought {
            Sought::Node(id) => *self.nodes.get(id)?,
            Sought::Subnet(subnet) => *self.subnets.get(subnet)?,
            Sought::Key(key) => *key,
        };
        self.clock += 1;
        let clock = self.clock;
        let kept = self.records.get_mut(&key).filter(|kept| now < kept.found + lasting)?;
        kept.used = clock;
        Some(kept.record.clone())
    }

    /// Keeps `record`, found at `now`, the least recently used going when more than `KEPT` are kept.
    fn keep(&mut self, record: Record, now: Instant) {
        self.clock += 1;
        let key = record.key;
        let id = key.id();
        self.nodes.insert(id, key);
        self.subnets.insert(id.subnet(), key);
        self.records.insert(key, KeptRecord { record, found: now, used: self.clock });
        if self.records.len() > KEPT
            && let Some(oldest) = self.records.iter().min_by_key(|(_, kept)| kept.used).map(|(key, _)| *key)
        {
            self.forget(&oldest);
        }
    }
}

/// The state of a node that knows no link: its own root.
pub(super) fn first_state(credentials: &Credentials) -> State {
    State { root: credentials.public_key(), parent: None, distance: 0, links: Vec::new(), unlinked: Vec::new() }
}

/// Everything a node knows, which its task alone changes.
struct Node {
    /// What it is made of.
    setup: Setup,
    /// Its key.
    me: PublicKey,
    /// Its subnet, its own entry in every filter it sends.
    subnet: Subnet,
    /// Its record, signed afresh whenever its locators change.
    record: Record,
    /// The tree.
    tree: Tree,
    /// The sequence of its last announcement as a root.
    sequence: u64,
    /// When it last announced itself as a root.
    signed_at: Instant,
    /// Whether something the tree rests on changed since it was last chosen.
    dirty: bool,
    /// The links, by peer.
    links: HashMap<PublicKey, Link>,
    /// The peer of each link, by its number.
    numbers: HashMap<u64, PublicKey>,
    /// The next link's number.
    next_link: u64,
    /// The lookups held, by identifier.
    held: HashMap<u64, Held>,
    /// When each lookup held next needs a look: its settling or its lapse.
    lapses: BinaryHeap<Reverse<(Instant, u64)>>,
    /// The lookup under way for each thing sought.
    asking: HashMap<Sought, u64>,
    /// The records found.
    kept: Kept,
    /// The configured peers with no link, and why.
    unlinked: HashMap<PublicKey, String>,
    /// Where the links' tasks send their inputs.
    inputs: mpsc::Sender<Input>,
    /// Where the state is published.
    state: watch::Sender<State>,
}

impl Node {
    /// The node `setup` describes, knowing no link, at `now`.
    fn new(setup: Setup, inputs: mpsc::Sender<Input>, state: watch::Sender<State>, now: Instant) -> Node {
        let me = setup.credentials.public_key();
        let sequence = after(0);
        let own = Announcement::signed(&setup.credentials, sequence);
        let record = Record::signed(&setup.credentials, after(0), &[]);
        let tree = Tree::new(me, setup.timing.lifetime, own);
        Node {
            me,
            subnet: me.id().subnet(),
            record,
            tree,
            sequence,
            signed_at: now,
            dirty: true,
            links: HashMap::new(),
            numbers: HashMap::new(),
            next_link: 0,
            held: HashMap::new(),
            lapses: BinaryHeap::new(),
            asking: HashMap::new(),
            kept: Kept::default(),
            unlinked: HashMap::new(),
            inputs,
            state,
            setup,
        }
    }

    /// Signs a new record of `locators`, which the node's answers carry from now on (FR-007).
    fn locate(&mut self, locators: &[SocketAddr]) {
        self.record = Record::signed(&self.setup.credentials, after(self.record.time), locators);
    }

    /// Queues `message` on every link whose peer is on the tree, but `except`, whose filter holds the
    /// subnet `sought` seeks.
    fn spread(&self, message: &Message, sought: &Sought, except: Option<&PublicKey>) {
        let subnet = sought.subnet();
        for (peer, link) in &self.links {
            if Some(peer) != except && self.tree.on_tree(peer) && link.heard.holds(&subnet) {
                send(link, message);
            }
        }
    }

    /// Takes in the link `connection` opened — this end dialing when `dialed` —, unless another link
    /// with its peer stays or the cap is reached: of two links with one peer, the one the lower key
    /// dialed stays, and of two dialed by the same end, the newer (FR-001).
    fn link(&mut self, connection: Connection, dialed: bool) {
        let peer = connection.peer().public_key();
        let dialed_by = if dialed { self.me } else { peer };
        if peer == self.me {
            connection.close(REDUNDANT);
            return;
        }
        if let Some(existing) = self.links.get(&peer) {
            let newer_stays = existing.dialed_by == dialed_by || dialed_by == self.me.min(peer);
            if !newer_stays {
                connection.close(REDUNDANT);
                return;
            }
            existing.connection.close(REDUNDANT);
            let number = existing.id;
            self.numbers.remove(&number);
            self.links.remove(&peer);
            self.tree.forget(&peer);
        } else if self.links.len() >= self.setup.links {
            connection.close(REDUNDANT);
            return;
        }
        let id = self.next_link;
        self.next_link += 1;
        let (queue, queued) = mpsc::channel(QUEUE);
        tokio::spawn(run_link(id, connection.clone(), dialed, self.setup.opening, queued, self.inputs.clone()));
        let link = Link { id, connection, dialed_by, queue, heard: Filter::empty(), sent: Filter::empty() };
        send(&link, &Message::Announcement(self.tree.own().clone()));
        self.links.insert(peer, link);
        self.numbers.insert(id, peer);
        self.unlinked.remove(&peer);
        self.dirty = true;
    }

    /// The link numbered `link` ended: forgotten, unless another link with its peer took its place.
    fn unlink(&mut self, link: u64) {
        if let Some(peer) = self.numbers.remove(&link)
            && self.links.get(&peer).is_some_and(|held| held.id == link)
        {
            self.links.remove(&peer);
            self.tree.forget(&peer);
            self.dirty = true;
        }
    }

    /// Answers every waiter of the node's own lookup `id` with `result`; the lookup stays held, done,
    /// until it lapses, so that a later answer from another key can still be heard (research R6).
    fn resolve(&mut self, id: u64, result: Result<Found, Failure>) {
        if let Some(Held::Mine(asked)) = self.held.get_mut(&id) {
            for waiter in asked.waiters.drain(..) {
                let _ = waiter.send(result.clone());
            }
            asked.done = true;
            self.asking.remove(&asked.sought);
        }
    }

    /// Holds the lookup `id` as `held`, looked at again at `at`.
    fn hold(&mut self, id: u64, held: Held, at: Instant) {
        self.held.insert(id, held);
        self.lapses.push(Reverse((at, id)));
    }

    /// Begins the node's own lookup of `sought` at `now`, answering `reply` (FR-006, FR-009): from the
    /// node itself, a link's peer, a record kept, the lookup already under way for it, or a new lookup
    /// sent over the tree links whose filter holds what it seeks.
    fn find(&mut self, sought: Sought, reply: oneshot::Sender<Result<Found, Failure>>, now: Instant) {
        if sought.matches(&self.me) {
            let _ = reply.send(Ok(Found { key: self.me, record: Some(self.record.clone()) }));
            return;
        }
        if let Some(peer) = self.links.keys().find(|peer| sought.matches(peer)) {
            let _ = reply.send(Ok(Found { key: *peer, record: None }));
            return;
        }
        if let Some(record) = self.kept.find(&sought, now, self.setup.timing.lasting) {
            let _ = reply.send(Ok(Found { key: record.key, record: Some(record) }));
            return;
        }
        if let Some(id) = self.asking.get(&sought)
            && let Some(Held::Mine(asked)) = self.held.get_mut(id)
        {
            asked.waiters.push(reply);
            return;
        }
        if self.links.is_empty() {
            let _ = reply.send(Err(Failure::NoLink));
            return;
        }
        if self.held.len() >= HELD {
            let _ = reply.send(Err(Failure::Full));
            return;
        }
        let mut bytes = [0u8; 8];
        let mut id = None;
        while id.is_none() {
            if let Err(error) = self.setup.random.fill(&mut bytes) {
                let _ = reply.send(Err(Failure::Random(error.to_string())));
                return;
            }
            id = Some(u64::from_be_bytes(bytes)).filter(|id| !self.held.contains_key(id));
        }
        let id = id.unwrap_or_default();
        let lapse = now + self.setup.deadline;
        let asked = Asked { sought, waiters: vec![reply], began: now, lapse, first: None, settle: None, done: false };
        self.hold(id, Held::Mine(Box::new(asked)), lapse);
        self.asking.insert(sought, id);
        self.spread(&Message::Lookup { id, hops: 1, sought }, &sought, None);
    }

    /// Takes in the lookup `id`, `hops` links from where it began, seeking `sought`, over the link `link`
    /// to `from` (FR-006, FR-007): dropped when already held, when the node holds as many as it may, or
    /// when it came off the tree; otherwise held, answered when it names the node, and passed on, one
    /// hop more, within the hop limit.
    fn pass(&mut self, from: PublicKey, link: u64, id: u64, hops: u8, sought: Sought, now: Instant) {
        if self.held.contains_key(&id) || self.held.len() >= HELD || !self.tree.on_tree(&from) {
            return;
        }
        let lapse = now + LONGEST_DEADLINE;
        self.hold(id, Held::Passed { from, link, lapse }, lapse);
        if sought.matches(&self.me)
            && let Some(back) = self.links.get(&from)
        {
            send(back, &Message::Answer { id, record: self.record.clone() });
        }
        if usize::from(hops) < HOPS {
            self.spread(&Message::Lookup { id, hops: hops + 1, sought }, &sought, Some(&from));
        }
    }

    /// Takes in an answer to the node's own lookup `id` at `now` (FR-008): only a record whose signature
    /// verifies, whose key matches what was sought and that is not older than the one kept. An address's
    /// or a key's lookup ends at once; a subnet's settles first, and fails when another key answers.
    fn answered(&mut self, id: u64, record: Record, now: Instant) {
        let Some(Held::Mine(asked)) = self.held.get_mut(&id) else {
            return;
        };
        if !record.verifies() || !asked.sought.matches(&record.key) || self.kept.time(&record.key).is_some_and(|time| time > record.time) {
            return;
        }
        let first = asked.first.as_ref().map(|first| first.key);
        if asked.done {
            if let Some(first) = first.filter(|first| *first != record.key) {
                self.kept.forget(&first);
            }
            return;
        }
        let key = record.key;
        self.kept.keep(record.clone(), now);
        match (asked.sought, first) {
            (Sought::Subnet(_), None) => {
                let settle = now + now.duration_since(asked.began).max(SETTLE);
                asked.first = Some(record);
                asked.settle = Some(settle);
                self.lapses.push(Reverse((settle, id)));
            }
            (Sought::Subnet(_), Some(first)) if first != key => {
                self.kept.forget(&first);
                self.kept.forget(&key);
                self.resolve(id, Err(Failure::Ambiguous(first, key)));
            }
            (Sought::Subnet(_), Some(_)) => {}
            _ => self.resolve(id, Ok(Found { key, record: Some(record) })),
        }
    }

    /// Takes in the answer to the lookup `id`: passed back over the link it came by, or taken as an
    /// answer to the node's own.
    fn answer(&mut self, id: u64, record: Record, now: Instant) {
        match self.held.get(&id) {
            Some(Held::Passed { from, link, .. }) => {
                if let Some(back) = self.links.get(from).filter(|back| back.id == *link) {
                    send(back, &Message::Answer { id, record });
                }
            }
            Some(Held::Mine(_)) => self.answered(id, record, now),
            None => {}
        }
    }

    /// Takes in a message over the link numbered `link`.
    fn heard(&mut self, link: u64, message: Message, now: Instant) {
        let Some(peer) = self.numbers.get(&link).copied() else {
            return;
        };
        match message {
            Message::Announcement(announcement) => {
                if self.tree.hear(peer, announcement, now).is_ok() {
                    self.dirty = true;
                }
            }
            Message::Filter(filter) => {
                if let Some(held) = self.links.get_mut(&peer) {
                    held.heard = *filter;
                    self.dirty = true;
                }
            }
            Message::Lookup { id, hops, sought } => self.pass(peer, link, id, hops, sought, now),
            Message::Answer { id, record } => self.answer(id, record, now),
        }
    }

    /// Takes in a command of the endpoint.
    fn command(&mut self, command: Command, now: Instant) {
        match command {
            Command::Linked { connection, dialed } => self.link(connection, dialed),
            Command::Find { sought, reply } => self.find(sought, reply, now),
            Command::Unlinked { key, reason } => match reason {
                Some(reason) if !self.links.contains_key(&key) => {
                    self.unlinked.insert(key, reason);
                }
                Some(_) => {}
                None => {
                    self.unlinked.remove(&key);
                }
            },
        }
    }

    /// Ends or settles every lookup whose time has come by `now`: a passed one lapses; a subnet's
    /// settles on its first answer; one of the node's own unanswered at its lapse fails (FR-009).
    fn lapse(&mut self, now: Instant) {
        while let Some(Reverse((at, id))) = self.lapses.peek().copied() {
            if at > now {
                break;
            }
            self.lapses.pop();
            match self.held.get(&id) {
                Some(Held::Passed { lapse, .. }) if *lapse <= now => {
                    self.held.remove(&id);
                }
                Some(Held::Mine(asked)) => {
                    let settled = !asked.done && asked.settle.is_some_and(|settle| settle <= now);
                    let lapsed = asked.lapse <= now;
                    let found = asked.first.clone().map(|record| Found { key: record.key, record: Some(record) });
                    if settled && let Some(found) = found {
                        self.resolve(id, Ok(found));
                    }
                    if lapsed {
                        self.resolve(id, Err(Failure::NotFound));
                        self.held.remove(&id);
                    }
                }
                _ => {}
            }
        }
    }

    /// The filter to send to `peer`: off the tree, the empty one; on it, the node's own subnet and the
    /// filters heard over its other links on the tree (FR-005).
    fn filter_for(&self, peer: &PublicKey) -> Filter {
        let mut filter = Filter::empty();
        if self.tree.on_tree(peer) {
            filter.insert(&self.subnet);
            for (other, link) in &self.links {
                if other != peer && self.tree.on_tree(other) {
                    filter.merge(&link.heard);
                }
            }
        }
        filter
    }

    /// Chooses the tree again at `now` — renewing the node's announcement at its root once the interval
    /// has passed —, sends the node's announcement to every link when it changed, and each link the
    /// filter it should have when that changed (FR-003, FR-005).
    fn grow(&mut self, now: Instant) {
        let renewing = self.tree.is_root() && now >= self.signed_at + self.setup.timing.interval;
        let credentials = &self.setup.credentials;
        let sequence = &mut self.sequence;
        let signed_at = &mut self.signed_at;
        let mut sign = || {
            *sequence = after(*sequence);
            *signed_at = now;
            Announcement::signed(credentials, *sequence)
        };
        let mut changed = self.tree.choose(now, &mut sign);
        if renewing && self.tree.is_root() {
            self.tree.renew(&mut sign);
            changed = true;
        }
        if changed {
            let announcement = Message::Announcement(self.tree.own().clone());
            for link in self.links.values() {
                send(link, &announcement);
            }
        }
        let filters: Vec<(PublicKey, Filter)> = self.links.keys().map(|peer| (*peer, self.filter_for(peer))).collect();
        for (peer, filter) in filters {
            if let Some(link) = self.links.get_mut(&peer)
                && link.sent != filter
            {
                send(link, &Message::Filter(Box::new(filter.clone())));
                link.sent = filter;
            }
        }
        self.dirty = false;
    }

    /// When the tree next needs choosing with no message, after `now`: a lapse of the tree, or the
    /// root's next announcement.
    fn next_growth(&self, now: Instant) -> Option<Instant> {
        let renewal = self.tree.is_root().then_some(self.signed_at + self.setup.timing.interval);
        self.tree.next_change(now).into_iter().chain(renewal).min()
    }

    /// The state as the application sees it (FR-013).
    fn state(&self) -> State {
        let own = self.tree.own();
        let mut links: Vec<LinkInfo> = self.links.iter().map(|(key, link)| LinkInfo { key: *key, dialed: link.dialed_by == self.me, on_tree: self.tree.on_tree(key) }).collect();
        links.sort_by_key(|link| link.key);
        let mut unlinked: Vec<(PublicKey, String)> = self.unlinked.iter().map(|(key, reason)| (*key, reason.clone())).collect();
        unlinked.sort_by_key(|(key, _)| *key);
        State { root: own.root, parent: self.tree.parent(), distance: u8::try_from(own.path.len()).unwrap_or(u8::MAX), links, unlinked }
    }

    /// Settles the node at `now`, after an event: lapses, the tree when it is due, the state.
    fn settle(&mut self, now: Instant) {
        self.lapse(now);
        if self.dirty || self.next_growth(now).is_some_and(|at| at <= now) || (self.tree.is_root() && now >= self.signed_at + self.setup.timing.interval) {
            self.grow(now);
        }
        let state = self.state();
        self.state.send_if_modified(|published| {
            let changed = *published != state;
            if changed {
                *published = state;
            }
            changed
        });
    }

    /// When the node next needs waking with no event: the next lapse or growth.
    fn wake(&self, now: Instant) -> Option<Instant> {
        let lapse = self.lapses.peek().map(|Reverse((at, _))| *at);
        lapse.into_iter().chain(self.next_growth(now)).min()
    }

    /// The node stops: every waiter told, every link closed.
    fn stop(&mut self) {
        let ids: Vec<u64> = self.held.keys().copied().collect();
        for id in ids {
            self.resolve(id, Err(Failure::Closed));
        }
        for link in self.links.values() {
            link.connection.close(DONE);
        }
    }
}

/// What the node of `credentials` answers its own lookup of `sought` with once it has heard `records`,
/// in order, having kept `kept` before — for the tests, which show which answers are taken (FR-008).
#[cfg(test)]
pub(super) fn answers(credentials: Credentials, sought: Sought, kept: Option<Record>, records: Vec<Record>) -> Option<Result<Found, Failure>> {
    let now = Instant::now();
    let lapse = now + Duration::from_secs(5);
    let random: crate::random::SharedRandom = crate::tls::tests::counting();
    let setup = Setup { credentials, random, timing: crate::config::LOOKUP_TIMING, links: 1, deadline: Duration::from_secs(5), opening: Duration::from_secs(1) };
    let (inputs, _heard) = mpsc::channel(1);
    let (state, _watched) = watch::channel(first_state(&setup.credentials));
    let mut node = Node::new(setup, inputs, state, now);
    if let Some(record) = kept {
        node.kept.keep(record, now);
    }
    let (reply, mut answer) = oneshot::channel();
    let asked = Asked { sought, waiters: vec![reply], began: now, lapse, first: None, settle: None, done: false };
    node.hold(1, Held::Mine(Box::new(asked)), lapse);
    for record in records {
        node.answered(1, record, now);
    }
    answer.try_recv().ok()
}

/// Sleeps until `wake`, or for ever when there is none.
async fn until(wake: Option<Instant>) {
    match wake {
        Some(at) => tokio::time::sleep_until(tokio::time::Instant::from_std(at)).await,
        None => std::future::pending().await,
    }
}

/// Runs the node `setup` describes, taking the endpoint's `commands` and its `locators`, publishing its
/// state on `state`, until every handle is gone.
pub(super) async fn run(setup: Setup, mut commands: mpsc::Receiver<Command>, mut locators: watch::Receiver<Vec<SocketAddr>>, state: watch::Sender<State>) {
    let (inputs, mut heard) = mpsc::channel(INPUTS);
    let mut node = Node::new(setup, inputs, state, Instant::now());
    let mut locating = true;
    loop {
        let wake = node.wake(Instant::now());
        tokio::select! {
            command = commands.recv() => match command {
                Some(command) => node.command(command, Instant::now()),
                None => break,
            },
            Some(input) = heard.recv() => match input {
                Input::Heard { link, message } => node.heard(link, message, Instant::now()),
                Input::Down { link } => node.unlink(link),
            },
            changed = locators.changed(), if locating => match changed {
                Ok(()) => {
                    let now = locators.borrow_and_update().clone();
                    node.locate(&now);
                }
                Err(_) => locating = false,
            },
            () = until(wake) => {}
        }
        node.settle(Instant::now());
    }
    node.stop();
}
