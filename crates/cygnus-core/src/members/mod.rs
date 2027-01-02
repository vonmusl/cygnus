//! # The members' table, kept (spec 007, FR-001, FR-009 to FR-018, FR-020 to FR-022).
//!
//! Every member of a network signs a **record** about itself ([`crate::record`]); a **replication** the
//! application plugs in carries the records between members; this module keeps the node's **table** of
//! them, from which a lookup by key is a read with no message sent.
//!
//! - **In a store** (FR-021): the table keeps its records in a [`Store`] — [`MemoryStore`] by default,
//!   or one the application plugs in when it is built ([`crate::transport::Endpoint::bind_with`]). The
//!   table judges, bounds and follows; the store keeps each record once. A lookup reads only a record the
//!   table follows, at the order it judged. Every record the store holds when the node starts is judged
//!   again, as one the replication brings; a refused one is taken out, and the application told
//!   ([`Members::refused_at_start`]).
//! - **Judged before kept** (FR-016): a record is taken only when it is for the node's network, newer
//!   than the one held of its key, its chain reaches the network's root with its key as leaf, its
//!   signature verifies, and the node's admission policy admits its key as a candidate of the members'
//!   protocol — on [`Path::Record`], so that no qualifier of a rule is asked of it. The cheap checks come
//!   first: a record already held costs no signature. [`Members::judge`] runs the same checks and keeps
//!   nothing, for a replication to ask before it keeps or passes a record on (FR-015).
//! - **Ended by events** (FR-018): a record leaves the table when a newer one of its key replaces it, or
//!   when the policy revokes its key — a revocation, a link revoked, a rule taken away —, never for its
//!   age. A member that stops keeps its record.
//! - **The node's own record** (FR-011, FR-020): signed with the identity key, ordered by the ordering
//!   the application gave, again only when its place changes — its locators, its home relay, the relay
//!   server it runs —; offered through [`Members::own`]. When the replication brings back a record of
//!   the node's own key, newer than its own and signed by its key — a node that lost its epoch —, the
//!   node passes that order and signs anew at once.
//! - **Before its endpoint** (FR-022): the application may build the table itself ([`Members::new`]),
//!   with no endpoint — to carry a network's records before the node joins it —, and bind an endpoint
//!   with it later ([`crate::transport::Endpoint::bind_members`]), which keeps what the table holds with
//!   no second judgement. One endpoint uses the table at a time, and only it signs the node's record: a
//!   table no endpoint uses signs nothing, and a record of the node's key newer than its own, taken the
//!   while, is signed past when the next endpoint gives its place. A table outlives its endpoint, for
//!   the next one.
//! - **Bounded** (FR-012, FR-017): a record over 64 KiB is refused before it is read; at most 4 096
//!   records, a new key refused above that and the application told once per key.
//!
//! The table's state is one lock, changed through one function (hard rule 7). The policy is never
//! called with it held, and a policy's holds are dropped after it is released, so that the policy's lock
//! and the table's are always taken in that order (research R7).

mod store;
#[cfg(test)]
pub(crate) mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use tokio::sync::{broadcast, watch};

use crate::admission::{self, Admission, Candidate, Hold, OnVerdict, Path, Purpose, Side, Verdict};
use crate::chain::{self, Chain, MAX_CHAIN};
use crate::identity::PublicKey;
use crate::order::{Order, Ordering};
use crate::record::{self, Fields, Record, Unverified};
use crate::relay::{RelayRef, RelayUrl, MAX_HOME};
use crate::tls::Credentials;

pub use record::{Malformed, MAX_LOCATORS, MAX_RECORD};
pub use store::{MemoryStore, Store, MAX_MEMBERS};

/// The version of the members' protocol cygnus speaks.
pub const MEMBERS_VERSION: u16 = 1;

/// The changes a subscriber may fall behind by before it is given the whole table again.
const CHANGES: usize = 256;

/// What a record was handed to the table for, as an error names it; a lookup's and an offer's errors
/// name theirs in their own words.
///
/// A later release may add a kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Operation {
    /// Taking a record the replication brought.
    Take,
    /// Judging a record for the replication.
    Judge,
    /// Judging again, as the node starts, a record its store held.
    Start,
}

impl fmt::Display for Operation {
    /// The operation, in words.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Operation::Take => "take",
            Operation::Judge => "judge",
            Operation::Start => "start",
        })
    }
}

/// Every failure of the table (FR-014): the operation — take, judge, start, look up, offer —, the key,
/// the cause, the bound.
///
/// A later release may add a kind.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Bytes that are not a record.
    #[error("{op}: the record is refused as it is read: {why}")]
    Malformed {
        /// The operation.
        op: Operation,
        /// Why.
        #[source]
        why: Malformed,
    },
    /// A record of another network.
    #[error("{op}: the record of node {key} is for the network of {found}, not this one's, {ours}")]
    Network {
        /// The operation.
        op: Operation,
        /// The member.
        key: PublicKey,
        /// The network it names.
        found: PublicKey,
        /// The node's.
        ours: PublicKey,
    },
    /// A record not newer than the one held.
    #[error("{op}: the record of node {key} is of order {found}, not newer than the {held} held")]
    NotNewer {
        /// The operation.
        op: Operation,
        /// The member.
        key: PublicKey,
        /// The order held.
        held: Order,
        /// The order brought.
        found: Order,
    },
    /// A chain that does not reach the network's root with the member's key as leaf.
    #[error("{op}: the chain of node {key} does not reach the network's root: {source}")]
    Chain {
        /// The operation.
        op: Operation,
        /// The member.
        key: PublicKey,
        /// Why.
        #[source]
        source: chain::Error,
    },
    /// A signature that does not verify under the member's key.
    #[error("{op}: the record of node {key} is not signed by its key")]
    Signature {
        /// The operation.
        op: Operation,
        /// The member.
        key: PublicKey,
    },
    /// A member the admission policy refuses.
    #[error("{op}: node {key} is refused: {refused}")]
    Refused {
        /// The operation.
        op: Operation,
        /// The member.
        key: PublicKey,
        /// The policy's refusal.
        #[source]
        refused: admission::Refused,
    },
    /// A new key with the table at its bound.
    #[error("{op}: the table holds its {bound} records, and node {key} is not among them")]
    Full {
        /// The operation.
        op: Operation,
        /// The member.
        key: PublicKey,
        /// The bound.
        bound: usize,
    },
    /// A store that holds, under one key, the record of another.
    #[error("start: the store holds, under node {key}, the record of node {found}")]
    Misplaced {
        /// The key it is held under.
        key: PublicKey,
        /// The key the record names.
        found: PublicKey,
    },
    /// No record of the key.
    #[error("look up: no record of node {key}")]
    NoKey {
        /// The key sought.
        key: PublicKey,
    },
    /// No order left to sign under.
    #[error("offer: no order is left past {last}, and the node signs nothing")]
    Exhausted {
        /// The last order given.
        last: Order,
    },
}

/// A member, as a lookup and the subscription show it: no bytes and no signature (FR-013).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    /// Its key.
    key: PublicKey,
    /// Where it is reached.
    locators: Vec<SocketAddr>,
    /// The home relays it is found at.
    relays: Vec<RelayRef>,
    /// The relay server it runs, if any.
    serves: Option<RelayUrl>,
    /// Its record's order.
    order: Order,
}

impl Member {
    /// The member of `record`.
    fn of(record: &Record) -> Member {
        Member { key: record.key(), locators: record.locators().to_vec(), relays: record.relays().to_vec(), serves: record.serves().cloned(), order: record.order() }
    }

    /// Its key.
    pub fn key(&self) -> PublicKey {
        self.key
    }

    /// Where its record says it is reached.
    pub fn locators(&self) -> &[SocketAddr] {
        &self.locators
    }

    /// The home relays its record says it is found at (spec 013, FR-002).
    pub fn relays(&self) -> &[RelayRef] {
        &self.relays
    }

    /// The relay server its record says it runs, if any (spec 013, FR-001).
    pub fn serves(&self) -> Option<&RelayUrl> {
        self.serves.as_ref()
    }

    /// Its record's order.
    pub fn order(&self) -> Order {
        self.order
    }
}

/// What taking a record did.
///
/// A later release may add a kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Taken {
    /// It is in the table now.
    Kept,
    /// It is the record already held: nothing changed.
    Same,
    /// It is a record of the node's own key, newer than its own: the node signed past it — at once when
    /// an endpoint uses the table, when the next one gives its place otherwise (FR-022).
    Passed,
}

/// Why a record left the table.
///
/// A later release may add a kind.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Dropped {
    /// The policy no longer admits its key: a revocation, a link revoked, a rule taken away.
    Revoked(admission::Refused),
}

/// What changed in the table, as the subscription tells it (FR-013, FR-017, FR-018).
///
/// A later release may add a kind.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Change {
    /// The whole table: every member, and the peers of the open connections of the members' protocol.
    Whole {
        /// Every member.
        members: Vec<Member>,
        /// The peers of the members' connections.
        links: Vec<PublicKey>,
    },
    /// A record was taken: a new member, or a newer record of one.
    Taken(Member),
    /// A record left the table.
    Dropped {
        /// The member.
        key: PublicKey,
        /// Why.
        why: Dropped,
    },
    /// A connection of the members' protocol opened with this peer.
    Opened(PublicKey),
    /// A connection of the members' protocol with this peer ended.
    Ended(PublicKey),
    /// A record of a new key was refused at the bound — told once per key while the table is full.
    Full {
        /// The member.
        key: PublicKey,
        /// The bound.
        bound: usize,
    },
    /// The node's record could not be signed anew, and the old one is still offered: why
    /// ([`Error::Exhausted`]).
    Unsigned(Error),
}

/// Why a record was not put in the table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unput {
    /// The table follows a record of the key whose order is not below this one's.
    NotNewer {
        /// The order held.
        held: Order,
    },
    /// The table is at its bound, and the key is not in it.
    Full,
}

/// What the table keeps beside a record: its order, and the policy's hold of its key.
struct Kept {
    /// The order of the record held.
    order: Order,
    /// What the policy keeps while it follows the key.
    hold: Hold,
}

/// Where the policy's revocation of a record's key is noted, for a revocation that comes before the
/// record is in the table (research R7).
type Revoked = Arc<Mutex<Option<admission::Refused>>>;

/// Where the node is, as its record says it (FR-011): the locators it is reached at, the home relays it
/// is found at, and the relay server it runs, if any.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Place {
    /// The locators.
    pub(crate) locators: Vec<SocketAddr>,
    /// The home relays, at most [`MAX_HOME`].
    pub(crate) relays: Vec<RelayRef>,
    /// The relay server it runs.
    pub(crate) serves: Option<RelayUrl>,
}

impl Place {
    /// The place as a record writes it: the locators as [`record::written`] gives them, the relays each
    /// once, the first [`MAX_HOME`]. The same place in any order of its locators makes the same record.
    fn written(&self) -> Place {
        let mut relays: Vec<RelayRef> = Vec::new();
        for relay in &self.relays {
            if relays.len() < MAX_HOME && !relays.contains(relay) {
                relays.push(relay.clone());
            }
        }
        Place { locators: record::written(&self.locators), relays, serves: self.serves.clone() }
    }
}

/// The node's own record, as it was last signed.
struct Signed {
    /// The order it was signed under, `None` before the first.
    order: Option<Order>,
    /// Its bytes.
    bytes: Option<Arc<[u8]>>,
    /// The place it names, as written.
    place: Place,
}

/// The table's state, behind one lock.
struct State<S> {
    /// Where the records are kept.
    store: S,
    /// The most records the table holds, the node's own among them.
    bound: usize,
    /// The order and the policy's hold of each record the table follows but the node's own.
    kept: BTreeMap<PublicKey, Kept>,
    /// What gives the node's records their order.
    ordering: Box<dyn Ordering>,
    /// The node's own record.
    own: Signed,
    /// The keys told refused at the bound, while the table stays full.
    told: BTreeSet<PublicKey>,
    /// The open connections of the members' protocol, by peer.
    links: BTreeMap<PublicKey, usize>,
    /// The records the judgement at the start refused, each taken out of the store, and why.
    refused: Vec<(PublicKey, Error)>,
    /// The number of the endpoint's use that holds the table, when one does (FR-022).
    used: Option<u64>,
    /// The uses given so far.
    uses: u64,
    /// Whether a record of the node's key newer than its own was passed while no endpoint used the
    /// table: the next use signs at its place, whatever the place.
    owed: bool,
}

impl<S> State<S> {
    /// Whether `record` would be put (FR-017): newer than the one the table follows of its key, or of a
    /// new key with room left — one place always kept for the node's own record. The table, not the
    /// store, is counted, so that the bound holds whatever the store.
    fn fits(&self, record: &Record) -> Result<(), Unput> {
        match self.kept.get(&record.key()) {
            Some(kept) if kept.order >= record.order() => Err(Unput::NotNewer { held: kept.order }),
            Some(_) => Ok(()),
            None if self.kept.len() + 1 >= self.bound => Err(Unput::Full),
            None => Ok(()),
        }
    }
}

/// What the table's handles share.
struct Shared<S> {
    /// The network's root key.
    network: PublicKey,
    /// The node's credentials: its key signs its record, its chain goes in it.
    credentials: Credentials,
    /// The node's admission policy, which judges every record.
    policy: Arc<dyn Admission>,
    /// The state.
    state: Mutex<State<S>>,
    /// Where the changes go.
    changes: broadcast::Sender<Change>,
    /// Where the node's own record goes, each time it is signed.
    offered: watch::Sender<Option<Arc<[u8]>>>,
}

/// A record read, checked against the table and verified, its key's policy hold taken: ready to put in.
struct Judged {
    /// The record.
    record: Record,
    /// The policy's hold.
    hold: Hold,
    /// The policy's revocation of the key, once it comes.
    revoked: Revoked,
}

/// The refusal, under `op`, of `record`, whose order is not above `held`.
fn not_newer(op: Operation, record: &Record, held: Order) -> Error {
    Error::NotNewer { op, key: record.key(), held, found: record.order() }
}

impl<S: Store> Shared<S> {
    /// The state, locked.
    fn state(&self) -> MutexGuard<'_, State<S>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Changes the state with `change`, then drops the holds it gave back and publishes the changes it
    /// made, after the lock is released — the one way the state changes (hard rule 7).
    fn change<T>(&self, change: impl FnOnce(&mut State<S>) -> (T, Vec<Hold>, Vec<Change>)) -> T {
        let (done, holds, changes) = {
            let mut state = self.state();
            change(&mut state)
        };
        drop(holds);
        for change in changes {
            let _ = self.changes.send(change);
        }
        done
    }

    /// The record of `key` the table follows, as `state`'s store gives it back: the node's own as last
    /// signed, or one judged and kept, at the order it was judged; none otherwise (FR-021).
    fn followed<'a>(&self, state: &'a State<S>, key: &PublicKey) -> Option<S::Held<'a>> {
        let order = if *key == self.credentials.public_key() { state.own.order? } else { state.kept.get(key)?.order };
        state.store.get(key).filter(|held| held.order() == order)
    }

    /// Signs the node's record at `place`, as written, under the next order `state`'s ordering gives,
    /// puts it in the store as the node's own, and offers it: the changes to publish.
    fn sign(&self, state: &mut State<S>, place: Place) -> Vec<Change> {
        let Some(order) = state.ordering.next() else {
            return vec![Change::Unsigned(Error::Exhausted { last: state.own.order.unwrap_or_default() })];
        };
        let (locators, relays, serves) = (place.locators.clone(), place.relays.clone(), place.serves.clone());
        let fields = Fields { network: self.network, order, locators, relays, serves, chain: self.credentials.chain().clone() };
        let record = Record::signed(&fields, self.credentials.key());
        let bytes: Arc<[u8]> = record.to_bytes().into();
        let member = Member::of(&record);
        state.store.keep(record);
        state.own = Signed { order: Some(order), bytes: Some(Arc::clone(&bytes)), place };
        state.owed = false;
        self.offered.send_replace(Some(bytes));
        vec![Change::Taken(member)]
    }

    /// The node's record signed anew, for the endpoint's use `id` while it holds the table, when `place`,
    /// as a record writes it, is not the last one's — or when there is none yet, or a signature is owed
    /// (FR-011, FR-022).
    fn place(&self, id: u64, place: &Place) {
        let written = place.written();
        self.change(|state| {
            if state.used != Some(id) || (state.own.bytes.is_some() && state.own.place == written && !state.owed) {
                return ((), Vec::new(), Vec::new());
            }
            let changes = self.sign(state, written);
            ((), Vec::new(), changes)
        });
    }

    /// The record of `key` and `order` dropped, when it is still the one held, because the policy revoked
    /// its key for `refused` (FR-018).
    fn revoked(&self, key: PublicKey, order: Order, refused: admission::Refused) {
        self.change(|state| {
            if state.kept.get(&key).is_none_or(|kept| kept.order != order) {
                return ((), Vec::new(), Vec::new());
            }
            let held = state.kept.remove(&key).map(|kept| kept.hold).into_iter().collect();
            state.store.remove(&key);
            state.told.clear();
            ((), held, vec![Change::Dropped { key, why: Dropped::Revoked(refused) }])
        });
    }

    /// The record of `unverified`, of the node's own key, judged under `op` (FR-011, research R3): the
    /// same bytes as its own; another record, signed by its key, whose order is not below its own —
    /// then, when `taking`, the node passes that order and signs anew —; or refused.
    fn own(&self, op: Operation, unverified: Unverified, taking: bool) -> Result<Taken, Error> {
        let held = {
            let state = self.state();
            if state.own.bytes.as_deref() == Some(unverified.record().to_bytes()) {
                return Ok(Taken::Same);
            }
            state.own.order
        };
        let key = unverified.record().key();
        let order = unverified.record().order();
        if let Some(held) = held
            && order < held
        {
            return Err(not_newer(op, unverified.record(), held));
        }
        unverified.verified().ok_or(Error::Signature { op, key })?;
        if !taking {
            return Ok(Taken::Kept);
        }
        self.change(|state| {
            state.ordering.pass(order);
            if state.used.is_none() {
                state.owed = true;
                return (Ok(Taken::Passed), Vec::new(), Vec::new());
            }
            let place = state.own.place.clone();
            let changes = self.sign(state, place);
            (Ok(Taken::Passed), Vec::new(), changes)
        })
    }

    /// The candidate of `record`, judged by the policy as a member of the members' protocol, on no path;
    /// its later revocation drops the record, when it is still the one held (research R6, R7).
    fn admitted(self: &Arc<Self>, op: Operation, record: &Record) -> Result<(Hold, Revoked), Error> {
        let key = record.key();
        let candidate = Candidate::new(key, record.chain().clone(), self.network, Purpose::Members, Side::Accepting, Path::Record);
        let revoked: Revoked = Arc::new(Mutex::new(None));
        let (noted, shared, order) = (Arc::clone(&revoked), Arc::downgrade(self), record.order());
        let on: OnVerdict = Box::new(move |verdict| {
            if let Verdict::Revoked(refused) = verdict {
                *noted.lock().unwrap_or_else(PoisonError::into_inner) = Some(refused.clone());
                if let Some(shared) = Weak::upgrade(&shared) {
                    shared.revoked(key, order, refused);
                }
            }
        });
        let (_, hold) = self.policy.admit(&candidate, on).map_err(|refused| Error::Refused { op, key, refused })?;
        Ok((hold, revoked))
    }

    /// The record of `bytes` judged under `op`, in research R5's order: read; for the network; the node's
    /// own key apart; newer than the one the table follows — the order judged, whatever the store holds
    /// —; its chain to the root — the followed record's chain, its signatures known, when the links are
    /// the same —; its signature; the policy; room in the table. `Ok(Err(_))` is a record already
    /// followed, or the node's own.
    fn judged(self: &Arc<Self>, op: Operation, bytes: &[u8], taking: bool) -> Result<Result<Judged, Taken>, Error> {
        let unverified = Unverified::read(bytes).map_err(|why| Error::Malformed { op, why })?;
        let record = unverified.record();
        let key = record.key();
        if record.network() != self.network {
            return Err(Error::Network { op, key, found: record.network(), ours: self.network });
        }
        if key == self.credentials.public_key() {
            return self.own(op, unverified, taking).map(Err);
        }
        let mut unverified = unverified;
        {
            let state = self.state();
            if let Some(kept) = state.kept.get(&key) {
                let held = self.followed(&state, &key);
                if held.as_ref().is_some_and(|held| held.to_bytes() == bytes) {
                    return Ok(Err(Taken::Same));
                }
                if kept.order >= unverified.record().order() {
                    return Err(not_newer(op, unverified.record(), kept.order));
                }
                if let Some(held) = held {
                    unverified = unverified.reusing(held.chain());
                }
            }
        }
        let record = unverified.record();
        let depth = u8::try_from(MAX_CHAIN).unwrap_or(u8::MAX);
        record.chain().validate(&key, &self.network, depth).map_err(|source| Error::Chain { op, key, source })?;
        let record = unverified.verified().ok_or(Error::Signature { op, key })?;
        let (hold, revoked) = self.admitted(op, &record)?;
        Ok(Ok(Judged { record, hold, revoked }))
    }

    /// `judged` put in the table under `op`, as the table allows it now (FR-016, FR-017), and kept in
    /// the store: the record it replaces gives back its hold; a new key at the bound is refused, and told
    /// once.
    fn put(&self, op: Operation, judged: Judged) -> Result<Taken, Error> {
        let Judged { record, hold, revoked } = judged;
        let key = record.key();
        self.change(|state| match state.fits(&record) {
            Err(Unput::NotNewer { held }) => (Err(not_newer(op, &record, held)), vec![hold], Vec::new()),
            Err(Unput::Full) => {
                let bound = state.bound;
                let told = if state.told.insert(key) { vec![Change::Full { key, bound }] } else { Vec::new() };
                (Err(Error::Full { op, key, bound }), vec![hold], told)
            }
            Ok(()) => {
                let member = Member::of(&record);
                let order = record.order();
                state.store.keep(record);
                let replaced = state.kept.insert(key, Kept { order, hold }).map(|kept| kept.hold);
                let mut changes = vec![Change::Taken(member)];
                let refused = revoked.lock().unwrap_or_else(PoisonError::into_inner).take();
                if let Some(refused) = refused {
                    let held = state.kept.remove(&key).map(|kept| kept.hold);
                    state.store.remove(&key);
                    changes.push(Change::Dropped { key, why: Dropped::Revoked(refused) });
                    return (Ok(Taken::Kept), replaced.into_iter().chain(held).collect(), changes);
                }
                (Ok(Taken::Kept), replaced.into_iter().collect(), changes)
            }
        })
    }

    /// The whole table now: every record it follows, by key.
    fn whole(&self, state: &State<S>) -> Change {
        let keys: BTreeSet<PublicKey> = state.kept.keys().copied().chain(state.own.order.map(|_| self.credentials.public_key())).collect();
        Change::Whole {
            members: keys.iter().filter_map(|key| self.followed(state, key)).map(|record| Member::of(&record)).collect(),
            links: state.links.keys().copied().collect(),
        }
    }

    /// The record of `bytes`, which the store held under `key` as the node started, judged again
    /// (FR-021, research R6): one of the node's own key, of its network and signed by it, gives its
    /// order to the ordering, so that the node signs past it, and stays held until it does; any other is
    /// judged as one the replication brings, and followed.
    fn restart(self: &Arc<Self>, key: PublicKey, bytes: &[u8]) -> Result<(), Error> {
        let op = Operation::Start;
        let unverified = Unverified::read(bytes).map_err(|why| Error::Malformed { op, why })?;
        let found = unverified.record().key();
        if found != key {
            return Err(Error::Misplaced { key, found });
        }
        if key != self.credentials.public_key() {
            return match self.judged(op, bytes, true)? {
                Ok(judged) => self.put(op, judged).map(|_| ()),
                Err(_) => Ok(()),
            };
        }
        let network = unverified.record().network();
        if network != self.network {
            return Err(Error::Network { op, key, found: network, ours: self.network });
        }
        let record = unverified.verified().ok_or(Error::Signature { op, key })?;
        self.change(|state| {
            state.ordering.pass(record.order());
            ((), Vec::new(), Vec::new())
        });
        Ok(())
    }

    /// Every record the store holds judged again as the node starts (FR-021): each refused one taken out
    /// of the store, and kept, with why, for the application to read.
    fn start(self: &Arc<Self>) {
        let held: Vec<(PublicKey, Vec<u8>)> = {
            let state = self.state();
            state.store.keys().filter_map(|key| state.store.get(&key).map(|record| (key, record.to_bytes().to_vec()))).collect()
        };
        let mut refused = Vec::new();
        for (key, bytes) in held {
            if let Err(why) = self.restart(key, &bytes) {
                self.change(|state| {
                    state.store.remove(&key);
                    ((), Vec::new(), Vec::new())
                });
                refused.push((key, why));
            }
        }
        self.change(|state| {
            state.refused = refused;
            ((), Vec::new(), Vec::new())
        });
    }
}

/// The node's own record, as it is offered: the bytes last signed, and each new signing.
#[derive(Debug)]
pub struct Own(watch::Receiver<Option<Arc<[u8]>>>);

impl Own {
    /// The record last signed, if any.
    pub fn now(&self) -> Option<Vec<u8>> {
        self.0.borrow().as_deref().map(<[u8]>::to_vec)
    }

    /// The next record the node signs; `None` once the table is gone.
    pub async fn changed(&mut self) -> Option<Vec<u8>> {
        self.0.changed().await.ok()?;
        self.0.borrow_and_update().as_deref().map(<[u8]>::to_vec)
    }
}

/// A subscription to the table (FR-013): the whole table first, then each change; the whole table
/// again, never a gap, when the subscriber fell behind.
pub struct Watch<S: Store = MemoryStore> {
    /// The whole table, before any change.
    first: Option<Change>,
    /// The changes.
    changes: broadcast::Receiver<Change>,
    /// The table, to give it whole again.
    shared: Weak<Shared<S>>,
}

impl<S: Store> fmt::Debug for Watch<S> {
    /// Whether the whole table is still to come.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Watch").field("first", &self.first.is_some()).finish_non_exhaustive()
    }
}

impl<S: Store> Watch<S> {
    /// The next change; `None` once the table is gone.
    pub async fn next(&mut self) -> Option<Change> {
        if let Some(first) = self.first.take() {
            return Some(first);
        }
        match self.changes.recv().await {
            Ok(change) => Some(change),
            Err(broadcast::error::RecvError::Lagged(_)) => {
                let shared = self.shared.upgrade()?;
                let state = shared.state();
                self.changes = shared.changes.subscribe();
                Some(shared.whole(&state))
            }
            Err(broadcast::error::RecvError::Closed) => None,
        }
    }
}

/// The table as one endpoint uses it (FR-022): the one way to sign the node's record. Given back when
/// the endpoint closes, or when it is dropped; once given back, it signs nothing. Its clones are the
/// same use.
pub(crate) struct InUse<S: Store> {
    /// The table.
    members: Members<S>,
    /// The use's number.
    id: u64,
}

impl<S: Store> Clone for InUse<S> {
    /// The same use.
    fn clone(&self) -> InUse<S> {
        InUse { members: self.members.clone(), id: self.id }
    }
}

impl<S: Store> core::ops::Deref for InUse<S> {
    type Target = Members<S>;

    /// The table.
    fn deref(&self) -> &Members<S> {
        &self.members
    }
}

impl<S: Store> InUse<S> {
    /// The node's record signed anew when `place` differs from the one it names — the endpoint's way in,
    /// on every change of its addresses or its home relay (FR-011) —, while the use holds the table.
    pub(crate) fn place(&self, place: &Place) {
        self.members.0.place(self.id, place);
    }

    /// The table given back, when this use still holds it: no clone of it signs any more.
    pub(crate) fn release(&self) {
        self.members.0.change(|state| {
            if state.used == Some(self.id) {
                state.used = None;
            }
            ((), Vec::new(), Vec::new())
        });
    }
}

/// The node's table of its network's members, kept in the store `S`, shared by its handles: a clone is
/// the same table.
pub struct Members<S: Store = MemoryStore>(Arc<Shared<S>>);

impl<S: Store> Clone for Members<S> {
    /// Another handle on the same table.
    fn clone(&self) -> Members<S> {
        Members(Arc::clone(&self.0))
    }
}

impl<S: Store> fmt::Debug for Members<S> {
    /// The network and how many records the table follows.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.0.state();
        let records = state.kept.len() + usize::from(state.own.order.is_some());
        f.debug_struct("Members").field("network", &self.0.network).field("records", &records).finish_non_exhaustive()
    }
}

impl<S: Store> Members<S> {
    /// The table of the network of root `network`, in `store`, for the node proving `credentials`, every
    /// record judged by `policy`, the node's own ordered by `ordering` (FR-021, FR-022). Every record
    /// `store` holds is judged again before it returns — a signature or three for each, up to
    /// [`MAX_MEMBERS`] records: seconds on a small board, so an application on an asynchronous runtime
    /// builds it on a blocking thread —, and each one refused is taken out ([`Members::refused_at_start`]).
    /// It then takes and judges records with no endpoint; it signs nothing until an endpoint bound with
    /// it ([`crate::transport::Endpoint::bind_members`]) gives the node's place.
    pub fn new(network: PublicKey, credentials: Credentials, policy: Arc<dyn Admission>, ordering: Box<dyn Ordering>, store: S) -> Members<S> {
        Members::bounded(network, credentials, policy, ordering, MAX_MEMBERS, store)
    }

    /// [`Members::new`], holding at most `bound` records.
    pub(crate) fn bounded(network: PublicKey, credentials: Credentials, policy: Arc<dyn Admission>, ordering: Box<dyn Ordering>, bound: usize, store: S) -> Members<S> {
        let state = State {
            store,
            bound,
            kept: BTreeMap::new(),
            ordering,
            own: Signed { order: None, bytes: None, place: Place::default() },
            told: BTreeSet::new(),
            links: BTreeMap::new(),
            refused: Vec::new(),
            used: None,
            uses: 0,
            owed: false,
        };
        let (changes, _) = broadcast::channel(CHANGES);
        let (offered, _) = watch::channel(None);
        let shared = Arc::new(Shared { network, credentials, policy, state: Mutex::new(state), changes, offered });
        shared.start();
        Members(shared)
    }

    /// The root key of the table's network.
    pub fn network(&self) -> PublicKey {
        self.0.network
    }

    /// The credentials of the node whose table it is.
    pub(crate) fn credentials(&self) -> &Credentials {
        &self.0.credentials
    }

    /// The policy that judges its records.
    pub(crate) fn policy(&self) -> Arc<dyn Admission> {
        Arc::clone(&self.0.policy)
    }

    /// The table in use by one endpoint (FR-022), or `None` while another uses it.
    pub(crate) fn used(&self) -> Option<InUse<S>> {
        self.0.change(|state| {
            if state.used.is_some() {
                return (None, Vec::new(), Vec::new());
            }
            state.uses += 1;
            state.used = Some(state.uses);
            (Some(InUse { members: self.clone(), id: state.uses }), Vec::new(), Vec::new())
        })
    }

    /// The locators and the home relays the table holds for `key`, none when it holds no record of it
    /// (FR-010).
    pub(crate) fn reach_of(&self, key: &PublicKey) -> (Vec<SocketAddr>, Vec<RelayRef>) {
        let state = self.0.state();
        self.0.followed(&state, key).map(|record| (record.locators().to_vec(), record.relays().to_vec())).unwrap_or_default()
    }

    /// The keys of every member the table holds a record of, the node's own left out, in ascending
    /// order: what an introducer lists (spec 013, FR-021).
    pub(crate) fn keys(&self) -> Vec<PublicKey> {
        let state = self.0.state();
        state.kept.keys().filter(|key| self.0.followed(&state, key).is_some()).copied().collect()
    }

    /// The chain of the record the table holds for `key`, when it holds one: what a relay the member
    /// announces is judged by (spec 013, FR-001).
    pub(crate) fn chain_of(&self, key: &PublicKey) -> Option<Chain> {
        let state = self.0.state();
        self.0.followed(&state, key).map(|record| record.chain().clone())
    }

    /// A connection of the members' protocol opened with `key`, or ended when `open` is false: the
    /// subscription is told.
    pub(crate) fn linked(&self, key: PublicKey, open: bool) {
        self.0.change(|state| {
            let count = state.links.entry(key).or_default();
            let change = if open {
                *count += 1;
                Change::Opened(key)
            } else {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    state.links.remove(&key);
                }
                Change::Ended(key)
            };
            ((), Vec::new(), vec![change])
        });
    }

    /// Takes the record of `bytes` that the replication brought (FR-016, FR-017): judged as the module
    /// says, then kept. A record already held changes nothing; the node's own key's, newer than its own,
    /// makes it sign past it.
    pub fn take(&self, bytes: &[u8]) -> Result<Taken, Error> {
        match self.0.judged(Operation::Take, bytes, true)? {
            Ok(judged) => self.0.put(Operation::Take, judged),
            Err(taken) => Ok(taken),
        }
    }

    /// Whether the record of `bytes` is one the node would keep — newer than the one held, or a record of
    /// its own key newer than its own —, judged as `take` judges and nothing kept: what a replication
    /// asks before it keeps or passes a record on (FR-015). The record already held is not newer.
    pub fn judge(&self, bytes: &[u8]) -> Result<(), Error> {
        match self.0.judged(Operation::Judge, bytes, false)? {
            Ok(judged) => {
                let (fits, bound) = {
                    let state = self.0.state();
                    (state.fits(&judged.record), state.bound)
                };
                drop(judged.hold);
                match fits {
                    Ok(()) => Ok(()),
                    Err(Unput::NotNewer { held }) => Err(not_newer(Operation::Judge, &judged.record, held)),
                    Err(Unput::Full) => Err(Error::Full { op: Operation::Judge, key: judged.record.key(), bound }),
                }
            }
            Err(Taken::Same) => {
                let unverified = Unverified::read(bytes).map_err(|why| Error::Malformed { op: Operation::Judge, why })?;
                Err(not_newer(Operation::Judge, unverified.record(), unverified.record().order()))
            }
            Err(_) => Ok(()),
        }
    }

    /// The node's own record, as it is offered: the last one signed, and each new one (FR-001).
    pub fn own(&self) -> Own {
        Own(self.0.offered.subscribe())
    }

    /// The member whose key is `key`, read from the table alone (FR-009): only a record the table
    /// follows, at the order it judged.
    pub fn get(&self, key: &PublicKey) -> Result<Member, Error> {
        let state = self.0.state();
        self.0.followed(&state, key).map(|record| Member::of(&record)).ok_or(Error::NoKey { key: *key })
    }

    /// The records the judgement at the start refused, each taken out of the store, and why (FR-021).
    pub fn refused_at_start(&self) -> Vec<(PublicKey, Error)> {
        self.0.state().refused.clone()
    }

    /// A subscription to the table: the whole of it first, then each change (FR-013).
    pub fn watch(&self) -> Watch<S> {
        let state = self.0.state();
        let changes = self.0.changes.subscribe();
        Watch { first: Some(self.0.whole(&state)), changes, shared: Arc::downgrade(&self.0) }
    }
}
