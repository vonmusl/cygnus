//! # The members' table, kept (spec 007, FR-001, FR-009 to FR-018, FR-020).
//!
//! Every member of a network signs a **record** about itself ([`crate::record`]); a **replication** the
//! application plugs in carries the records between members; this module keeps the node's **table** of
//! them, from which a lookup by address, by subnet or by key is a read with no message sent.
//!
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
//!   the application gave, again only when its locators change; offered through [`Members::own`]. When
//!   the replication brings back a record of the node's own key, newer than its own and signed by its
//!   key — a node that lost its epoch —, the node passes that order and signs anew at once.
//! - **Bounded** (FR-012, FR-017): a record over 64 KiB is refused before it is read; at most 4 096
//!   records, a new key refused above that and the application told once per key.
//!
//! The table's state is one lock, changed through one function (hard rule 7). The policy is never
//! called with it held, and a policy's holds are dropped after it is released, so that the policy's lock
//! and the table's are always taken in that order (research R7).

pub(crate) mod table;
#[cfg(test)]
pub(crate) mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use tokio::sync::{broadcast, watch};

use crate::admission::{self, Admission, Candidate, Hold, OnVerdict, Path, Purpose, Side, Verdict};
use crate::chain::{self, MAX_CHAIN};
use crate::identity::{NodeId, Prefix, PublicKey};
use crate::order::{Order, Ordering};
use crate::record::{self, Fields, Record, Unverified};
use crate::tls::Credentials;
use table::{Found, Table, Unput};

pub use record::{Malformed, MAX_LOCATORS, MAX_RECORD};
pub use table::MAX_MEMBERS;

/// The version of the members' protocol cygnus speaks.
pub const MEMBERS_VERSION: u16 = 1;

/// The changes a subscriber may fall behind by before it is given the whole table again.
const CHANGES: usize = 256;

/// What a record was handed to the table for, as an error names it; a lookup's and an offer's errors
/// name theirs in their own words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    /// Taking a record the replication brought.
    Take,
    /// Judging a record for the replication.
    Judge,
}

impl fmt::Display for Operation {
    /// The operation, in words.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Operation::Take => "take",
            Operation::Judge => "judge",
        })
    }
}

/// Every failure of the table (FR-014): the operation — take, judge, look up, offer —, the key or the
/// address, the cause, the bound.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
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
        key: NodeId,
        /// The network it names.
        found: NodeId,
        /// The node's.
        ours: NodeId,
    },
    /// A record not newer than the one held.
    #[error("{op}: the record of node {key} is of order {found}, not newer than the {held} held")]
    NotNewer {
        /// The operation.
        op: Operation,
        /// The member.
        key: NodeId,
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
        key: NodeId,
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
        key: NodeId,
    },
    /// A member the admission policy refuses.
    #[error("{op}: node {key} is refused: {refused}")]
    Refused {
        /// The operation.
        op: Operation,
        /// The member.
        key: NodeId,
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
        key: NodeId,
        /// The bound.
        bound: usize,
    },
    /// No record holds the address.
    #[error("look up: no record holds the address {address}")]
    NoAddress {
        /// The address sought.
        address: Ipv6Addr,
    },
    /// No record of the key.
    #[error("look up: no record of node {key}")]
    NoKey {
        /// The key sought.
        key: NodeId,
    },
    /// Two records match the address.
    #[error("look up: two records match the address {address}: nodes {one} and {other}")]
    Ambiguous {
        /// The address sought.
        address: Ipv6Addr,
        /// One key.
        one: NodeId,
        /// Another.
        other: NodeId,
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
    /// Its address.
    address: Ipv6Addr,
    /// Its /64 subnet's first address.
    subnet: Ipv6Addr,
    /// Where it is reached.
    locators: Vec<SocketAddr>,
    /// Its record's order.
    order: Order,
}

impl Member {
    /// The member of `record`, its addresses under `prefix`.
    fn of(record: &Record, prefix: Prefix) -> Member {
        let id = record.key().id();
        Member { key: record.key(), address: id.address(prefix), subnet: id.subnet().network(prefix), locators: record.locators().to_vec(), order: record.order() }
    }

    /// Its key.
    pub fn key(&self) -> PublicKey {
        self.key
    }

    /// Its address under the network's prefix.
    pub fn address(&self) -> Ipv6Addr {
        self.address
    }

    /// The first address of its /64 subnet under the network's prefix.
    pub fn subnet(&self) -> Ipv6Addr {
        self.subnet
    }

    /// Where its record says it is reached.
    pub fn locators(&self) -> &[SocketAddr] {
        &self.locators
    }

    /// Its record's order.
    pub fn order(&self) -> Order {
        self.order
    }
}

/// What taking a record did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Taken {
    /// It is in the table now.
    Kept,
    /// It is the record already held: nothing changed.
    Same,
    /// It is a record of the node's own key, newer than its own: the node signed past it.
    Passed,
}

/// Why a record left the table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Dropped {
    /// The policy no longer admits its key: a revocation, a link revoked, a rule taken away.
    Revoked(admission::Refused),
}

/// What changed in the table, as the subscription tells it (FR-013, FR-017, FR-018).
#[derive(Clone, Debug, PartialEq, Eq)]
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

/// The node's own record, as it was last signed.
struct Signed {
    /// The order it was signed under, `None` before the first.
    order: Option<Order>,
    /// Its bytes.
    bytes: Option<Arc<[u8]>>,
    /// The locators it names, as written.
    locators: Vec<SocketAddr>,
}

/// The table's state, behind one lock.
struct State {
    /// The records.
    table: Table,
    /// The policy's hold of each record but the node's own.
    kept: BTreeMap<PublicKey, Kept>,
    /// What gives the node's records their order.
    ordering: Box<dyn Ordering>,
    /// The node's own record.
    own: Signed,
    /// The keys told refused at the bound, while the table stays full.
    told: BTreeSet<PublicKey>,
    /// The open connections of the members' protocol, by peer.
    links: BTreeMap<PublicKey, usize>,
}

/// What the table's handles share.
struct Shared {
    /// The network's root key.
    network: PublicKey,
    /// The node's credentials: its key signs its record, its chain goes in it.
    credentials: Credentials,
    /// The node's admission policy, which judges every record.
    policy: Arc<dyn Admission>,
    /// The octet the network's addresses begin with.
    prefix: Prefix,
    /// The state.
    state: Mutex<State>,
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
    Error::NotNewer { op, key: record.key().id(), held, found: record.order() }
}

impl Shared {
    /// The state, locked.
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Changes the state with `change`, then drops the holds it gave back and publishes the changes it
    /// made, after the lock is released — the one way the state changes (hard rule 7).
    fn change<T>(&self, change: impl FnOnce(&mut State) -> (T, Vec<Hold>, Vec<Change>)) -> T {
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

    /// Signs the node's record with `locators` under the next order `state`'s ordering gives, puts it in
    /// the table as the node's own, and offers it: the changes to publish.
    fn sign(&self, state: &mut State, locators: Vec<SocketAddr>) -> Vec<Change> {
        let Some(order) = state.ordering.next() else {
            return vec![Change::Unsigned(Error::Exhausted { last: state.own.order.unwrap_or_default() })];
        };
        let fields = Fields { network: self.network, order, locators, chain: self.credentials.chain().clone() };
        let record = Record::signed(&fields, self.credentials.key());
        let bytes: Arc<[u8]> = record.to_bytes().into();
        let member = Member::of(&record, self.prefix);
        state.table.keep(record);
        state.own = Signed { order: Some(order), bytes: Some(Arc::clone(&bytes)), locators: fields.locators };
        self.offered.send_replace(Some(bytes));
        vec![Change::Taken(member)]
    }

    /// The node's record signed anew when `locators`, as a record writes them, are not those of the last
    /// one — or when there is none yet (FR-011).
    fn locate(&self, locators: &[SocketAddr]) {
        let written = record::written(locators);
        self.change(|state| {
            if state.own.bytes.is_some() && state.own.locators == written {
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
            state.table.remove(&key);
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
        let key = unverified.record().key().id();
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
            let locators = state.own.locators.clone();
            let changes = self.sign(state, locators);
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
        let (_, hold) = self.policy.admit(&candidate, on).map_err(|refused| Error::Refused { op, key: key.id(), refused })?;
        Ok((hold, revoked))
    }

    /// The record of `bytes` judged under `op`, in research R5's order: read; for the network; the node's
    /// own key apart; newer than the one held; its chain to the root — the held record's chain, its
    /// signatures known, when the links are the same —; its signature; the policy; room in the table.
    /// `Ok(Err(_))` is a record already held, or the node's own.
    fn judged(self: &Arc<Self>, op: Operation, bytes: &[u8], taking: bool) -> Result<Result<Judged, Taken>, Error> {
        let unverified = Unverified::read(bytes).map_err(|why| Error::Malformed { op, why })?;
        let record = unverified.record();
        let key = record.key();
        if record.network() != self.network {
            return Err(Error::Network { op, key: key.id(), found: record.network().id(), ours: self.network.id() });
        }
        if key == self.credentials.public_key() {
            return self.own(op, unverified, taking).map(Err);
        }
        let mut unverified = unverified;
        if let Some(held) = self.state().table.get(&key) {
            if held.to_bytes() == bytes {
                return Ok(Err(Taken::Same));
            }
            if held.order() >= unverified.record().order() {
                return Err(not_newer(op, unverified.record(), held.order()));
            }
            unverified = unverified.reusing(held.chain());
        }
        let record = unverified.record();
        let depth = u8::try_from(MAX_CHAIN).unwrap_or(u8::MAX);
        record.chain().validate(&key, &self.network, depth).map_err(|source| Error::Chain { op, key: key.id(), source })?;
        let record = unverified.verified().ok_or(Error::Signature { op, key: key.id() })?;
        let (hold, revoked) = self.admitted(op, &record)?;
        Ok(Ok(Judged { record, hold, revoked }))
    }

    /// `judged` put in the table, as the table allows it now (FR-016, FR-017): the record it replaces
    /// gives back its hold; a new key at the bound is refused, and told once.
    fn put(&self, judged: Judged) -> Result<Taken, Error> {
        let Judged { record, hold, revoked } = judged;
        let key = record.key();
        self.change(|state| match state.table.fits(&record) {
            Err(Unput::NotNewer { held }) => (Err(not_newer(Operation::Take, &record, held)), vec![hold], Vec::new()),
            Err(Unput::Full) => {
                let bound = state.table.bound();
                let told = if state.told.insert(key) { vec![Change::Full { key, bound }] } else { Vec::new() };
                (Err(Error::Full { op: Operation::Take, key: key.id(), bound }), vec![hold], told)
            }
            Ok(()) => {
                let member = Member::of(&record, self.prefix);
                let order = record.order();
                let _ = state.table.put(record);
                let replaced = state.kept.insert(key, Kept { order, hold }).map(|kept| kept.hold);
                let mut changes = vec![Change::Taken(member)];
                let refused = revoked.lock().unwrap_or_else(PoisonError::into_inner).take();
                if let Some(refused) = refused {
                    let held = state.kept.remove(&key).map(|kept| kept.hold);
                    state.table.remove(&key);
                    changes.push(Change::Dropped { key, why: Dropped::Revoked(refused) });
                    return (Ok(Taken::Kept), replaced.into_iter().chain(held).collect(), changes);
                }
                (Ok(Taken::Kept), replaced.into_iter().collect(), changes)
            }
        })
    }

    /// The whole table now.
    fn whole(&self, state: &State) -> Change {
        Change::Whole {
            members: state.table.records().map(|record| Member::of(record, self.prefix)).collect(),
            links: state.links.keys().copied().collect(),
        }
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
pub struct Watch {
    /// The whole table, before any change.
    first: Option<Change>,
    /// The changes.
    changes: broadcast::Receiver<Change>,
    /// The table, to give it whole again.
    shared: Weak<Shared>,
}

impl fmt::Debug for Watch {
    /// Whether the whole table is still to come.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Watch").field("first", &self.first.is_some()).finish_non_exhaustive()
    }
}

impl Watch {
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

/// The node's table of its network's members, shared by its handles: a clone is the same table.
#[derive(Clone)]
pub struct Members(Arc<Shared>);

impl fmt::Debug for Members {
    /// The network and how many records.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Members").field("network", &self.0.network.id()).field("records", &self.0.state().table.len()).finish_non_exhaustive()
    }
}

impl Members {
    /// The table of the network of root `network`, its addresses under `prefix`, holding at most `bound`
    /// records — [`MAX_MEMBERS`] on an endpoint —, the node proving `credentials`, every record judged by
    /// `policy`, the node's own ordered by `ordering`. Nothing is signed until the endpoint gives its
    /// locators.
    pub(crate) fn new(network: PublicKey, credentials: Credentials, policy: Arc<dyn Admission>, prefix: Prefix, ordering: Box<dyn Ordering>, bound: usize) -> Members {
        let state = State {
            table: Table::new(prefix, bound),
            kept: BTreeMap::new(),
            ordering,
            own: Signed { order: None, bytes: None, locators: Vec::new() },
            told: BTreeSet::new(),
            links: BTreeMap::new(),
        };
        let (changes, _) = broadcast::channel(CHANGES);
        let (offered, _) = watch::channel(None);
        Members(Arc::new(Shared { network, credentials, policy, prefix, state: Mutex::new(state), changes, offered }))
    }

    /// The node's record signed anew when `locators` differ from those it names — the endpoint's way in,
    /// on every change of its addresses (FR-011).
    pub(crate) fn locate(&self, locators: &[SocketAddr]) {
        self.0.locate(locators);
    }

    /// The locators the table holds for `key`, none when it holds no record of it (FR-010).
    pub(crate) fn locators_of(&self, key: &PublicKey) -> Vec<SocketAddr> {
        self.0.state().table.get(key).map(|record| record.locators().to_vec()).unwrap_or_default()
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
            Ok(judged) => self.0.put(judged),
            Err(taken) => Ok(taken),
        }
    }

    /// Whether the record of `bytes` is one the node would keep — newer than the one held, or a record of
    /// its own key newer than its own —, judged as `take` judges and nothing kept: what a replication
    /// asks before it keeps or passes a record on (FR-015). The record already held is not newer.
    pub fn judge(&self, bytes: &[u8]) -> Result<(), Error> {
        match self.0.judged(Operation::Judge, bytes, false)? {
            Ok(judged) => {
                let fits = self.0.state().table.fits(&judged.record);
                drop(judged.hold);
                match fits {
                    Ok(()) => Ok(()),
                    Err(Unput::NotNewer { held }) => Err(not_newer(Operation::Judge, &judged.record, held)),
                    Err(Unput::Full) => Err(Error::Full { op: Operation::Judge, key: judged.record.key().id(), bound: self.0.state().table.bound() }),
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

    /// The member whose key gives back `address`, or whose /64 subnet holds it, read from the table
    /// alone (FR-009).
    pub fn lookup(&self, address: Ipv6Addr) -> Result<Member, Error> {
        let state = self.0.state();
        match state.table.lookup(address) {
            Found::One(record) => Ok(Member::of(record, self.0.prefix)),
            Found::None => Err(Error::NoAddress { address }),
            Found::Two(one, other) => Err(Error::Ambiguous { address, one: one.id(), other: other.id() }),
        }
    }

    /// The member whose key is `key`, read from the table alone (FR-009).
    pub fn get(&self, key: &PublicKey) -> Result<Member, Error> {
        let state = self.0.state();
        state.table.get(key).map(|record| Member::of(record, self.0.prefix)).ok_or(Error::NoKey { key: key.id() })
    }

    /// A subscription to the table: the whole of it first, then each change (FR-013).
    pub fn watch(&self) -> Watch {
        let state = self.0.state();
        let changes = self.0.changes.subscribe();
        Watch { first: Some(self.0.whole(&state)), changes, shared: Arc::downgrade(&self.0) }
    }
}
