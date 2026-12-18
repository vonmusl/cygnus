//! # Where the members' table keeps its records (spec 007, FR-021).
//!
//! The table judges and bounds; a **store** keeps. [`Store`] is all a store must do — keep a record
//! under its key, take one out, give one back, count them and go through their keys —, and
//! [`MemoryStore`], a map in memory, is the store the table keeps by default. An application plugs in
//! its own when it is built (constitution, Principle XVI): a replicated collection the records already
//! live in, such as `cygnus-vpn`'s merkv collection, so that each record is held once; or a store made
//! for a small device. Whatever the store, nothing enters it that `cygnus-core` did not judge, the
//! table never passes its bound, and every record a store holds when the node starts is judged again.
//!
//! Pure: no lock, no I/O and no clock, on `core` and `alloc` (constitution, Principle XV).

#![warn(clippy::std_instead_of_core, clippy::std_instead_of_alloc)]

use alloc::collections::BTreeMap;
use core::ops::Deref;

use crate::identity::PublicKey;
use crate::record::Record;

/// The most records a network's table holds (the table *Limits*).
pub const MAX_MEMBERS: usize = 4096;

/// Where the members' table keeps its records, by the member's key (FR-021). The table calls it with
/// its lock held, so a store answers from what it holds, at once, and never calls the table back.
///
/// A store gives back the records the table put in: the table trusts them, from the node's start to its
/// end, as the ones it judged, checking only that the order is the one it judged. What a store holds
/// before the start is judged again, and what the judgement refuses is taken out.
pub trait Store: Send + 'static {
    /// A record the store gives back: lent, when it keeps records as they are; owned, when it keeps
    /// their bytes and reads them back ([`Record::from_stored`]).
    type Held<'a>: Deref<Target = Record>
    where
        Self: 'a;

    /// The record held under `key`, if any.
    fn get(&self, key: &PublicKey) -> Option<Self::Held<'_>>;

    /// Keeps `record` under its key, in place of the one held there, if any; keeping the record already
    /// held changes nothing.
    fn keep(&mut self, record: Record);

    /// Takes out the record held under `key`, if any.
    fn remove(&mut self, key: &PublicKey);

    /// How many records it holds.
    fn len(&self) -> usize;

    /// Whether it holds none.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The keys it holds a record under.
    fn keys(&self) -> impl Iterator<Item = PublicKey> + '_;
}

/// The table's store by default: the records in a map in memory, by key, lent as they are.
#[derive(Debug, Default)]
pub struct MemoryStore(BTreeMap<PublicKey, Record>);

impl MemoryStore {
    /// The empty store.
    pub fn new() -> MemoryStore {
        MemoryStore(BTreeMap::new())
    }
}

impl Store for MemoryStore {
    type Held<'a> = &'a Record;

    /// The record of `key`, lent.
    fn get(&self, key: &PublicKey) -> Option<&Record> {
        self.0.get(key)
    }

    /// `record` put in under its key.
    fn keep(&mut self, record: Record) {
        self.0.insert(record.key(), record);
    }

    /// The record of `key` taken out.
    fn remove(&mut self, key: &PublicKey) {
        self.0.remove(key);
    }

    /// How many records the map holds.
    fn len(&self) -> usize {
        self.0.len()
    }

    /// The map's keys, in order.
    fn keys(&self) -> impl Iterator<Item = PublicKey> + '_ {
        self.0.keys().copied()
    }
}
