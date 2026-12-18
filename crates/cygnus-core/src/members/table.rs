//! # The members' table (spec 007, FR-009, FR-017).
//!
//! Every record a node holds of its network, by key, with an index of addresses and one of /64 subnets,
//! so that a lookup by an address, by an address in a subnet or by a key reads the table alone. At most
//! its bound of records, the node's own counted; a newer record of a key held always replaces the one
//! held, the bound notwithstanding. Two records that match one lookup are both named, never chosen
//! between: a member willing to make about 2⁴⁹ keys could match another's subnet.
//!
//! Pure: no lock, no I/O and no clock, on `core` and `alloc` (constitution, Principle XV).

#![warn(clippy::std_instead_of_core, clippy::std_instead_of_alloc)]

use alloc::collections::{BTreeMap, BTreeSet};
use core::net::Ipv6Addr;

use crate::identity::{Prefix, PublicKey};
use crate::order::Order;
use crate::record::Record;

/// The most records a network's table holds (the table *Limits*).
pub const MAX_MEMBERS: usize = 4096;

/// The bits of an address that name its /64.
const SUBNET_MASK: u128 = !0 << 64;

/// Why a record was not put in the table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Unput {
    /// The table holds a record of the key whose order is not below this one's.
    NotNewer {
        /// The order held.
        held: Order,
    },
    /// The table is at its bound, and the key is not in it.
    Full,
}

/// What a lookup found.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Found<'a> {
    /// The one record that matches.
    One(&'a Record),
    /// Nothing matches.
    None,
    /// Two records match: two of their keys.
    Two(PublicKey, PublicKey),
}

/// The records of one network.
#[derive(Debug)]
pub(crate) struct Table {
    /// The octet the network's addresses begin with.
    prefix: Prefix,
    /// The most records it holds, the node's own among them.
    bound: usize,
    /// The node's own key, once its record is in.
    own: Option<PublicKey>,
    /// The records, by key.
    records: BTreeMap<PublicKey, Record>,
    /// The keys whose address each address is.
    addresses: BTreeMap<Ipv6Addr, BTreeSet<PublicKey>>,
    /// The keys whose /64 each subnet's first address names.
    subnets: BTreeMap<Ipv6Addr, BTreeSet<PublicKey>>,
}

/// `key` put under `at` in `index`.
fn index(index: &mut BTreeMap<Ipv6Addr, BTreeSet<PublicKey>>, at: Ipv6Addr, key: PublicKey) {
    index.entry(at).or_default().insert(key);
}

/// `key` taken from under `at` in `index`, and `at` with it when nothing else is there.
fn unindex(index: &mut BTreeMap<Ipv6Addr, BTreeSet<PublicKey>>, at: Ipv6Addr, key: &PublicKey) {
    if let Some(keys) = index.get_mut(&at) {
        keys.remove(key);
        if keys.is_empty() {
            index.remove(&at);
        }
    }
}

/// What `index` holds under `at`: none, one key, or two of them.
fn keys_at(index: &BTreeMap<Ipv6Addr, BTreeSet<PublicKey>>, at: Ipv6Addr) -> Option<(PublicKey, Option<PublicKey>)> {
    let mut keys = index.get(&at)?.iter().copied();
    Some((keys.next()?, keys.next()))
}

impl Table {
    /// The empty table of a network whose addresses begin with `prefix`, holding at most `bound`
    /// records.
    pub(crate) fn new(prefix: Prefix, bound: usize) -> Table {
        Table { prefix, bound, own: None, records: BTreeMap::new(), addresses: BTreeMap::new(), subnets: BTreeMap::new() }
    }

    /// The address and the subnet's first address of `key`, under the table's prefix.
    fn places(&self, key: &PublicKey) -> (Ipv6Addr, Ipv6Addr) {
        let id = key.id();
        (id.address(self.prefix), id.subnet().network(self.prefix))
    }

    /// The most records it holds.
    pub(crate) fn bound(&self) -> usize {
        self.bound
    }

    /// How many records it holds.
    pub(crate) fn len(&self) -> usize {
        self.records.len()
    }

    /// The record of `key`, when one is held.
    pub(crate) fn get(&self, key: &PublicKey) -> Option<&Record> {
        self.records.get(key)
    }

    /// Every record held, by key.
    pub(crate) fn records(&self) -> impl Iterator<Item = &Record> {
        self.records.values()
    }

    /// Whether `record` would be put: newer than the one held of its key, or of a new key with room
    /// left — one place always kept for the node's own record.
    pub(crate) fn fits(&self, record: &Record) -> Result<(), Unput> {
        let others = self.records.len() - usize::from(self.own.is_some());
        match self.records.get(&record.key()) {
            Some(held) if held.order() >= record.order() => Err(Unput::NotNewer { held: held.order() }),
            Some(_) => Ok(()),
            None if others + 1 >= self.bound => Err(Unput::Full),
            None => Ok(()),
        }
    }

    /// `record` put in under its key and indexed: the record it replaces, if any.
    fn insert(&mut self, record: Record) -> Option<Record> {
        let key = record.key();
        let (address, subnet) = self.places(&key);
        index(&mut self.addresses, address, key);
        index(&mut self.subnets, subnet, key);
        self.records.insert(key, record)
    }

    /// Puts `record` in, as [`Table::fits`] allows: the record it replaces, if any.
    pub(crate) fn put(&mut self, record: Record) -> Result<Option<Record>, Unput> {
        self.fits(&record)?;
        Ok(self.insert(record))
    }

    /// Puts the node's own `record` in, in its own place, whatever the order held: the record it
    /// replaces, if any.
    pub(crate) fn keep(&mut self, record: Record) -> Option<Record> {
        self.own = Some(record.key());
        self.insert(record)
    }

    /// Takes the record of `key` out, when one is held.
    pub(crate) fn remove(&mut self, key: &PublicKey) -> Option<Record> {
        let record = self.records.remove(key)?;
        let (address, subnet) = self.places(key);
        unindex(&mut self.addresses, address, key);
        unindex(&mut self.subnets, subnet, key);
        Some(record)
    }

    /// The record whose key gives back `address`, or, when none does, whose /64 subnet holds it
    /// (FR-009); two that match are both named.
    pub(crate) fn lookup(&self, address: Ipv6Addr) -> Found<'_> {
        let subnet = Ipv6Addr::from(u128::from(address) & SUBNET_MASK);
        let found = keys_at(&self.addresses, address).or_else(|| keys_at(&self.subnets, subnet));
        match found {
            None => Found::None,
            Some((one, Some(other))) => Found::Two(one, other),
            Some((one, None)) => self.records.get(&one).map_or(Found::None, Found::One),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::tests::key;

    /// FR-009: two records whose subnets hold one address are both named, never one chosen — two keys
    /// that share 55 bits are put under one subnet by hand, for no test can mine them.
    #[test]
    fn two_records_in_one_subnet_are_both_named() {
        let mut table = Table::new(Prefix::DEFAULT, MAX_MEMBERS);
        let at = key("node-a").id().subnet().network(Prefix::DEFAULT);
        for name in ["node-a", "node-b"] {
            index(&mut table.subnets, at, key(name));
        }
        let (one, other) = if key("node-a") < key("node-b") { (key("node-a"), key("node-b")) } else { (key("node-b"), key("node-a")) };
        assert!(matches!(table.lookup(at), Found::Two(first, second) if (first, second) == (one, other)));
    }
}
