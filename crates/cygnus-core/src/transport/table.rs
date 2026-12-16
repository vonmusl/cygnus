//! # The public table — found with no server (spec 004, FR-025, FR-026; feature `table`).
//!
//! The endpoint publishes its IP addresses and ports in the Mainline distributed table, under a record
//! its identity key signs, and looks there for a peer dialed with no address. The record holds those
//! addresses and nothing else; a record another key signed, or one older than one already seen, is
//! ignored by the lookup. What it finds is a hint: the handshake still proves the key. The table is
//! entered by its customary nodes, or by those the configuration names.

use iroh::address_lookup::{AddrFilter, AddressLookupBuilder};
use iroh_mainline_address_lookup::DhtAddressLookup;
use n0_mainline::DhtBuilder;

use crate::config::Table;

/// The lookup of `table`, to add to the endpoint: publishing the IP addresses and ports alone, and
/// entering the table by the nodes `table` names, when it names any.
pub(super) fn lookup(table: &Table) -> Result<impl AddressLookupBuilder, String> {
    let mut dht = DhtBuilder::default();
    if !table.bootstrap.is_empty() {
        dht.bootstrap(&table.bootstrap);
    }
    Ok(DhtAddressLookup::builder().dht_builder(dht).addr_filter(AddrFilter::ip_only()))
}

/// A table of three nodes run on loopback, and its nodes' addresses to enter it by — for the tests alone,
/// which run with no route out. The table lives as long as the first value is kept.
#[cfg(test)]
pub(super) async fn loopback_table() -> (n0_mainline::Testnet, Vec<String>) {
    let testnet = n0_mainline::Testnet::new(3).await.expect("a table of three nodes on loopback");
    let bootstrap = testnet.bootstrap.clone();
    (testnet, bootstrap)
}
