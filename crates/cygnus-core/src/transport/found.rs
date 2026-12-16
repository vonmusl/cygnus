//! # The lookup among nodes as one of the transport's lookups (spec 007, FR-007, FR-010; feature
//! `lookup`).
//!
//! The transport tells each of its lookups the node's own addresses whenever they change, and asks
//! them all, at once, where a key it dials with no address is. This one hands the node's IP addresses
//! and ports to the lookup's node, which signs a new record of them; and answers a key with the
//! locators of the record the lookup among nodes finds for it — one kept within its lifetime, or one a
//! lookup brings back within the deadline. What it finds is a hint: the handshake still proves the key.

use futures_util::StreamExt;
use iroh::address_lookup::{AddressLookup, EndpointData, EndpointInfo, Error, Item};
use iroh::EndpointId;

use crate::identity::PublicKey;
use crate::lookup::{Handle, Record, Sought};

/// The name the transport knows this lookup by.
const PROVENANCE: &str = "cygnus-lookup";

/// The boxed stream the transport's lookups answer with: the transport's own, by its shape.
type BoxStream<T> = std::pin::Pin<Box<dyn futures_util::Stream<Item = T> + Send + 'static>>;

/// The lookup among nodes, as the transport asks it.
pub(super) struct Found(Handle);

impl std::fmt::Debug for Found {
    /// Its name.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Found(cygnus-lookup)")
    }
}

impl Found {
    /// The lookup of the node `handle` speaks to.
    pub(super) fn new(handle: Handle) -> Found {
        Found(handle)
    }
}

/// What the transport takes of `record`, the node `id`'s: its IP addresses and ports, and when they
/// were signed.
fn item(id: EndpointId, record: &Record) -> Item {
    Item::new(EndpointInfo::new(id).with_ip_addrs(record.locators.clone()), PROVENANCE, Some(record.time))
}

impl AddressLookup for Found {
    /// The node's addresses changed: its IP addresses and ports go to the lookup's node, which signs a
    /// new record of them.
    fn publish(&self, data: &EndpointData) {
        self.0.locators(data.ip_addrs().copied().collect());
    }

    /// The locators of the node `id`, as the lookup among nodes finds them: none when it finds none, or
    /// finds only a link's peer, which the transport already reaches.
    fn resolve(&self, id: EndpointId) -> Option<BoxStream<Result<Item, Error>>> {
        let key = PublicKey::from_bytes(*id.as_bytes());
        if key.refusal().is_some() {
            return None;
        }
        let handle = self.0.clone();
        let found = futures_util::stream::once(async move { handle.find(Sought::Key(key)).await }).filter_map(move |found| async move {
            match found {
                Ok(found) => found.record.filter(|record| !record.locators.is_empty()).map(|record| Ok(item(id, &record))),
                Err(_) => None,
            }
        });
        Some(Box::pin(found))
    }
}
