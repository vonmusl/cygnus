//! # The lookup among linked nodes (spec 007; feature `lookup`).
//!
//! An address names a node but does not hold its whole key: the rest, and where the node is reached
//! now, come from a lookup among the nodes, as Yggdrasil does it ([LIT-YGGDRASIL]). Each node keeps a
//! few **links** — admitted connections under the protocol `cygnus-lookup/1` — to the peers its
//! configuration names and to the admitted peers that link to it. Over them the nodes build a **tree**
//! rooted at the lowest key ([`tree`]); each tree link carries a **filter** of the subnets reachable
//! through it ([`filter`]). A **lookup** by address, subnet or key follows only the links whose filter
//! holds what it seeks; the node sought answers with its **record**, the locators its key signs, back
//! along the links the lookup came by ([`wire`]). The node that asked takes the record only when its key
//! matches what was sought, keeps it, and hands its locators to the transport's dial.
//!
//! The design is ironwood's lookup ([LIT-IRONWOOD]), reimplemented; its traffic routing is left out:
//! links carry lookups and nothing else, and traffic always goes on a connection between its two ends
//! (constitution, Principle I).
//!
//! The node runs on a task of its own ([`node`]); the endpoint speaks to it through a [`Handle`], and the
//! application reads its state through a [`Watch`].

mod filter;
mod node;
mod tree;
mod wire;
#[cfg(test)]
mod tests;

use std::net::SocketAddr;
use std::time::Duration;

use tokio::sync::{mpsc, oneshot, watch};

use crate::identity::{NodeId, PublicKey};
use crate::random::SharedRandom;
use crate::tls::Credentials;
use crate::transport::Connection;

pub(crate) use wire::{Record, Sought};
// The longest deadline a configuration may give a lookup is how long a node holds one it passed on;
// the lookup's intervals and lifetimes are the configuration's, fixed.
pub(crate) use crate::config::{LookupTiming as Timing, LONGEST_DEADLINE};

/// The lookups a node holds at once: its own and those it passes on.
pub(crate) const HELD: usize = 4096;

/// The records a node keeps of the nodes it found.
const KEPT: usize = 4096;

/// The messages waiting to be sent on a link; more are dropped.
const QUEUE: usize = 256;

/// The messages a link may send each second, and the most it may send at once.
const RATE: u32 = 64;

/// The shortest time a lookup of a subnet waits, after its first answer, for another key's.
const SETTLE: Duration = Duration::from_millis(20);

/// The commands waiting for the node.
const COMMANDS: usize = 1024;

/// Why a message on a link was refused (FR-012).
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Garbled {
    /// It ends before it is whole.
    #[error("it ends early")]
    Cut,
    /// It runs on past its end, or past 4 KiB.
    #[error("it runs on past its end")]
    Long,
    /// Its kind is not one `cygnus-lookup/1` knows.
    #[error("its kind {byte:#04x} is not one cygnus-lookup/1 knows")]
    Kind {
        /// The kind byte.
        byte: u8,
    },
    /// A value is out of its range.
    #[error("its {field} is out of range")]
    Range {
        /// What the value is.
        field: &'static str,
    },
    /// A key in it is one cygnus refuses.
    #[error("a key in it is one cygnus refuses")]
    Key,
}

/// What went wrong with a lookup (FR-014).
#[derive(Clone, Debug, thiserror::Error)]
pub enum Error {
    /// The address is not a node's, nor one in a subnet, under the endpoint's prefix.
    #[error("looking up {address} failed: it is not a cygnus address under the endpoint's prefix: {reason}")]
    NotCygnusAddress {
        /// The address.
        address: std::net::Ipv6Addr,
        /// Why.
        reason: String,
    },
    /// The lookup is off, and no peer the node knows holds the address.
    #[error("looking up {address} failed: the lookup among nodes is off, and no peer the node knows holds it")]
    Disabled {
        /// The address.
        address: std::net::Ipv6Addr,
    },
    /// The node has no link to ask, and knows no node that holds the address.
    #[error("looking up {address} failed: the node has no link to ask, and knows no node that holds it")]
    NoLink {
        /// The address.
        address: std::net::Ipv6Addr,
    },
    /// No node answered within the deadline.
    #[error("looking up {address} failed: no node answered within {deadline:?}")]
    NotFound {
        /// The address.
        address: std::net::Ipv6Addr,
        /// The deadline.
        deadline: Duration,
    },
    /// Two keys answered for the subnet; neither is taken.
    #[error("looking up {address} failed: two keys answered for its subnet, nodes {first} and {second}; neither is taken")]
    Ambiguous {
        /// The address.
        address: std::net::Ipv6Addr,
        /// One key's node.
        first: NodeId,
        /// The other's.
        second: NodeId,
    },
    /// As many lookups as the node holds are under way.
    #[error("looking up {address} failed: {limit} lookups are under way already")]
    Full {
        /// The address.
        address: std::net::Ipv6Addr,
        /// The limit.
        limit: usize,
    },
    /// The randomness interface gave no identifier for the lookup.
    #[error("looking up {address} failed: drawing its identifier failed: {reason}")]
    Random {
        /// The address.
        address: std::net::Ipv6Addr,
        /// The generator's words.
        reason: String,
    },
    /// The endpoint is closed.
    #[error("looking up {address} failed: the endpoint is closed")]
    Closed {
        /// The address.
        address: std::net::Ipv6Addr,
    },
}

/// Why a lookup asked of the node failed; the endpoint names the address ([`Error`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    /// No link to ask.
    NoLink,
    /// No answer within the deadline.
    NotFound,
    /// Two keys answered a subnet's lookup.
    Ambiguous(PublicKey, PublicKey),
    /// As many lookups as are held are under way.
    Full,
    /// No identifier could be drawn: the generator's words.
    Random(String),
    /// The node is gone.
    Closed,
}

/// What a lookup found: the node's key, and its record when the answer carried one — a link's peer
/// is known by its key alone, the transport knowing where it is.
#[derive(Clone, Debug)]
pub(crate) struct Found {
    /// The node's key.
    pub(crate) key: PublicKey,
    /// Its record.
    pub(crate) record: Option<Record>,
}

/// One link, as the application sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkInfo {
    /// The peer's key.
    pub key: PublicKey,
    /// Whether this end dialed it.
    pub dialed: bool,
    /// Whether it is on the tree: the parent or a child.
    pub on_tree: bool,
}

/// The lookup's state (FR-013).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    /// The root: the node's own key while it is the root.
    pub root: PublicKey,
    /// The parent; none at the root.
    pub parent: Option<PublicKey>,
    /// The hops from the root.
    pub distance: u8,
    /// The links, by key.
    pub links: Vec<LinkInfo>,
    /// The configured peers with no link, and why the last dial failed.
    pub unlinked: Vec<(PublicKey, String)>,
}

/// A subscription to the lookup's state: the whole picture now, then each change.
#[derive(Clone)]
pub struct Watch(watch::Receiver<State>);

impl Watch {
    /// The state now.
    pub fn now(&self) -> State {
        self.0.borrow().clone()
    }

    /// The state once it has changed since it was last read; `None` once the node is gone.
    pub async fn changed(&mut self) -> Option<State> {
        self.0.changed().await.ok()?;
        Some(self.0.borrow_and_update().clone())
    }
}

/// What the endpoint tells the node.
pub(crate) enum Command {
    /// A link opened; whether this end dialed it.
    Linked {
        /// The connection.
        connection: Connection,
        /// Whether this end dialed it.
        dialed: bool,
    },
    /// Find the node `sought`, answering on `reply`.
    Find {
        /// What is sought.
        sought: Sought,
        /// Where the answer goes.
        reply: oneshot::Sender<Result<Found, Failure>>,
    },
    /// A configured peer could not be linked, and why; `None`: it is linked again.
    Unlinked {
        /// The peer.
        key: PublicKey,
        /// Why, while it is not linked.
        reason: Option<String>,
    },
}

/// What the endpoint holds of its node: where its commands go, where its locators go, its state.
#[derive(Clone)]
pub(crate) struct Handle {
    /// The node's commands.
    commands: mpsc::Sender<Command>,
    /// The node's locators, as the transport last heard them.
    locators: watch::Sender<Vec<SocketAddr>>,
    /// The node's state.
    state: watch::Receiver<State>,
}

/// What a node is made of: who it is, what it draws from, its timing, its cap of links and its
/// deadline.
pub(crate) struct Setup {
    /// The node's credentials, which sign its record and its announcement as a root.
    pub(crate) credentials: Credentials,
    /// The generator of lookups' identifiers.
    pub(crate) random: SharedRandom,
    /// The intervals and lifetimes.
    pub(crate) timing: Timing,
    /// The cap of links.
    pub(crate) links: usize,
    /// The deadline of the node's own lookups.
    pub(crate) deadline: Duration,
    /// The time a link has to open its stream.
    pub(crate) opening: Duration,
}

/// Starts the node `setup` describes, on a task of its own on the current runtime, and gives its
/// handle; the node stops when every handle is gone.
pub(crate) fn spawn(setup: Setup) -> Handle {
    let (commands, received) = mpsc::channel(COMMANDS);
    let (locators, heard) = watch::channel(Vec::new());
    let (state, watched) = watch::channel(node::first_state(&setup.credentials));
    tokio::spawn(node::run(setup, received, heard, state));
    Handle { commands, locators, state: watched }
}

impl Handle {
    /// Hands the node a link that opened.
    pub(crate) async fn linked(&self, connection: Connection, dialed: bool) {
        let _ = self.commands.send(Command::Linked { connection, dialed }).await;
    }

    /// Tells the node why a configured peer is not linked, or that it is again.
    pub(crate) async fn unlinked(&self, key: PublicKey, reason: Option<String>) {
        let _ = self.commands.send(Command::Unlinked { key, reason }).await;
    }

    /// Tells the node its locators, as the transport now knows them.
    pub(crate) fn locators(&self, locators: Vec<SocketAddr>) {
        self.locators.send_replace(locators);
    }

    /// Finds the node `sought`: the node itself, a link's peer, a record kept, or a lookup among the
    /// nodes within the deadline (FR-006 to FR-009).
    pub(crate) async fn find(&self, sought: Sought) -> Result<Found, Failure> {
        let (reply, answer) = oneshot::channel();
        self.commands.send(Command::Find { sought, reply }).await.map_err(|_| Failure::Closed)?;
        answer.await.unwrap_or(Err(Failure::Closed))
    }

    /// A subscription to the node's state.
    pub(crate) fn watch(&self) -> Watch {
        Watch(self.state.clone())
    }
}
