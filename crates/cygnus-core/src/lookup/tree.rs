//! # The tree over a node's links (spec 007, FR-003, FR-004).
//!
//! The root is the lowest key as a 256-bit number — the one with the most leading zero bits, as
//! Yggdrasil's ([LIT-YGGDRASIL]). The root signs its key and a sequence that grows with each
//! announcement; every other node takes as parent the link that offers the lowest root, and for it the
//! shortest path, and passes the root's announcement on with its own key appended to the path.
//!
//! What is refused (FR-004): an announcement whose signature does not verify, that is older than the
//! newest seen for its root, whose path names a key twice or names the root, does not end at the
//! link's peer — so no one claims to be nearer the root than its path says at its last hop —, or is
//! longer than 32 keys. A path through the node itself is kept — it is how the node learns its
//! children — but never makes a parent. A link's announcement counts while it was heard within the
//! root's lifetime, and a root while its newest sequence was heard within it; then the tree settles on
//! the next lowest root still heard, or on the node itself.
//!
//! The parent stays while it still offers the root, unless another link's path is at least two hops
//! shorter, so that paths of the same length do not take turns.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use super::wire::{Announcement, HOPS};
use crate::identity::PublicKey;

/// The most roots whose newest sequence is remembered; past it the one heard longest ago goes.
const ROOTS: usize = 256;

/// The hops a path must be shorter by to take the parent's place.
const MARGIN: usize = 2;

/// Why an announcement was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    /// Its signature does not verify under its root.
    Signature,
    /// It is older than the newest seen for its root.
    Older,
    /// Its path names a key twice, or names the root.
    Repeated,
    /// Its path does not end at the link's peer.
    NotFromPeer,
    /// Its path is longer than the hop limit.
    TooLong,
}

/// An announcement heard over a link, and when.
struct Heard {
    /// The announcement.
    announcement: Announcement,
    /// When it was heard.
    at: Instant,
}

/// The newest sequence of a root, its signature, and when it was first heard.
struct Newest {
    /// The sequence.
    sequence: u64,
    /// The root's signature of it, already verified.
    signature: [u8; 64],
    /// When it was first heard.
    at: Instant,
}

/// The tree as a node sees it: what each link announced, the newest sequence of each root, the
/// parent, and the node's own announcement.
pub(crate) struct Tree {
    /// The node's key.
    me: PublicKey,
    /// How long a link's announcement, and a root's sequence, count.
    lifetime: Duration,
    /// The announcement heard over each link, by its peer.
    heard: HashMap<PublicKey, Heard>,
    /// The newest sequence of each root.
    newest: HashMap<PublicKey, Newest>,
    /// The parent, none at the root.
    parent: Option<PublicKey>,
    /// The node's own announcement, as it sends it.
    own: Announcement,
}

/// Whether `path` names a key twice, or names `root`.
fn repeats(root: &PublicKey, path: &[PublicKey]) -> bool {
    path.iter().enumerate().any(|(at, key)| key == root || path[..at].contains(key))
}

impl Tree {
    /// The tree of a node `me` that knows no link yet: its own root, announced as `own`.
    pub(crate) fn new(me: PublicKey, lifetime: Duration, own: Announcement) -> Tree {
        Tree { me, lifetime, heard: HashMap::new(), newest: HashMap::new(), parent: None, own }
    }

    /// The node's own announcement.
    pub(crate) fn own(&self) -> &Announcement {
        &self.own
    }

    /// The parent, none at the root.
    pub(crate) fn parent(&self) -> Option<PublicKey> {
        self.parent
    }

    /// Whether the node is the root.
    pub(crate) fn is_root(&self) -> bool {
        self.own.root == self.me
    }

    /// Whether `announcement`, over the link to `peer`, is refused, and why (FR-004).
    fn check(&self, peer: &PublicKey, announcement: &Announcement) -> Result<(), Refused> {
        if announcement.path.len() > HOPS {
            return Err(Refused::TooLong);
        }
        if announcement.path.last().unwrap_or(&announcement.root) != peer {
            return Err(Refused::NotFromPeer);
        }
        if repeats(&announcement.root, &announcement.path) {
            return Err(Refused::Repeated);
        }
        match self.newest.get(&announcement.root) {
            Some(newest) if announcement.sequence < newest.sequence => Err(Refused::Older),
            Some(newest) if announcement.sequence == newest.sequence && announcement.signature == newest.signature => Ok(()),
            _ if announcement.verifies() => Ok(()),
            _ => Err(Refused::Signature),
        }
    }

    /// The root heard longest ago that no link announces now, when more than `ROOTS` are remembered.
    fn oldest_unused(&self) -> Option<PublicKey> {
        if self.newest.len() <= ROOTS {
            return None;
        }
        let used = |root: &PublicKey| *root == self.own.root || self.heard.values().any(|heard| heard.announcement.root == *root);
        self.newest.iter().filter(|(root, _)| !used(root)).min_by_key(|(_, newest)| newest.at).map(|(root, _)| *root)
    }

    /// Takes in `announcement`, over the link to `peer`, at `now`, unless it is refused (FR-004).
    pub(crate) fn hear(&mut self, peer: PublicKey, announcement: Announcement, now: Instant) -> Result<(), Refused> {
        self.check(&peer, &announcement)?;
        let newer = self.newest.get(&announcement.root).is_none_or(|newest| announcement.sequence > newest.sequence);
        if newer {
            self.newest.insert(announcement.root, Newest { sequence: announcement.sequence, signature: announcement.signature, at: now });
        }
        self.heard.insert(peer, Heard { announcement, at: now });
        if let Some(root) = self.oldest_unused() {
            self.newest.remove(&root);
        }
        Ok(())
    }

    /// Forgets the link to `peer`, gone.
    pub(crate) fn forget(&mut self, peer: &PublicKey) {
        self.heard.remove(peer);
    }

    /// Whether `heard` still counts at `now`: heard within the lifetime, its root's newest sequence
    /// too, its path not through the node, and room on it for one more hop.
    fn counts(&self, heard: &Heard, now: Instant) -> bool {
        let announcement = &heard.announcement;
        now < heard.at + self.lifetime
            && self.newest.get(&announcement.root).is_some_and(|newest| now < newest.at + self.lifetime)
            && !announcement.path.contains(&self.me)
            && announcement.path.len() < HOPS
    }

    /// The parent for `root` among the links whose announcement counts: the current parent, unless
    /// another offers a path at least `MARGIN` hops shorter; otherwise the shortest, the lower key first.
    fn parent_for(&self, root: &PublicKey, now: Instant) -> Option<PublicKey> {
        let offers = |peer: &PublicKey| self.heard.get(peer).filter(|heard| heard.announcement.root == *root && self.counts(heard, now)).map(|heard| heard.announcement.path.len());
        let shortest = self.heard.keys().filter_map(|peer| offers(peer).map(|length| (length, *peer))).min()?;
        match self.parent.and_then(|parent| offers(&parent).map(|length| (length, parent))) {
            Some((length, parent)) if shortest.0 + MARGIN > length => Some(parent),
            _ => Some(shortest.1),
        }
    }

    /// Chooses the root and the parent again at `now` (FR-003): the lowest root of the node and of the
    /// links whose announcement counts. At its own root the node announces itself afresh with `sign`
    /// unless it already does; otherwise it takes the parent's announcement, its own key appended.
    /// Says whether the node's own announcement changed, to be sent to every link.
    pub(crate) fn choose(&mut self, now: Instant, sign: impl FnOnce() -> Announcement) -> bool {
        let lifetime = self.lifetime;
        self.heard.retain(|_, heard| now < heard.at + lifetime);
        let lowest = self.heard.values().filter(|heard| self.counts(heard, now)).map(|heard| heard.announcement.root).min();
        let previous = self.own.clone();
        match lowest.filter(|root| *root < self.me).and_then(|root| self.parent_for(&root, now)) {
            Some(parent) => {
                let heard = &self.heard[&parent].announcement;
                let mut path = heard.path.clone();
                path.push(self.me);
                self.own = Announcement { root: heard.root, sequence: heard.sequence, signature: heard.signature, path };
                self.parent = Some(parent);
            }
            None => {
                self.parent = None;
                if !self.is_root() {
                    self.own = sign();
                }
            }
        }
        self.own != previous
    }

    /// The node, at its root, announces itself afresh with `sign` (FR-003).
    pub(crate) fn renew(&mut self, sign: impl FnOnce() -> Announcement) {
        if self.is_root() {
            self.own = sign();
        }
    }

    /// Whether the link to `peer` is a child: its announcement names the node's root and the node as
    /// the hop before the peer — or the peer alone when the node is the root.
    pub(crate) fn is_child(&self, peer: &PublicKey) -> bool {
        self.heard.get(peer).is_some_and(|heard| {
            let path = &heard.announcement.path;
            heard.announcement.root == self.own.root
                && match path.len() {
                    0 => false,
                    1 => self.is_root(),
                    length => path[length - 2] == self.me,
                }
        })
    }

    /// Whether the link to `peer` is on the tree: the parent or a child.
    pub(crate) fn on_tree(&self, peer: &PublicKey) -> bool {
        self.parent == Some(*peer) || self.is_child(peer)
    }

    /// When, after `now`, the tree may next change with no message: when a link's announcement, or a
    /// root, stops counting.
    pub(crate) fn next_change(&self, now: Instant) -> Option<Instant> {
        let links = self.heard.values().map(|heard| heard.at + self.lifetime);
        let roots = self.heard.values().filter_map(|heard| self.newest.get(&heard.announcement.root)).map(|newest| newest.at + self.lifetime);
        links.chain(roots).filter(|at| *at > now).min()
    }
}
