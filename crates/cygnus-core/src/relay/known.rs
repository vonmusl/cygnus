//! # What a node knows of relays (spec 013, FR-001, FR-002, FR-011, FR-022).
//!
//! The relays its configuration declares, those its network announces, and the one its introductions
//! are at, kept together, and the questions the transport asks of them:
//! - which are its home candidates: the relay of its introductions alone while it holds one; otherwise
//!   the declared, then the announced in the order of their keys, at most [`MAX_HOME`];
//! - which it may dial through;
//! - how a host's certificate is checked;
//! - how its record names a relay, and how it shows one to the application.
//!
//! The announced relays change only on events: a record taken or dropped, a verdict of the policy. The
//! declared ones change when the application declares others (FR-017); the relay of the introductions
//! when the first is taken and when the last ends (FR-022).
//!
//! Pure: no lock, no I/O and no clock, on `core` and `alloc` (constitution, Principle XV).

#![warn(clippy::std_instead_of_core, clippy::std_instead_of_alloc)]

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use super::{Check, Host, Relay, RelayInfo, RelayRef, RelayUrl, Relays, MAX_HOME};
use crate::identity::PublicKey;

/// The checks a host's certificate passes: one of these keys, or the Web PKI.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Pinned {
    /// The keys pinned for the host.
    pub(crate) keys: Vec<PublicKey>,
    /// Whether a relay at the host is checked under the Web PKI.
    pub(crate) web_pki: bool,
}

/// The relays a node knows: declared, and announced by its network and allowed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Known {
    /// The relays the configuration declares, validated.
    declared: Relays,
    /// The relays the network announces and the policy allows: each member's key, and the URL its
    /// record says it serves.
    announced: BTreeMap<PublicKey, RelayUrl>,
    /// The relay the node's introductions are at, from its list for introductions, while it holds one.
    introduced: Option<Relay>,
}

impl Known {
    /// What a node knows from `declared` alone, already validated.
    pub(crate) fn new(declared: Relays) -> Known {
        Known { declared, announced: BTreeMap::new(), introduced: None }
    }

    /// What the node knows with `declared` — already validated — in place of the relays it declared, and
    /// the same announced relays (FR-017).
    pub(crate) fn redeclared(&self, declared: Relays) -> Known {
        Known { declared, announced: self.announced.clone(), introduced: self.introduced.clone() }
    }

    /// The node at `relay` for its introductions, or at none when `None`: the relay it was at before.
    pub(crate) fn introduce(&mut self, relay: Option<Relay>) -> Option<Relay> {
        core::mem::replace(&mut self.introduced, relay)
    }

    /// Whether the node only measures its home candidates, naming none in its record (FR-019).
    pub(crate) fn measuring(&self) -> bool {
        self.declared.measure
    }

    /// The relay of member `key`, serving at `url`, announced and allowed: whether that changes what the
    /// node knows.
    pub(crate) fn announce(&mut self, key: PublicKey, url: RelayUrl) -> bool {
        self.announced.insert(key, url.clone()).as_ref() != Some(&url)
    }

    /// The relay of member `key` no longer announced or allowed: the URL it served at, when it was
    /// known.
    pub(crate) fn withdraw(&mut self, key: &PublicKey) -> Option<RelayUrl> {
        self.announced.remove(key)
    }

    /// The announced relays, each member's key and URL, in the order of the keys.
    pub(crate) fn announced(&self) -> impl Iterator<Item = (&PublicKey, &RelayUrl)> {
        self.announced.iter()
    }

    /// The home candidates, each once, in order: the relay of the node's introductions alone while it
    /// holds one (FR-022); otherwise the declared, then the announced in the order of their keys, at
    /// most [`MAX_HOME`] (FR-002).
    pub(crate) fn home(&self) -> Vec<RelayUrl> {
        if let Some(relay) = &self.introduced {
            return alloc::vec![relay.url.clone()];
        }
        let mut home: Vec<RelayUrl> = Vec::new();
        let declared = self.declared.home.iter().map(|relay| &relay.url);
        for url in declared.chain(self.announced.values()) {
            if home.len() == MAX_HOME {
                break;
            }
            if !home.contains(url) {
                home.push(url.clone());
            }
        }
        home
    }

    /// The dial relays, each once: the declared ones, or the declared home relays when none is, then the
    /// announced.
    pub(crate) fn dial(&self) -> Vec<RelayUrl> {
        let mut dial: Vec<RelayUrl> = Vec::new();
        for url in self.declared.dial().iter().map(|relay| &relay.url).chain(self.announced.values()) {
            if !dial.contains(url) {
                dial.push(url.clone());
            }
        }
        dial
    }

    /// Every relay the node may connect to: its home candidates and its dial relays, each once.
    pub(crate) fn all(&self) -> Vec<RelayUrl> {
        let mut all = self.home();
        for url in self.dial() {
            if !all.contains(&url) {
                all.push(url);
            }
        }
        all
    }

    /// The declared relays, every list together, and the relay of the introductions, checked as the
    /// node's list for introductions says.
    fn declared(&self) -> impl Iterator<Item = &Relay> {
        self.declared.home.iter().chain(self.declared.dial.iter().flatten()).chain(self.introduced.iter())
    }

    /// The checks a certificate from `host` passes: the key of every relay known at that host — declared
    /// with a key, or announced —, and the Web PKI when one is declared under it there (FR-001, spec 004
    /// FR-034). A host no relay is known at passes none.
    pub(crate) fn pinned(&self, host: &Host) -> Pinned {
        let mut pinned = Pinned::default();
        for relay in self.declared().filter(|relay| relay.url.host() == host) {
            match relay.check {
                Check::Key(key) if !pinned.keys.contains(&key) => pinned.keys.push(key),
                Check::Key(_) => {}
                Check::WebPki => pinned.web_pki = true,
            }
        }
        for (key, _) in self.announced.iter().filter(|(_, url)| url.host() == host) {
            if !pinned.keys.contains(key) {
                pinned.keys.push(*key);
            }
        }
        pinned
    }

    /// The key `url`'s relay is checked by, when it is checked by one.
    fn key_of(&self, url: &RelayUrl) -> Option<PublicKey> {
        let declared = self.declared().find(|relay| relay.url == *url).and_then(|relay| match relay.check {
            Check::Key(key) => Some(key),
            Check::WebPki => None,
        });
        declared.or_else(|| self.announced.iter().find(|(_, served)| *served == url).map(|(key, _)| *key))
    }

    /// How the node's record names the relay at `url`, when the node knows it: by its key, or by its URL
    /// under the Web PKI.
    pub(crate) fn reference(&self, url: &RelayUrl) -> Option<RelayRef> {
        if let Some(key) = self.key_of(url) {
            return Some(RelayRef::Key(key));
        }
        self.declared().any(|relay| relay.url == *url).then(|| RelayRef::Url(url.clone()))
    }

    /// The URLs of the relays a peer's record names that are also dial relays of this node, in the
    /// record's order (FR-002): a relay named by its key is found among those checked by that key.
    pub(crate) fn dial_for(&self, named: &[RelayRef]) -> Vec<RelayUrl> {
        let dial = self.dial();
        named
            .iter()
            .filter_map(|relay| match relay {
                RelayRef::Key(key) => dial.iter().find(|url| self.key_of(url) == Some(*key)).cloned(),
                RelayRef::Url(url) => dial.contains(url).then(|| url.clone()),
            })
            .collect()
    }

    /// The relay at `url` as the application is shown it: its key when it is checked by one, and
    /// whether it applies the network's rules — only an announced relay does (FR-011).
    pub(crate) fn info(&self, url: &RelayUrl) -> RelayInfo {
        let key = self.key_of(url);
        let rules = key.is_some_and(|key| self.announced.get(&key) == Some(url));
        RelayInfo { url: url.clone(), key, rules }
    }
}
