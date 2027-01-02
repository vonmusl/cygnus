//! # Whom an endpoint admits, in which group, and whom it shuts out (spec 003).
//!
//! Two plain lists, given by the application. The **whitelist** is a list of groups, each an
//! authority's public key, a depth and a name: depth 0 admits the authority's own key, 1 also the keys
//! it signed, 2 also the keys those signed, and so on. A peer is admitted into the first group its
//! chain fits, for the key its handshake proved (`crate::chain`). The **blacklist** is a list of Ed25519
//! public keys and link identifiers: a peer whose path holds one — its own key, the key of an authority
//! that really signed on its path, or a link on it — is refused, so blocking an authority or its link
//! shuts out everything it issued, and blocking a group's authority shuts out the group.
//!
//! cygnus neither checks, signs nor orders the lists (FR-004): where they come from, and how securely,
//! is the application's. Both change while connections are open ([`Lists::set_white`],
//! [`Lists::set_black`]): every open connection is judged again at once; the one no longer admitted is
//! ended with its reason, the one whose group changed is told its new group (FR-003).
//!
//! Together the two lists are an admission policy of their own (FR-006; `crate::admission`), beside
//! the default, the revocations and the access rules (`crate::access`): they judge every candidate
//! alike, whatever its connection is for, refusing with [`NO_GROUP`] a chain that fits no group and with
//! [`BLOCKED`] a peer whose path holds a blocked key or link. The blacklist is also the application's
//! part of the default policy's revocations.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError, RwLock, RwLockReadGuard, Weak};

pub use crate::admission::GroupName;
use crate::admission::{self, Admission, Candidate, Hold, OnVerdict, Verdict};
use crate::chain::{Chain, LinkId, ValidatedPath};
use crate::identity::PublicKey;

/// The code the lists refuse a chain that fits no group with (FR-006).
pub const NO_GROUP: u16 = 1;

/// The code the lists refuse a peer whose path holds a blocked key or link with (FR-006).
pub const BLOCKED: u16 = 2;

/// One group of a whitelist: an authority, the depth below it a chain may reach it from, and its name.
#[derive(Clone, Debug)]
pub struct Group {
    /// The authority's key.
    authority: PublicKey,
    /// How far below the authority a chain may start.
    depth: u8,
    /// The group's name.
    name: GroupName,
}

impl Group {
    /// The group `name` of the chains that reach `authority` within `depth` signatures.
    pub fn new(authority: PublicKey, depth: u8, name: GroupName) -> Group {
        Group { authority, depth, name }
    }

    /// The group's name.
    pub fn name(&self) -> &GroupName {
        &self.name
    }

    /// The group's depth.
    pub fn depth(&self) -> u8 {
        self.depth
    }

    /// The group's authority.
    pub fn authority(&self) -> PublicKey {
        self.authority
    }
}

/// The ordered groups an endpoint admits peers into: a peer takes the first it fits. An empty
/// whitelist admits no one.
#[derive(Clone, Debug, Default)]
pub struct Whitelist {
    /// The groups, in order.
    groups: Vec<Group>,
}

impl Whitelist {
    /// The whitelist of `groups`, in order.
    pub fn new(groups: Vec<Group>) -> Whitelist {
        Whitelist { groups }
    }

    /// The groups, in order.
    pub fn groups(&self) -> &[Group] {
        &self.groups
    }
}

/// The keys and links an endpoint refuses, wherever they sit on a peer's path (FR-002).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Blacklist {
    /// The blocked keys.
    keys: BTreeSet<PublicKey>,
    /// The blocked links, by their identifiers.
    links: BTreeSet<LinkId>,
}

impl Blacklist {
    /// The blacklist of `keys` and `links`; [`Blacklist::default`] is the one that blocks nothing.
    pub fn new(keys: impl IntoIterator<Item = PublicKey>, links: impl IntoIterator<Item = LinkId>) -> Blacklist {
        Blacklist { keys: keys.into_iter().collect(), links: links.into_iter().collect() }
    }

    /// Whether `key` is blocked.
    pub fn contains(&self, key: &PublicKey) -> bool {
        self.keys.contains(key)
    }

    /// Whether the link `link` is blocked.
    pub fn contains_link(&self, link: &LinkId) -> bool {
        self.links.contains(link)
    }

    /// The blocked keys, in order.
    pub fn keys(&self) -> impl Iterator<Item = &PublicKey> {
        self.keys.iter()
    }

    /// The blocked links, in order.
    pub fn links(&self) -> impl Iterator<Item = &LinkId> {
        self.links.iter()
    }

    /// How many keys and links are blocked.
    pub fn len(&self) -> usize {
        self.keys.len() + self.links.len()
    }

    /// Whether nothing is blocked.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty() && self.links.is_empty()
    }
}

/// Why the lists do not admit a peer.
///
/// A later release may add a kind.
#[derive(Clone, PartialEq, Eq, Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Refused {
    /// Its chain fits no group of the whitelist.
    #[error("its chain fits no group of the whitelist")]
    NoGroup,
    /// A key of its path is on the blacklist: `above` signatures above its own key — 0 for its own
    /// key —, on the path that fit `group`.
    #[error("the key of node {}, {above} signature(s) above its own key on its path in {group}, is on the blacklist", key)]
    Blocked {
        /// The group its chain fit.
        group: GroupName,
        /// How far above the peer's own key the blocked key signed.
        above: u8,
        /// The blocked key.
        key: PublicKey,
    },
    /// A link of its path is on the blacklist: `above` links above its own — 0 for its own link —, on
    /// the path that fit `group`.
    #[error("the link {link}, {above} link(s) above its own on its path in {group}, is on the blacklist")]
    BlockedLink {
        /// The group its chain fit.
        group: GroupName,
        /// How far above the peer's own link the blocked link is.
        above: u8,
        /// The blocked link.
        link: LinkId,
    },
}

/// The two lists at one moment.
#[derive(Clone, Default)]
struct State {
    /// The whitelist.
    white: Whitelist,
    /// The blacklist.
    black: Blacklist,
}

impl State {
    /// The first group `chain` fits for `leaf`, and the path there; or [`Refused::NoGroup`].
    fn fits(&self, leaf: &PublicKey, chain: &Chain) -> Result<(GroupName, ValidatedPath), Refused> {
        self.white
            .groups
            .iter()
            .find_map(|group| chain.validate(leaf, &group.authority, group.depth).ok().map(|path| (group.name.clone(), path)))
            .ok_or(Refused::NoGroup)
    }

    /// The group `chain` admits `leaf` in — it fits one, and no key or link of its path there is
    /// blocked.
    fn admit(&self, leaf: &PublicKey, chain: &Chain) -> Result<GroupName, Refused> {
        let (group, path) = self.fits(leaf, chain)?;
        let above = |place: usize| u8::try_from(place).unwrap_or(u8::MAX);
        if let Some((place, key)) = path.keys().iter().enumerate().find(|(_, key)| self.black.contains(key)) {
            return Err(Refused::Blocked { group, above: above(place), key: *key });
        }
        if let Some((place, link)) = path.links().iter().enumerate().find(|(_, link)| self.black.contains_link(link)) {
            return Err(Refused::BlockedLink { group, above: above(place), link: *link });
        }
        Ok(group)
    }
}

/// The policy's refusal of the lists' `refused`: its code — [`NO_GROUP`] or [`BLOCKED`] — and the
/// lists' own words.
fn refusal(refused: &Refused) -> admission::Refused {
    let code = match refused {
        Refused::NoGroup => NO_GROUP,
        Refused::Blocked { .. } | Refused::BlockedLink { .. } => BLOCKED,
    };
    admission::Refused::new(code, refused.to_string())
}

/// One open connection under the lists: the key its peer proved and the chain it presented, the group it
/// was admitted in — none once revoked, for good —, and what it does with a verdict.
struct Watch {
    /// The key the peer proved.
    leaf: PublicKey,
    /// The chain it presented.
    chain: Chain,
    /// The group it is in; `None` once revoked.
    group: Mutex<Option<GroupName>>,
    /// What the connection does with a verdict.
    on: OnVerdict,
}

impl Watch {
    /// Judges the connection again under `state`, and tells it when that changed anything.
    fn judge(&self, state: &State) {
        let mut group = self.group.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(was) = group.as_ref() else {
            return;
        };
        match state.admit(&self.leaf, &self.chain) {
            Err(refused) => {
                *group = None;
                (self.on)(Verdict::Revoked(refusal(&refused)));
            }
            Ok(now) if now != *was => {
                *group = Some(now.clone());
                (self.on)(Verdict::Regrouped(Some(now)));
            }
            Ok(_) => {}
        }
    }
}


/// What the lists share between their handles.
struct Shared {
    /// The lists as they are.
    state: RwLock<State>,
    /// The open connections, held weakly.
    watches: Mutex<Vec<Weak<Watch>>>,
}

/// The whitelist and the blacklist of one endpoint, shared by its handles — a clone is the same
/// lists —, changeable while connections are open under them.
#[derive(Clone)]
pub struct Lists(Arc<Shared>);

impl fmt::Debug for Lists {
    /// The size of each list.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.0.state.read().unwrap_or_else(PoisonError::into_inner);
        f.debug_struct("Lists").field("groups", &state.white.groups.len()).field("blocked", &state.black.len()).finish()
    }
}

impl Lists {
    /// The lists `white` and `black`.
    pub fn new(white: Whitelist, black: Blacklist) -> Lists {
        Lists(Arc::new(Shared { state: RwLock::new(State { white, black }), watches: Mutex::new(Vec::new()) }))
    }

    /// The lists as they are now.
    fn state(&self) -> RwLockReadGuard<'_, State> {
        self.0.state.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Changes the lists with `change`, then judges every open connection under them again: the one
    /// they no longer admit is ended with its reason, the one whose group changed is told the new one.
    /// Every change goes through here (hard rule 7).
    fn change(&self, change: impl FnOnce(&mut State)) {
        {
            let mut state = self.0.state.write().unwrap_or_else(PoisonError::into_inner);
            change(&mut state);
        }
        // Taken before the lists are read again: a connection that registers meanwhile either waits
        // for this and is judged here, or registers after and is admitted under the new lists.
        let mut watches = self.0.watches.lock().unwrap_or_else(PoisonError::into_inner);
        watches.retain(|watch| watch.strong_count() > 0);
        let state = self.state();
        for watch in watches.iter().filter_map(Weak::upgrade) {
            watch.judge(&state);
        }
    }

    /// The whitelist as it is now.
    pub fn whitelist(&self) -> Whitelist {
        self.state().white.clone()
    }

    /// The blacklist as it is now.
    pub fn blacklist(&self) -> Blacklist {
        self.state().black.clone()
    }

    /// Puts `white` in place of the whitelist, and judges every open connection again.
    pub fn set_white(&self, white: Whitelist) {
        self.change(|state| state.white = white);
    }

    /// Puts `black` in place of the blacklist, and judges every open connection again.
    pub fn set_black(&self, black: Blacklist) {
        self.change(|state| state.black = black);
    }

    /// The group the lists, as they are now, admit the peer that proved `leaf` and presented `chain`
    /// in, or why not — a judgement of the moment, which follows no connection.
    pub fn judge(&self, leaf: &PublicKey, chain: &Chain) -> Result<GroupName, Refused> {
        self.state().admit(leaf, chain)
    }

    /// Admits the connection whose peer proved `leaf` and presented `chain`, under the lists as they
    /// are, and watches it: the group it is admitted in, and the watch that keeps it judged at every
    /// change, calling `on` with each verdict, for as long as it is kept.
    fn watch(&self, leaf: PublicKey, chain: Chain, on: OnVerdict) -> Result<(Arc<Watch>, GroupName), Refused> {
        let mut watches = self.0.watches.lock().unwrap_or_else(PoisonError::into_inner);
        let group = self.state().admit(&leaf, &chain)?;
        let watch = Arc::new(Watch { leaf, chain, group: Mutex::new(Some(group.clone())), on });
        watches.retain(|watch| watch.strong_count() > 0);
        watches.push(Arc::downgrade(&watch));
        Ok((watch, group))
    }
}

impl Admission for Lists {
    /// The lists as the default admission policy (FR-006): the candidate judged as FR-001 and FR-002
    /// say, whatever its connection is for, and watched at every change of the lists while the hold is
    /// kept (FR-003).
    fn admit(&self, candidate: &Candidate, on: OnVerdict) -> Result<(Option<GroupName>, Hold), admission::Refused> {
        let (watch, group) = self.watch(candidate.key(), candidate.chain().clone(), on).map_err(|refused| refusal(&refused))?;
        Ok((Some(group), Hold::new(watch)))
    }
}

#[cfg(test)]
mod tests;
