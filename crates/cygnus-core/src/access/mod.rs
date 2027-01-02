//! # The revocations and the access rules: cygnus's default admission policy (spec 003, FR-004, FR-007
//! to FR-014).
//!
//! [`Access`] admits to one network — its root's key — and judges every candidate in one order. The
//! **revocations** first, and they always win: a key or link of the chain the candidate presented that
//! the application's blacklist revokes, or a revocation list the policy holds ([`RevocationList`]),
//! refuses it with [`REVOKED`]. Then the **network**: a candidate that asks for another is refused with
//! [`NO_RULE`], as no rule of this one allows it. Then the **rules** ([`Rule`]), which only allow: a
//! candidate is admitted when any rule of its direction allows it, into the first group its leaf's link
//! grants as its chain validates to the network's root, or into none; with no rule, no one is admitted.
//!
//! Rules, roots, the blacklist and the lists all change while connections are open, each through one
//! function, and every open connection is judged again at once: the one no longer allowed is revoked
//! with the reason (FR-012). A connection is judged again too when its path moves, as the transport
//! tells its hold (`crate::admission::Follow`; FR-011). Once revoked, a connection stays revoked.
//!
//! cygnus neither signs nor orders what it is given (FR-004): the rules and the blacklist are taken as
//! the application hands them, and a revocation list only once it verifies (FR-010). The judgement
//! itself is pure (`rules`, `revocation`); this module holds the live state, its locks and the watched
//! connections.
//!
//! For a replication that carries the network's lists between members (spec 007, FR-015, FR-019),
//! [`Access::judge_list`] says whether a list would be taken, keeping nothing, and [`Access::offered`]
//! gives every list taken from then on — from the replication or from the application —, to offer on.

mod revocation;
mod rules;
#[cfg(test)]
pub(crate) mod tests;

use std::collections::VecDeque;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError, RwLock, RwLockReadGuard, Weak};

use tokio::sync::broadcast;

pub use revocation::{Revocation, RevocationList, MAX_ENTRIES, MAX_LIST, MAX_SIGNERS};
pub use rules::{Direction, Prefix, Rule, Selector, Via};

use crate::admission::{self, Admission, Candidate, Follow, GroupName, Hold, OnVerdict, Path, Verdict};
use crate::chain::{self, Chain};
use crate::identity::PublicKey;
use crate::lists::Blacklist;
use crate::order::Order;
use revocation::{revoked_in, Held};
use rules::Facts;

/// The code the policy refuses a candidate no rule allows with, or one that asks for another network
/// (FR-007, FR-014).
pub const NO_RULE: u16 = 1;

/// The code the policy refuses a candidate whose chain holds a revoked key or link with (FR-014).
pub const REVOKED: u16 = 2;

/// What went wrong reading a rule or taking a revocation list (FR-005).
///
/// A later release may add a kind.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A direction other than the four.
    #[error("reading a rule's direction failed: {text:?} is not control, in, out, relay or introduce")]
    Direction {
        /// The text.
        text: String,
    },
    /// A selector that does not read.
    #[error("reading the selector {text:?} failed: {reason}")]
    Selector {
        /// The text.
        text: String,
        /// Why.
        reason: String,
    },
    /// A path other than the two.
    #[error("reading a rule's path failed: {text:?} is not direct or relay")]
    Via {
        /// The text.
        text: String,
    },
    /// A network that does not read, or has a bit set past its length.
    #[error("reading the network {text:?} failed: {reason}")]
    Prefix {
        /// The text.
        text: String,
        /// Why.
        reason: &'static str,
    },
    /// A rule that cannot be made.
    #[error("making a rule failed: {reason}")]
    Rule {
        /// Why.
        reason: &'static str,
    },
    /// A list over the bound.
    #[error("taking a revocation list failed: {found} bytes, over the limit of {MAX_LIST}")]
    ListTooLarge {
        /// Its length.
        found: usize,
    },
    /// A part of a list not in the CBOR cygnus reads.
    #[error("taking a revocation list failed: its {part} is not in the CBOR cygnus reads: {reason}")]
    ListEncoding {
        /// The part: the envelope, the protected header, the claims.
        part: &'static str,
        /// Why.
        reason: &'static str,
    },
    /// A list that is not a COSE_Sign1 message of a header, a payload and a signature of their kinds.
    #[error("taking a revocation list failed: {reason}")]
    ListShape {
        /// Why.
        reason: &'static str,
    },
    /// A list whose headers are not exactly cygnus's: EdDSA, the type `cygnus-revocations-v1`, nothing
    /// unprotected.
    #[error("taking a revocation list failed: a header is refused: {reason}")]
    ListHeader {
        /// Why.
        reason: &'static str,
    },
    /// A claim malformed, missing, out of its bounds, or not named by the specification.
    #[error("taking a revocation list failed: its claim {claim} is refused: {reason}")]
    ListClaim {
        /// The claim's key.
        claim: String,
        /// Why.
        reason: &'static str,
    },
    /// A key cygnus refuses.
    #[error("taking a revocation list failed: a {which} is refused: {reason}")]
    ListKey {
        /// Which key: the network's root key, or a revoked key.
        which: &'static str,
        /// Why.
        reason: &'static str,
    },
    /// The signer's chain does not read, or a link of it does not verify.
    #[error("taking a revocation list failed: its signer's chain is refused")]
    ListChain {
        /// The chain's error.
        #[source]
        source: chain::Error,
    },
    /// The signature does not verify, strictly, under the chain's leaf.
    #[error("taking a revocation list failed: its signature by node {signer} does not verify")]
    ListSignature {
        /// The node of the signer.
        signer: PublicKey,
    },
    /// A list for another network.
    #[error("taking a revocation list failed: it is for the network of root node {named}, and this policy's is node {ours}'s")]
    ListNetwork {
        /// The node of the root it names.
        named: PublicKey,
        /// The node of the policy's root.
        ours: PublicKey,
    },
    /// A list that revokes something on its own signer's path (spec 003, FR-015).
    #[error("taking a revocation list failed: it revokes {entry}, {what}, and nothing a list's authority comes from can be revoked by that list — node {signer} signed it")]
    ListOwnPath {
        /// The list's signer.
        signer: PublicKey,
        /// The entry on its path.
        entry: revocation::Revocation,
        /// What the entry is there: its own signer, the network's root, an issuer on its signer's
        /// chain, a link of its signer's chain.
        what: &'static str,
    },
    /// A signer the network's root does not grant `lists`.
    #[error("taking a revocation list failed: its signer, node {signer}, is not granted the role lists by a chain to the network's root: {why}")]
    ListSigner {
        /// The node of the signer.
        signer: PublicKey,
        /// Why.
        why: String,
    },
    /// A list not newer than the one its signer signed before.
    #[error("taking a revocation list failed: its order {given} is not newer than {held}, of the list node {signer} signed before")]
    ListNotNewer {
        /// The node of the signer.
        signer: PublicKey,
        /// The order of the list held.
        held: Order,
        /// The order of the list given.
        given: Order,
    },
    /// A list from a signer past the bound.
    #[error("taking a revocation list failed: node {signer} would be a signer past the limit of {MAX_SIGNERS}")]
    ListSigners {
        /// The node of the signer.
        signer: PublicKey,
    },
}

/// Why the policy does not admit a peer.
///
/// A later release may add a kind.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Refused {
    /// A key or link of its chain is revoked (code 2).
    #[error("{what}, on its path, is revoked")]
    Revoked {
        /// What is revoked.
        what: Revocation,
    },
    /// It asks for another network (code 1).
    #[error("it asks for the network of root node {asked}, and this policy admits to node {ours}'s")]
    Network {
        /// The node of the root it asks for.
        asked: PublicKey,
        /// The node of the policy's root.
        ours: PublicKey,
    },
    /// No rule of its direction allows it (code 1).
    #[error("no rule of the direction {direction} allows it")]
    NoRule {
        /// The direction judged.
        direction: Direction,
    },
}

/// The admission refusal of the policy's `refused`: its code — [`REVOKED`] or [`NO_RULE`] — and the
/// policy's own words.
fn refusal(refused: &Refused) -> admission::Refused {
    let code = match refused {
        Refused::Revoked { .. } => REVOKED,
        Refused::Network { .. } | Refused::NoRule { .. } => NO_RULE,
    };
    admission::Refused::new(code, refused.to_string())
}

/// The policy at one moment.
struct State {
    /// The network's root key.
    network: PublicKey,
    /// The other roots `any-root` matches.
    roots: Vec<PublicKey>,
    /// The rules.
    rules: Vec<Rule>,
    /// The application's revocations.
    blacklist: Blacklist,
    /// The lists held.
    held: Held,
    /// The revocations in force: the blacklist and the lists that count, worked out at every change.
    revoked: Blacklist,
}

impl State {
    /// The group the candidate of `key` and `chain`, asking for `network` in `direction` on `path`, is
    /// admitted into, or why not: revocations, network, rules, in that order (FR-014). A peer the node
    /// dials may be of another network, one of the roots the policy declares, as a dial that names it
    /// asks (FR-019); every other candidate asks for the policy's own.
    fn judge(&self, key: &PublicKey, chain: &Chain, network: &PublicKey, direction: Direction, path: &Path) -> Result<Option<GroupName>, Refused> {
        if let Some(what) = revoked_in(&self.revoked, key, chain) {
            return Err(Refused::Revoked { what });
        }
        let declared = direction == Direction::Out && self.roots.contains(network);
        if *network != self.network && !declared {
            return Err(Refused::Network { asked: *network, ours: self.network });
        }
        let mut facts = Facts::new(key, chain);
        if !facts.allowed(&self.rules, direction, path, &self.network, &self.roots) {
            return Err(Refused::NoRule { direction });
        }
        Ok(facts.group(&self.network))
    }
}

/// Where one open connection stands under the policy.
struct Now {
    /// The path it takes.
    path: Path,
    /// The group it is in; `None` once revoked, for good.
    group: Option<Option<GroupName>>,
}

/// One open connection under the policy: what it was judged on, where it stands, and what it does with
/// a verdict.
struct Watch {
    /// The key the peer proved.
    key: PublicKey,
    /// The chain it presented.
    chain: Chain,
    /// The network it asked for.
    network: PublicKey,
    /// The connection's direction.
    direction: Direction,
    /// Where it stands.
    now: Mutex<Now>,
    /// What the connection does with a verdict.
    on: OnVerdict,
}

impl Watch {
    /// Judges the connection again under `state`, on `moved` when its path moved, and tells it when
    /// that changed anything.
    fn judge(&self, state: &State, moved: Option<Path>) {
        let mut now = self.now.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(path) = moved {
            now.path = path;
        }
        let Some(was) = now.group.as_ref() else {
            return;
        };
        match state.judge(&self.key, &self.chain, &self.network, self.direction, &now.path) {
            Err(refused) => {
                now.group = None;
                (self.on)(Verdict::Revoked(refusal(&refused)));
            }
            Ok(group) if group != *was => {
                now.group = Some(group.clone());
                (self.on)(Verdict::Regrouped(group));
            }
            Ok(_) => {}
        }
    }
}

/// What the policy shares between its handles.
struct Shared {
    /// The policy as it is.
    state: RwLock<State>,
    /// The open connections, held weakly.
    watches: Mutex<Vec<Weak<Watch>>>,
    /// Where every list taken goes, to be offered on.
    taken: broadcast::Sender<Arc<[u8]>>,
}

/// The lists a subscriber to [`Access::offered`] may fall behind by before it is given every list held
/// again.
const OFFERED: usize = 64;

/// The lists the policy takes, to offer on (spec 007, FR-019): each list taken from now on; every list
/// held again, never a gap, when the subscriber fell behind.
pub struct Offered {
    /// The lists to give before any new one.
    pending: VecDeque<Arc<[u8]>>,
    /// The lists taken.
    taken: broadcast::Receiver<Arc<[u8]>>,
    /// The policy, to give its lists again.
    shared: Weak<Shared>,
}

impl fmt::Debug for Offered {
    /// How many lists wait.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Offered").field("pending", &self.pending.len()).finish_non_exhaustive()
    }
}

impl Offered {
    /// The next list to offer; `None` once the policy is gone.
    pub async fn next(&mut self) -> Option<Vec<u8>> {
        loop {
            if let Some(list) = self.pending.pop_front() {
                return Some(list.to_vec());
            }
            match self.taken.recv().await {
                Ok(list) => return Some(list.to_vec()),
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    let shared = self.shared.upgrade()?;
                    let state = shared.state.read().unwrap_or_else(PoisonError::into_inner);
                    self.taken = shared.taken.subscribe();
                    self.pending = state.held.lists().iter().map(|list| Arc::from(list.to_bytes())).collect();
                }
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    }
}

/// What the transport holds for one connection: its watch, told of the path's moves.
struct Following {
    /// The connection's watch.
    watch: Arc<Watch>,
    /// The policy, held weakly: a policy dropped judges nothing.
    shared: Weak<Shared>,
}

impl Follow for Following {
    /// Judges the connection again on its new path (FR-011).
    fn moved(&self, path: &Path) {
        if let Some(shared) = self.shared.upgrade() {
            let state = shared.state.read().unwrap_or_else(PoisonError::into_inner);
            self.watch.judge(&state, Some(*path));
        }
    }
}

/// cygnus's default admission policy for one network: the revocations and the access rules, shared by
/// its handles — a clone is the same policy —, changeable while connections are open under it.
#[derive(Clone)]
pub struct Access(Arc<Shared>);

impl fmt::Debug for Access {
    /// The network and the size of each part.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.0.state.read().unwrap_or_else(PoisonError::into_inner);
        f.debug_struct("Access")
            .field("network", &state.network)
            .field("roots", &state.roots.len())
            .field("rules", &state.rules.len())
            .field("revoked", &state.blacklist.len())
            .field("lists", &state.held.lists().len())
            .finish()
    }
}

impl Access {
    /// The policy admitting to the network of root `network`, with `roots` for `any-root` beside it,
    /// `rules` and the application's `blacklist`; it holds no revocation list yet.
    pub fn new(network: PublicKey, roots: Vec<PublicKey>, rules: Vec<Rule>, blacklist: Blacklist) -> Access {
        let held = Held::default();
        let revoked = held.in_force(&blacklist);
        let state = State { network, roots, rules, blacklist, held, revoked };
        let (taken, _) = broadcast::channel(OFFERED);
        Access(Arc::new(Shared { state: RwLock::new(state), watches: Mutex::new(Vec::new()), taken }))
    }

    /// The policy as it is now.
    fn state(&self) -> RwLockReadGuard<'_, State> {
        self.0.state.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Changes the policy with `change`, works out the revocations in force, then judges every open
    /// connection again: the one no longer allowed is revoked with its reason. Every change goes through
    /// here (hard rule 7); a change `change` refuses changes nothing and judges nothing.
    fn change<T>(&self, change: impl FnOnce(&mut State) -> Result<T, Error>) -> Result<T, Error> {
        let done = {
            let mut state = self.0.state.write().unwrap_or_else(PoisonError::into_inner);
            let done = change(&mut state)?;
            state.revoked = state.held.in_force(&state.blacklist);
            done
        };
        // Taken before the policy is read again: a connection that registers meanwhile either waits for
        // this and is judged here, or registers after and is admitted under the new policy.
        let mut watches = self.0.watches.lock().unwrap_or_else(PoisonError::into_inner);
        watches.retain(|watch| watch.strong_count() > 0);
        let state = self.state();
        for watch in watches.iter().filter_map(Weak::upgrade) {
            watch.judge(&state, None);
        }
        Ok(done)
    }

    /// The network's root key.
    pub fn network(&self) -> PublicKey {
        self.state().network
    }

    /// The roots `any-root` matches beside the network's own.
    pub fn roots(&self) -> Vec<PublicKey> {
        self.state().roots.clone()
    }

    /// The rules as they are now.
    pub fn rules(&self) -> Vec<Rule> {
        self.state().rules.clone()
    }

    /// The application's revocations as they are now.
    pub fn blacklist(&self) -> Blacklist {
        self.state().blacklist.clone()
    }

    /// The revocation lists held, one per signer.
    pub fn lists(&self) -> Vec<RevocationList> {
        self.state().held.lists().to_vec()
    }

    /// The revocations in force: the blacklist's and those of the lists that count.
    pub fn revoked(&self) -> Blacklist {
        self.state().revoked.clone()
    }

    /// Puts `roots` in place of the roots `any-root` matches, and judges every open connection again.
    pub fn set_roots(&self, roots: Vec<PublicKey>) {
        let _ = self.change(|state| {
            state.roots = roots;
            Ok(())
        });
    }

    /// Puts `rules` in place of the rules, and judges every open connection again (FR-012).
    pub fn set_rules(&self, rules: Vec<Rule>) {
        let _ = self.change(|state| {
            state.rules = rules;
            Ok(())
        });
    }

    /// Puts `blacklist` in place of the application's revocations, and judges every open connection
    /// again (FR-012).
    pub fn set_blacklist(&self, blacklist: Blacklist) {
        let _ = self.change(|state| {
            state.blacklist = blacklist;
            Ok(())
        });
    }

    /// Takes the revocation list of `bytes` (FR-010): read and verified, then judged for this network;
    /// when it is taken, every open connection is judged again. A list refused changes nothing.
    pub fn take_list(&self, bytes: &[u8]) -> Result<(), Error> {
        let list = RevocationList::from_bytes(bytes)?;
        self.change(|state| state.held.take(list, &state.network))?;
        let _ = self.0.taken.send(Arc::from(bytes));
        Ok(())
    }

    /// Whether the revocation list of `bytes` would be taken now, judged as [`Access::take_list`] judges
    /// it and nothing kept: what a replication asks before it keeps or passes a list on (spec 007,
    /// FR-015).
    pub fn judge_list(&self, bytes: &[u8]) -> Result<(), Error> {
        let list = RevocationList::from_bytes(bytes)?;
        let state = self.state();
        state.held.place(&list, &state.network).map(|_| ())
    }

    /// The lists the policy takes from now on, from the replication or from the application, to offer
    /// on (spec 007, FR-019).
    pub fn offered(&self) -> Offered {
        Offered { pending: VecDeque::new(), taken: self.0.taken.subscribe(), shared: Arc::downgrade(&self.0) }
    }

    /// Whether the relay of `key`, presenting `chain`, is one the node accepts to go through (FR-008,
    /// spec 013): the revocations, then the rules of the direction `relay`.
    pub fn judge_relay(&self, key: &PublicKey, chain: &Chain) -> Result<(), Refused> {
        let state = self.state();
        state.judge(key, chain, &state.network, Direction::Relay, &Path::Unknown).map(|_| ())
    }

    /// Admits the connection of `candidate` under the policy as it is, and watches it: the group it is
    /// admitted into, and the watch that keeps it judged at every change and every move of its path,
    /// calling `on` with each verdict, for as long as it is kept.
    fn watch(&self, candidate: &Candidate, on: OnVerdict) -> Result<(Arc<Watch>, Option<GroupName>), Refused> {
        let mut watches = self.0.watches.lock().unwrap_or_else(PoisonError::into_inner);
        let direction = Direction::of(candidate.purpose(), candidate.side());
        let path = candidate.path();
        let group = self.state().judge(&candidate.key(), candidate.chain(), &candidate.network(), direction, &path)?;
        let now = Mutex::new(Now { path, group: Some(group.clone()) });
        let watch = Arc::new(Watch { key: candidate.key(), chain: candidate.chain().clone(), network: candidate.network(), direction, now, on });
        watches.retain(|watch| watch.strong_count() > 0);
        watches.push(Arc::downgrade(&watch));
        Ok((watch, group))
    }
}

impl Admission for Access {
    /// The default admission policy (FR-014): the candidate judged by the revocations, its network and
    /// the rules of its direction, and watched at every change and every move of its path while the
    /// hold is kept (FR-011, FR-012).
    fn admit(&self, candidate: &Candidate, on: OnVerdict) -> Result<(Option<GroupName>, Hold), admission::Refused> {
        let (watch, group) = self.watch(candidate, on).map_err(|refused| refusal(&refused))?;
        Ok((group, Hold::following(Following { watch, shared: Arc::downgrade(&self.0) })))
    }
}
