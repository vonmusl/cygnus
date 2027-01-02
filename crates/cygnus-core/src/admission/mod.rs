//! # Whom an endpoint admits: the policy the application plugs in (spec 004, FR-004, FR-028 to
//! FR-030).
//!
//! Right after the handshake, the transport proves a peer's key and checks its chain — every link
//! verified, the leaf the proven key (`crate::chain`). What it does not decide is whether to trust
//! that peer: that is the **admission policy**'s, an implementation of [`Admission`] the application
//! gives. Shown a [`Candidate`] — the proven key, the sound chain, the network it asks for, what the
//! connection is for, which side this end is and the path the connection takes —, the policy admits it,
//! into a [`GroupName`] or none, or refuses it ([`Refused`]: a code the other end learns and a reason
//! this end keeps). While the connection lives, the policy may revoke the peer or move it to another
//! group, through the [`OnVerdict`] it was given, and a hold made with [`Hold::following`] is told every
//! move of the connection's path ([`Follow`]); once the connection ends, the [`Hold`] the policy
//! returned is dropped and it stops following it.
//!
//! cygnus ships two policies — the revocations and the access rules, its default (`crate::access`), and
//! the whitelist and the blacklist (`crate::lists`) — and two ways to build others: a [`Stack`] of
//! policies, every one of which must admit, and a [`Judge`], a policy made of a function. cygnus-core is
//! a meta-protocol here (constitution, Principle I): any scheme over the chains can be plugged in, and an
//! endpoint given an empty stack admits no one.

#[cfg(test)]
pub(crate) mod tests;

use core::fmt;
use core::net::SocketAddr;
use std::sync::Arc;

use crate::chain::{Chain, MAX_GROUP};
use crate::identity::PublicKey;

/// The name a policy gives the group it admits a peer into: a text of 1 to 64 bytes, as a link grants a
/// group (spec 002). What a peer admitted in it may do is the application's to say: cygnus only tells
/// which group it is.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct GroupName(String);

impl GroupName {
    /// The group named `name`, or none when it is empty or longer than 64 bytes.
    pub fn new(name: &str) -> Option<GroupName> {
        (!name.is_empty() && name.len() <= MAX_GROUP).then(|| GroupName(name.to_string()))
    }

    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for GroupName {
    /// The group, as `group NAME`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "group {}", self.0)
    }
}

/// Which end of a connection this node is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "closed by its nature: a connection has two sides, the dialing one and the accepting one")]
pub enum Side {
    /// The end that dialed.
    Dialing,
    /// The end that accepted.
    Accepting,
}

impl fmt::Display for Side {
    /// The side in words.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Side::Dialing => "the dialing end",
            Side::Accepting => "the accepting end",
        })
    }
}

/// The path a connection takes now (spec 003, FR-011): straight to the peer's outer address, through a
/// relay, or one the transport cannot place — which no rule's qualifier matches.
///
/// A later release may add a kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Path {
    /// Directly to the peer, at this outer address, in its plain form: an IPv4 address mapped into IPv6
    /// is given as IPv4.
    Direct(SocketAddr),
    /// Through a relay.
    Relayed,
    /// Not known.
    Unknown,
    /// No connection: a member's record, judged for the members' table (spec 007, FR-016). A rule's
    /// qualifiers are not asked of it; the connections of the members' protocol are.
    Record,
}

/// What a connection is for: the application's protocol at a version, the members' protocol, which
/// carries a network's records and revocation lists (spec 007, FR-002), or the introduction protocol
/// (spec 013, FR-020) — so that one policy can treat each apart —; or no connection, but a relay the
/// network announces, judged before the node uses it (spec 013, FR-001). A later release may add a
/// purpose.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Purpose {
    /// The application's protocol, at the version agreed.
    Application {
        /// The version.
        version: u16,
    },
    /// The members' protocol.
    Members,
    /// A member that serves as a relay, judged before the node goes through it: on the path
    /// [`Path::Record`], from its record.
    Relay,
    /// The introduction protocol, by which an asker is introduced to a member of a network it is not
    /// in (spec 013, FR-020).
    Introduce,
}

/// A peer to judge: the key its handshake proved, its chain — every link verified, the leaf that key, or
/// no link when the key is an authority —, the network it asks to be admitted to, what the connection
/// is for, which side this end is, the path the connection takes when it is judged, and — for a peer
/// a member admits under an introduction — who introduced it.
#[derive(Clone, Debug)]
pub struct Candidate {
    /// The proven key.
    key: PublicKey,
    /// Its sound chain.
    chain: Chain,
    /// The network's root key.
    network: PublicKey,
    /// What the connection is for.
    purpose: Purpose,
    /// This end's side.
    side: Side,
    /// The connection's path.
    path: Path,
    /// The introducer that introduced it, when it is admitted under an introduction.
    introduced: Option<PublicKey>,
}

impl Candidate {
    /// The candidate of `key`, its checked `chain`, asking for `network`, for `purpose`, this end on
    /// `side`, on `path` — built by the transport alone.
    pub(crate) fn new(key: PublicKey, chain: Chain, network: PublicKey, purpose: Purpose, side: Side, path: Path) -> Candidate {
        Candidate { key, chain, network, purpose, side, path, introduced: None }
    }

    /// The candidate, introduced by `introducer` (spec 003, FR-020).
    pub(crate) fn introduced_by(self, introducer: Option<PublicKey>) -> Candidate {
        Candidate { introduced: introducer, ..self }
    }

    /// The key its handshake proved.
    pub fn key(&self) -> PublicKey {
        self.key
    }

    /// Its chain: every link verified, the leaf the proven key.
    pub fn chain(&self) -> &Chain {
        &self.chain
    }

    /// The network it asks to be admitted to: the network's root key.
    pub fn network(&self) -> PublicKey {
        self.network
    }

    /// What the connection is for.
    pub fn purpose(&self) -> Purpose {
        self.purpose
    }

    /// Which side this end is.
    pub fn side(&self) -> Side {
        self.side
    }

    /// The path the connection takes as it is judged.
    pub fn path(&self) -> Path {
        self.path
    }

    /// The key of the introducer that introduced the peer, when a member admits it under an
    /// introduction that holds (spec 003, FR-020; spec 013, FR-023); `None` otherwise.
    pub fn introduced(&self) -> Option<PublicKey> {
        self.introduced
    }
}

/// Why a policy refuses or revokes a peer: a code from 0 to 65 535, which the other end reads in how its
/// connection closed, and a reason, which stays with this end.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{reason} (code {code})")]
pub struct Refused {
    /// The code both ends see.
    code: u16,
    /// The reason this end keeps.
    reason: String,
}

impl Refused {
    /// The refusal of `code`, for `reason`.
    pub fn new(code: u16, reason: impl Into<String>) -> Refused {
        Refused { code, reason: reason.into() }
    }

    /// The code both ends see.
    pub fn code(&self) -> u16 {
        self.code
    }

    /// The reason this end keeps.
    pub fn reason(&self) -> &str {
        &self.reason
    }
}

/// What a policy says of a connected peer after it admitted it.
///
/// A later release may add a kind.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Verdict {
    /// The peer is no longer admitted, for this reason: the connection ends as revoked.
    Revoked(Refused),
    /// The peer is now in this group, or in none.
    Regrouped(Option<GroupName>),
}

/// Where a policy sends its later verdicts on one connection.
pub type OnVerdict = Box<dyn Fn(Verdict) + Send + Sync>;

/// What a policy's hold is told of its connection while it lives (spec 003, FR-011): every move of the
/// path, as the transport sees it happen.
pub trait Follow: Send + Sync {
    /// The connection's path is now `path`.
    fn moved(&self, path: &Path);
}

/// What a hold keeps.
enum Kept {
    /// Nothing.
    Nothing,
    /// A value kept alive, never read: its drop is what tells the policy the connection ended.
    Value {
        /// The value.
        _kept: Box<dyn Send + Sync>,
    },
    /// A value kept alive and told of the path's moves.
    Following(Box<dyn Follow>),
}

/// What a policy keeps for one admitted connection, for as long as the connection lives; when it is
/// dropped, the policy stops following the connection.
pub struct Hold(Kept);

impl Hold {
    /// The hold that keeps `kept` alive while the connection lives.
    pub fn new(kept: impl Send + Sync + 'static) -> Hold {
        Hold(Kept::Value { _kept: Box::new(kept) })
    }

    /// The hold that keeps `kept` alive while the connection lives and tells it every move of the
    /// connection's path.
    pub fn following(kept: impl Follow + 'static) -> Hold {
        Hold(Kept::Following(Box::new(kept)))
    }

    /// The hold of a policy that keeps nothing: it never revokes nor regroups.
    pub fn none() -> Hold {
        Hold(Kept::Nothing)
    }

    /// Tells what is held, when it follows, that the path is now `path`: the transport's one way in.
    pub(crate) fn moved(&self, path: &Path) {
        if let Kept::Following(follow) = &self.0 {
            follow.moved(path);
        }
    }
}

impl fmt::Debug for Hold {
    /// Whether anything is held, and whether it follows the path.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.0 {
            Kept::Nothing => "Hold(none)",
            Kept::Value { .. } => "Hold(kept)",
            Kept::Following(_) => "Hold(following)",
        })
    }
}

/// An admission policy (FR-028): it judges a candidate, admitting it into a group or none, or refusing
/// it; when it admits, it may call `on` with later verdicts for as long as the returned hold is kept.
pub trait Admission: Send + Sync {
    /// Judges `candidate`: the group it is admitted into, if any, and what the policy keeps for it, or
    /// why not.
    fn admit(&self, candidate: &Candidate, on: OnVerdict) -> Result<(Option<GroupName>, Hold), Refused>;
}

/// The code an empty stack refuses every peer with.
pub const NO_POLICY: u16 = 0;

/// Policies in order, every one of which must admit (FR-029): the first refusal ends the judgement; the
/// first layer's group names the peer; any layer's revocation ends the connection, and only the first
/// layer's regrouping moves it; every layer's hold is told the path's moves. An empty stack admits no
/// one.
#[derive(Clone)]
pub struct Stack(Vec<Arc<dyn Admission>>);

impl Stack {
    /// The stack of `layers`, judged in order.
    pub fn new(layers: Vec<Arc<dyn Admission>>) -> Stack {
        Stack(layers)
    }
}

impl fmt::Debug for Stack {
    /// How many layers.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Stack({} layers)", self.0.len())
    }
}

/// What layer `place` of a stack passes on of its verdicts to `on`: every one from the first layer, only
/// revocations from the others.
fn layer_verdicts(place: usize, on: Arc<dyn Fn(Verdict) + Send + Sync>) -> OnVerdict {
    Box::new(move |verdict| {
        if place == 0 || matches!(verdict, Verdict::Revoked(_)) {
            on(verdict);
        }
    })
}

/// The holds of a stack's layers, kept together and each told the path's moves.
struct Holds(Vec<Hold>);

impl Follow for Holds {
    /// Every layer's hold is told.
    fn moved(&self, path: &Path) {
        self.0.iter().for_each(|hold| hold.moved(path));
    }
}

impl Admission for Stack {
    /// Every layer judges in turn; the holds of those that admitted are kept together, or dropped at the
    /// first refusal.
    fn admit(&self, candidate: &Candidate, on: OnVerdict) -> Result<(Option<GroupName>, Hold), Refused> {
        let on: Arc<dyn Fn(Verdict) + Send + Sync> = Arc::from(on);
        let mut holds = Vec::with_capacity(self.0.len());
        let mut first = None;
        for (place, layer) in self.0.iter().enumerate() {
            let (group, hold) = layer.admit(candidate, layer_verdicts(place, Arc::clone(&on)))?;
            first.get_or_insert(group);
            holds.push(hold);
        }
        match first {
            Some(group) => Ok((group, Hold::following(Holds(holds)))),
            None => Err(Refused::new(NO_POLICY, "no admission policy is given")),
        }
    }
}

/// A policy made of a function (FR-030): it judges each candidate once, and never revokes nor regroups.
pub struct Judge<F>(F);

impl<F> Judge<F>
where
    F: Fn(&Candidate) -> Result<Option<GroupName>, Refused> + Send + Sync,
{
    /// The policy of `judge`.
    pub fn new(judge: F) -> Judge<F> {
        Judge(judge)
    }
}

impl<F> fmt::Debug for Judge<F> {
    /// Its name.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Judge")
    }
}

impl<F> Admission for Judge<F>
where
    F: Fn(&Candidate) -> Result<Option<GroupName>, Refused> + Send + Sync,
{
    /// The function's judgement, held for nothing.
    fn admit(&self, candidate: &Candidate, _on: OnVerdict) -> Result<(Option<GroupName>, Hold), Refused> {
        (self.0)(candidate).map(|group| (group, Hold::none()))
    }
}
