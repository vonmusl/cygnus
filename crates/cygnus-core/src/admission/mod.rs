//! # Whom an endpoint admits: the policy the application plugs in (spec 004, FR-004, FR-028 to
//! FR-030).
//!
//! Right after the handshake, the transport proves a peer's key and checks its chain — every link
//! verified, the leaf the proven key (`crate::chain`). What it does not decide is whether to trust
//! that peer: that is the **admission policy**'s, an implementation of [`Admission`] the application
//! gives. Shown a [`Candidate`] — the proven key, the sound chain and what the connection is for —, the
//! policy admits it into a [`GroupName`] or refuses it ([`Refused`]: a code the other end learns and a
//! reason this end keeps). While the connection lives, the policy may revoke the peer or move it to
//! another group, through the [`OnVerdict`] it was given; once the connection ends, the [`Hold`] the
//! policy returned is dropped and it stops following it.
//!
//! cygnus ships one policy, the whitelist and the blacklist (`crate::lists`), and two ways to build
//! others: a [`Stack`] of policies, every one of which must admit, and a [`Judge`], a policy made of a
//! function. cygnus-core is a meta-protocol here (constitution, Principle I): any scheme over the chains
//! can be plugged in, and an endpoint given an empty stack admits no one.

#[cfg(test)]
mod tests;

use std::fmt;
use std::sync::Arc;

use crate::chain::Chain;
use crate::identity::PublicKey;

/// The name a policy gives the group it admits a peer into. What a peer admitted in it may do is the
/// application's to say: cygnus only tells which group it is.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct GroupName(pub u8);

impl fmt::Display for GroupName {
    /// The group, as `group N`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "group {}", self.0)
    }
}

/// What a connection is for: the application's protocol at a version, or a link of the lookup among
/// nodes (spec 007), so that one policy can treat the two apart.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Purpose {
    /// The application's protocol, at the version agreed.
    Application {
        /// The version.
        version: u16,
    },
    /// A link of the lookup among nodes.
    Lookup,
}

/// A peer to judge: the key its handshake proved, its chain — every link verified, the leaf that key, or
/// no link when the key is an authority —, and what the connection is for.
#[derive(Clone, Debug)]
pub struct Candidate {
    /// The proven key.
    key: PublicKey,
    /// Its sound chain.
    chain: Chain,
    /// What the connection is for.
    purpose: Purpose,
}

impl Candidate {
    /// The candidate of `key`, its checked `chain`, for `purpose` — built by the transport alone.
    pub(crate) fn new(key: PublicKey, chain: Chain, purpose: Purpose) -> Candidate {
        Candidate { key, chain, purpose }
    }

    /// The key its handshake proved.
    pub fn key(&self) -> PublicKey {
        self.key
    }

    /// Its chain: every link verified, the leaf the proven key.
    pub fn chain(&self) -> &Chain {
        &self.chain
    }

    /// What the connection is for.
    pub fn purpose(&self) -> Purpose {
        self.purpose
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
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The peer is no longer admitted, for this reason: the connection ends as revoked.
    Revoked(Refused),
    /// The peer is now in this group.
    Regrouped(GroupName),
}

/// Where a policy sends its later verdicts on one connection.
pub type OnVerdict = Box<dyn Fn(Verdict) + Send + Sync>;

/// What a policy keeps for one admitted connection, for as long as the connection lives; when it is
/// dropped, the policy stops following the connection.
pub struct Hold(Option<Box<dyn Send + Sync>>);

impl Hold {
    /// The hold that keeps `kept` alive while the connection lives.
    pub fn new(kept: impl Send + Sync + 'static) -> Hold {
        Hold(Some(Box::new(kept)))
    }

    /// The hold of a policy that keeps nothing: it never revokes nor regroups.
    pub fn none() -> Hold {
        Hold(None)
    }
}

impl fmt::Debug for Hold {
    /// Whether anything is held.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0.is_some() { "Hold(kept)" } else { "Hold(none)" })
    }
}

/// An admission policy (FR-028): it judges a candidate, admitting it into a group or refusing it; when
/// it admits, it may call `on` with later verdicts for as long as the returned hold is kept.
pub trait Admission: Send + Sync {
    /// Judges `candidate`: the group it is admitted into and what the policy keeps for it, or why not.
    fn admit(&self, candidate: &Candidate, on: OnVerdict) -> Result<(GroupName, Hold), Refused>;
}

/// The code an empty stack refuses every peer with.
pub const NO_POLICY: u16 = 0;

/// Policies in order, every one of which must admit (FR-029): the first refusal ends the judgement; the
/// first layer's group names the peer; any layer's revocation ends the connection, and only the first
/// layer's regrouping moves it. An empty stack admits no one.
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

impl Admission for Stack {
    /// Every layer judges in turn; the holds of those that admitted are kept together, or dropped at the
    /// first refusal.
    fn admit(&self, candidate: &Candidate, on: OnVerdict) -> Result<(GroupName, Hold), Refused> {
        let on: Arc<dyn Fn(Verdict) + Send + Sync> = Arc::from(on);
        let mut holds = Vec::with_capacity(self.0.len());
        let mut first = None;
        for (place, layer) in self.0.iter().enumerate() {
            let (group, hold) = layer.admit(candidate, layer_verdicts(place, Arc::clone(&on)))?;
            first.get_or_insert(group);
            holds.push(hold);
        }
        match first {
            Some(group) => Ok((group, Hold::new(holds))),
            None => Err(Refused::new(NO_POLICY, "no admission policy is given")),
        }
    }
}

/// A policy made of a function (FR-030): it judges each candidate once, and never revokes nor regroups.
pub struct Judge<F>(F);

impl<F> Judge<F>
where
    F: Fn(&Candidate) -> Result<GroupName, Refused> + Send + Sync,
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
    F: Fn(&Candidate) -> Result<GroupName, Refused> + Send + Sync,
{
    /// The function's judgement, held for nothing.
    fn admit(&self, candidate: &Candidate, _on: OnVerdict) -> Result<(GroupName, Hold), Refused> {
        (self.0)(candidate).map(|group| (group, Hold::none()))
    }
}
