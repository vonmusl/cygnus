//! # The relays an endpoint uses (spec 013, FR-001 to FR-003, FR-011, FR-012).
//!
//! What a node knows of relays ([`crate::relay::known`]), kept behind one lock beside the process-wide
//! registry, and joined to the transport:
//! - iroh's relay map holds the home candidates; iroh keeps the node at the nearest of them and moves
//!   it when that one is lost (research R1 of feature 022);
//! - the certificate of every relay is checked by what the node knows ([`crate::tls::relay`]);
//! - a relay the network announces — a member whose chain grants it the role `relay`, whose record says
//!   where it serves, and which the admission policy allows in the direction `relay` — is taken in when
//!   its record is taken, and left when the record is dropped or the policy revokes it (research R2 of feature 022).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use iroh::{RelayConfig, RelayMap};
use tokio::sync::broadcast;

use super::{Announced, Event};
use crate::admission::{Admission, Candidate, Hold, Path, Purpose, Side, Verdict};
use crate::chain::Role;
use crate::identity::PublicKey;
use crate::members::{Change, Dropped, Member, Members, Store};
use crate::relay::known::{Known, Pinned};
use crate::relay::registry::Registration;
use crate::relay::{Host, RelayInfo, RelayRef, RelayUrl, Relays};
use crate::tls::relay::Pins;

/// The relay URL of iroh's `url`, which iroh writes with a final `/`.
pub(super) fn ours(url: &iroh::RelayUrl) -> Option<RelayUrl> {
    RelayUrl::parse(url.as_str()).ok()
}

/// iroh's URL of `url`.
pub(super) fn theirs(url: &RelayUrl) -> Option<iroh::RelayUrl> {
    url.to_string().parse().ok()
}

/// iroh's relay map of the home candidates `home`.
pub(super) fn map_of(home: &[RelayUrl]) -> RelayMap {
    let map = RelayMap::empty();
    for url in home.iter().filter_map(theirs) {
        map.insert(url.clone(), Arc::new(RelayConfig::from(url)));
    }
    map
}

/// The home candidates before a change, and after it.
type Moved = (Vec<RelayUrl>, Vec<RelayUrl>);

/// What the endpoint knows of relays, and what it holds for them.
pub(super) struct Relaying {
    /// The endpoint's key.
    key: PublicKey,
    /// The relays declared and announced.
    known: RwLock<Known>,
    /// The relays the endpoint's key holds in the process, until the endpoint closes.
    registration: Mutex<Option<Registration>>,
    /// The policy's holds of the announced relays, by member.
    holds: Mutex<BTreeMap<PublicKey, Hold>>,
    /// Where the events go.
    events: broadcast::Sender<Event>,
}

impl Pins for Relaying {
    /// What the relays known at `host` say.
    fn pinned(&self, host: &Host) -> Pinned {
        self.known.read().unwrap_or_else(PoisonError::into_inner).pinned(host)
    }

    /// Published.
    fn refused(&self, host: &Host, why: &'static str) {
        let _ = self.events.send(Event::RelayRefused(crate::relay::Error::Certificate { host: alloc::string::ToString::to_string(host), why }));
    }
}

impl Relaying {
    /// The relays of the endpoint of `key` from `declared`, every one held in the registry, or the first
    /// another endpoint of `key` holds (FR-012); what befalls them goes to `events`.
    pub(super) fn new(key: PublicKey, declared: Relays, events: broadcast::Sender<Event>) -> Result<Relaying, crate::relay::Error> {
        let known = Known::new(declared);
        let registration = Registration::new(key, &known.all())?;
        Ok(Relaying { key, known: RwLock::new(known), registration: Mutex::new(Some(registration)), holds: Mutex::new(BTreeMap::new()), events })
    }

    /// The endpoint closed: every relay given back to the registry at once — iroh may hold this state a
    /// while longer, through the certificate check — and every hold of the policy dropped.
    pub(super) fn close(&self) {
        drop(self.registration.lock().unwrap_or_else(PoisonError::into_inner).take());
        drop(core::mem::take(&mut *self.holds.lock().unwrap_or_else(PoisonError::into_inner)));
    }

    /// The home candidates now.
    pub(super) fn home(&self) -> Vec<RelayUrl> {
        self.known.read().unwrap_or_else(PoisonError::into_inner).home()
    }

    /// Every relay the node may use now, as the application is shown it.
    pub(super) fn all(&self) -> Vec<RelayInfo> {
        let known = self.known.read().unwrap_or_else(PoisonError::into_inner);
        known.all().iter().map(|url| known.info(url)).collect()
    }

    /// The relay of iroh's `url` as the application is shown it.
    pub(super) fn info(&self, url: &iroh::RelayUrl) -> Option<RelayInfo> {
        let url = ours(url)?;
        Some(self.known.read().unwrap_or_else(PoisonError::into_inner).info(&url))
    }

    /// How the node's record names iroh's `url`, the relay it is at.
    pub(super) fn reference(&self, url: &iroh::RelayUrl) -> Option<RelayRef> {
        self.known.read().unwrap_or_else(PoisonError::into_inner).reference(&ours(url)?)
    }

    /// The dial relays among those a peer's record names, `named` (FR-002).
    pub(super) fn dial_for(&self, named: &[RelayRef]) -> Vec<RelayUrl> {
        self.known.read().unwrap_or_else(PoisonError::into_inner).dial_for(named)
    }

    /// This node's dial relays.
    pub(super) fn dial(&self) -> Vec<RelayUrl> {
        self.known.read().unwrap_or_else(PoisonError::into_inner).dial()
    }

    /// The relay member `key` serves at `url` taken in, when it is new and the endpoint open: held in the
    /// registry, or refused when another endpoint of this key holds it. The home candidates before and
    /// after.
    fn announce(&self, key: PublicKey, url: RelayUrl, hold: Hold) -> Result<Option<Moved>, crate::relay::Error> {
        let mut known = self.known.write().unwrap_or_else(PoisonError::into_inner);
        let before = known.home();
        if known.announced().any(|(held, served)| *held == key && *served == url) {
            return Ok(None);
        }
        let mut registration = self.registration.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(registration) = registration.as_mut() else {
            return Ok(None);
        };
        if let Some(old) = known.withdraw(&key) {
            registration.release(&old);
        }
        registration.hold(&url)?;
        known.announce(key, url);
        self.holds.lock().unwrap_or_else(PoisonError::into_inner).insert(key, hold);
        Ok(Some((before, known.home())))
    }

    /// The relay of member `key` left, when it was taken: given back to the registry, the policy's hold
    /// dropped. The URL it served at, and the home candidates before and after.
    fn withdraw(&self, key: &PublicKey) -> Option<(RelayUrl, Vec<RelayUrl>, Vec<RelayUrl>)> {
        let hold = self.holds.lock().unwrap_or_else(PoisonError::into_inner).remove(key);
        let mut known = self.known.write().unwrap_or_else(PoisonError::into_inner);
        let before = known.home();
        let url = known.withdraw(key)?;
        let declared = known.all().contains(&url);
        if !declared && let Some(registration) = self.registration.lock().unwrap_or_else(PoisonError::into_inner).as_mut() {
            registration.release(&url);
        }
        let after = known.home();
        drop(known);
        drop(hold);
        Some((url, before, after))
    }
}

/// iroh's relay map moved from the home candidates `before` to `after` — each that left removed, each
/// that joined inserted —, and the node's record signed anew where it names a relay no longer known.
/// iroh as released gives up a home relay that leaves the map, but ends its connection to it only once a
/// minute passes with nothing sent through it (research R3 of refactor 025; spec 013, AD-01): cygnus
/// names it no more, dials through it no more, and refuses it at its next handshake.
async fn remap<S: Store>(announcing: &Announcing<S>, before: &[RelayUrl], after: &[RelayUrl]) {
    let iroh = &announcing.iroh;
    for url in before.iter().filter(|url| !after.contains(url)).filter_map(theirs) {
        iroh.remove_relay(&url).await;
    }
    for url in after.iter().filter(|url| !before.contains(url)).filter_map(theirs) {
        iroh.insert_relay(url.clone(), Arc::new(RelayConfig::from(url))).await;
    }
    announcing.members.place(&super::endpoint::place_of(&iroh.addr(), &announcing.relaying, &announcing.serves));
}

/// What the announcing task needs.
pub(super) struct Announcing<S: Store> {
    /// The transport's endpoint.
    pub(super) iroh: iroh::Endpoint,
    /// The relays.
    pub(super) relaying: Arc<Relaying>,
    /// The members' table.
    pub(super) members: Members<S>,
    /// The policy that judges a relay.
    pub(super) policy: Arc<dyn Admission>,
    /// The network's root key.
    pub(super) network: PublicKey,
    /// The relay server the node runs.
    pub(super) serves: Option<RelayUrl>,
    /// Where the events go.
    pub(super) events: broadcast::Sender<Event>,
}

/// Whether member `member` announces a relay this node may take: it names a URL, is not this node, and
/// its chain grants it the role `relay` — refused, typed, when it names a URL without that role.
fn announced<S: Store>(announcing: &Announcing<S>, member: &Member) -> Result<Option<RelayUrl>, crate::relay::Error> {
    let Some(url) = member.serves().cloned() else {
        return Ok(None);
    };
    if member.key() == announcing.relaying.key {
        return Ok(None);
    }
    let granted = announcing.members.chain_of(&member.key()).is_some_and(|chain| chain.links().first().is_some_and(|link| link.roles().contains(Role::Relay)));
    if granted { Ok(Some(url)) } else { Err(crate::relay::Error::NotRelay { key: member.key(), url }) }
}

/// Publishes what became of the relay member `key` announces at `url`.
fn tell<S: Store>(announcing: &Announcing<S>, key: PublicKey, url: RelayUrl, what: Announced) {
    let _ = announcing.events.send(Event::Relay { key, url, announced: what });
}

/// Leaves the relay of member `key`, when it was taken, for `why`, and says whether it was.
async fn leave<S: Store>(announcing: &Announcing<S>, key: &PublicKey, why: Option<String>) -> bool {
    let Some((url, before, after)) = announcing.relaying.withdraw(key) else {
        return false;
    };
    remap(announcing, &before, &after).await;
    let why = why.unwrap_or_else(|| alloc::format!("its record no longer announces the relay at {url}"));
    tell(announcing, *key, url, Announced::Left(why));
    true
}

/// A relay the node may not take, for `error`: left, when it was taken; told as refused otherwise.
async fn refuse<S: Store>(announcing: &Announcing<S>, error: crate::relay::Error) {
    let (key, url) = match &error {
        crate::relay::Error::Judged { key, url, .. } | crate::relay::Error::NotRelay { key, url } => (*key, url.clone()),
        _ => return,
    };
    if !leave(announcing, &key, Some(error.to_string())).await {
        tell(announcing, key, url, Announced::Refused(error));
    }
}

/// Takes or leaves the relay of `member`, as its record and the policy say (FR-001), and moves iroh's
/// map when the home candidates change. A relay refused — by the policy, for a chain without the role,
/// or held by another endpoint of this key — is told as refused when it was not taken, and as left when
/// it was (FR-014).
async fn consider<S: Store + 'static>(announcing: &Announcing<S>, verdicts: &tokio::sync::mpsc::UnboundedSender<PublicKey>, member: &Member) {
    let key = member.key();
    let url = match announced(announcing, member) {
        Ok(Some(url)) => url,
        Ok(None) => {
            leave(announcing, &key, None).await;
            return;
        }
        Err(error) => {
            refuse(announcing, error).await;
            return;
        }
    };
    let Some(chain) = announcing.members.chain_of(&key) else {
        return;
    };
    let candidate = Candidate::new(key, chain, announcing.network, Purpose::Relay, Side::Dialing, Path::Record);
    let told = verdicts.clone();
    let on = Box::new(move |verdict| {
        if let Verdict::Revoked(_) = verdict {
            let _ = told.send(key);
        }
    });
    let hold = match announcing.policy.admit(&candidate, on) {
        Ok((_, hold)) => hold,
        Err(refused) => {
            refuse(announcing, crate::relay::Error::Judged { key, url, refused }).await;
            return;
        }
    };
    match announcing.relaying.announce(key, url.clone(), hold) {
        Ok(None) => {}
        Ok(Some((before, after))) => {
            remap(announcing, &before, &after).await;
            tell(announcing, key, url, Announced::Taken);
        }
        Err(error) => tell(announcing, key, url, Announced::Refused(error)),
    }
}

/// Follows the members' table and the policy's verdicts, each member's relay taken or left as they say;
/// the endpoint stops it when it closes. The verdicts' channel holds at most one key per verdict of a
/// held relay's hold — one per relay taken, a bounded number (`MAX_MEMBERS`) —, so it needs no bound
/// of its own, and a callback of the policy never waits on it.
pub(super) async fn announce<S: Store + 'static>(announcing: Announcing<S>) {
    let (verdicts, mut revoked) = tokio::sync::mpsc::unbounded_channel();
    let mut watch = announcing.members.watch();
    loop {
        tokio::select! {
            change = watch.next() => match change {
                Some(Change::Whole { members, .. }) => {
                    for member in &members {
                        consider(&announcing, &verdicts, member).await;
                    }
                }
                Some(Change::Taken(member)) => consider(&announcing, &verdicts, &member).await,
                Some(Change::Dropped { key, why }) => {
                    let Dropped::Revoked(refused) = why;
                    leave(&announcing, &key, Some(alloc::format!("its record left the table: {refused}"))).await;
                }
                Some(_) => {}
                None => return,
            },
            Some(key) = revoked.recv() => {
                leave(&announcing, &key, Some("the policy revoked it".into())).await;
            }
        }
    }
}
