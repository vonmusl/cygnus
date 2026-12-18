//! # The relays an endpoint uses (spec 013, FR-001 to FR-003, FR-011, FR-012).
//!
//! What a node knows of relays ([`crate::relay::known`]), kept behind one lock beside the process-wide
//! registry, and joined to the transport:
//! - iroh's relay map holds the home candidates; iroh keeps the node at the nearest of them and moves
//!   it when that one is lost (research R1);
//! - the certificate of every relay is checked by what the node knows ([`crate::tls::relay`]);
//! - a relay the network announces — a member whose chain grants it the role `relay`, whose record says
//!   where it serves, and which the admission policy allows in the direction `relay` — is taken in when
//!   its record is taken, and left when the record is dropped or the policy revokes it (research R2).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use iroh::{RelayConfig, RelayMap};
use tokio::sync::broadcast;

use super::Event;
use crate::admission::{Admission, Candidate, Hold, Path, Purpose, Side, Verdict};
use crate::chain::Role;
use crate::identity::PublicKey;
use crate::members::{Change, Member, Members, Store};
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
    /// The relays the endpoint's key holds in the process.
    registration: Mutex<Registration>,
    /// The policy's holds of the announced relays, by member.
    holds: Mutex<BTreeMap<PublicKey, Hold>>,
}

impl Pins for Relaying {
    /// What the relays known at `host` say.
    fn pinned(&self, host: &Host) -> Pinned {
        self.known.read().unwrap_or_else(PoisonError::into_inner).pinned(host)
    }
}

impl Relaying {
    /// The relays of the endpoint of `key` from `declared`, every one held in the registry, or the first
    /// another endpoint of `key` holds (FR-012).
    pub(super) fn new(key: PublicKey, declared: Relays) -> Result<Relaying, crate::relay::Error> {
        let known = Known::new(declared);
        let registration = Registration::new(key, &known.all())?;
        Ok(Relaying { key, known: RwLock::new(known), registration: Mutex::new(registration), holds: Mutex::new(BTreeMap::new()) })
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

    /// The relay member `key` serves at `url` taken in, when it is new: held in the registry, or refused
    /// when another endpoint of this key holds it. The home candidates before and after.
    fn announce(&self, key: PublicKey, url: RelayUrl, hold: Hold) -> Result<Option<Moved>, crate::relay::Error> {
        let mut known = self.known.write().unwrap_or_else(PoisonError::into_inner);
        let before = known.home();
        if known.announced().any(|(held, served)| *held == key && *served == url) {
            return Ok(None);
        }
        let mut registration = self.registration.lock().unwrap_or_else(PoisonError::into_inner);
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
        if !declared {
            self.registration.lock().unwrap_or_else(PoisonError::into_inner).release(&url);
        }
        let after = known.home();
        drop(known);
        drop(hold);
        Some((url, before, after))
    }
}

/// iroh's relay map moved from the home candidates `before` to `after`: each that left removed, each
/// that joined inserted.
async fn remap(iroh: &iroh::Endpoint, before: &[RelayUrl], after: &[RelayUrl]) {
    for url in before.iter().filter(|url| !after.contains(url)).filter_map(theirs) {
        iroh.remove_relay(&url).await;
    }
    for url in after.iter().filter(|url| !before.contains(url)).filter_map(theirs) {
        iroh.insert_relay(url.clone(), Arc::new(RelayConfig::from(url))).await;
    }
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
    /// Where the events go.
    pub(super) events: broadcast::Sender<Event>,
}

/// Why member `member` announces no relay this node takes, or `None` when it announces one: no URL, a
/// chain that does not grant `relay`, the node itself.
fn unannounced<S: Store>(announcing: &Announcing<S>, member: &Member) -> Option<&'static str> {
    if member.serves().is_none() {
        return Some("its record names no relay server");
    }
    if member.key() == announcing.relaying.key {
        return Some("it is this node");
    }
    let chain = announcing.members.chain_of(&member.key())?;
    match chain.links().first() {
        Some(link) if link.roles().contains(Role::Relay) => None,
        _ => Some("its chain does not grant it the role relay"),
    }
}

/// Takes or leaves the relay of `member`, as its record and the policy say (FR-001), and moves iroh's
/// map when the home candidates change.
async fn consider<S: Store + 'static>(announcing: &Announcing<S>, verdicts: &tokio::sync::mpsc::UnboundedSender<PublicKey>, member: &Member) {
    let key = member.key();
    if unannounced(announcing, member).is_some() {
        leave(announcing, &key, None).await;
        return;
    }
    let (Some(url), Some(chain)) = (member.serves().cloned(), announcing.members.chain_of(&key)) else {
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
            leave(announcing, &key, Some(refused.to_string())).await;
            return;
        }
    };
    match announcing.relaying.announce(key, url, hold) {
        Ok(None) => {}
        Ok(Some((before, after))) => {
            remap(&announcing.iroh, &before, &after).await;
            let _ = announcing.events.send(Event::Relay { key, taken: true, why: None });
        }
        Err(refused) => {
            let _ = announcing.events.send(Event::Relay { key, taken: false, why: Some(refused.to_string()) });
        }
    }
}

/// Leaves the relay of member `key`, when it was taken, for `why`.
async fn leave<S: Store>(announcing: &Announcing<S>, key: &PublicKey, why: Option<String>) {
    if let Some((url, before, after)) = announcing.relaying.withdraw(key) {
        remap(&announcing.iroh, &before, &after).await;
        let why = why.unwrap_or_else(|| alloc::format!("its record no longer announces the relay at {url}"));
        let _ = announcing.events.send(Event::Relay { key: *key, taken: false, why: Some(why) });
    }
}

/// Follows the members' table and the policy's verdicts, each member's relay taken or left as they say;
/// the endpoint stops it when it closes.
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
                Some(Change::Dropped { key, why }) => leave(&announcing, &key, Some(alloc::format!("its record left the table: {why:?}"))).await,
                Some(_) => {}
                None => return,
            },
            Some(key) = revoked.recv() => leave(&announcing, &key, Some("the policy revoked it".into())).await,
        }
    }
}
