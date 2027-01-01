//! # The relays an endpoint uses (spec 013, FR-001 to FR-003, FR-011, FR-012, FR-017 to FR-019).
//!
//! What a node knows of relays ([`crate::relay::known`]), kept behind one lock beside the process-wide
//! registry, and joined to the transport:
//! - iroh's relay map holds the home candidates; iroh keeps the node at the nearest of them and moves
//!   it when that one is lost (research R1 of feature 022). Two writers change the candidates — the
//!   announced relays' task and the application, which declares others (FR-017) —, so each brings the
//!   map to the candidates as they are when it holds the map's lock (research R3 of feature 039);
//! - the transport's report of how the node reaches each candidate is turned into cygnus's
//!   [`Report`] on a task of the endpoint's own, and kept for the application (FR-018);
//! - the certificate of every relay is checked by what the node knows ([`crate::tls::relay`]);
//! - a relay the network announces — a member whose chain grants it the role `relay`, whose record says
//!   where it serves, and which the admission policy allows in the direction `relay` — is taken in when
//!   its record is taken, and left when the record is dropped or the policy revokes it (research R2 of feature 022).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use iroh::unstable_net_report::{NetReport, Probe};
use iroh::{RelayConfig, RelayMap, Watcher};
use tokio::sync::{broadcast, watch, Mutex as AsyncMutex};

use super::{Announced, Event};
use crate::admission::{Admission, Candidate, Hold, Path, Purpose, Side, Verdict};
use crate::chain::Role;
use crate::identity::PublicKey;
use crate::members::{Change, Dropped, InUse, Member, Store};
use crate::relay::known::{Known, Pinned};
use crate::relay::registry::Registration;
use crate::relay::{Host, Reached, Relay, RelayInfo, RelayRef, RelayUrl, Relays, Report};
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
    /// What iroh's relay map holds, behind the lock every change of the map takes.
    mapped: AsyncMutex<Vec<RelayUrl>>,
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
        let mapped = AsyncMutex::new(known.home());
        Ok(Relaying { key, known: RwLock::new(known), registration: Mutex::new(Some(registration)), holds: Mutex::new(BTreeMap::new()), mapped, events })
    }

    /// The relays the node declares replaced by `declared`, already validated, the announced kept
    /// (FR-017): every relay new to the node held in the registry, then every one it no longer knows
    /// given back — or, when another endpoint of this key holds one, the relays given back that this
    /// call took, the first such relay named, and nothing changed. `None` once the endpoint is closed.
    pub(super) fn declare(&self, declared: Relays) -> Option<Result<(), crate::relay::Error>> {
        let mut known = self.known.write().unwrap_or_else(PoisonError::into_inner);
        let mut registration = self.registration.lock().unwrap_or_else(PoisonError::into_inner);
        let registration = registration.as_mut()?;
        let next = known.redeclared(declared);
        let (before, after) = (known.all(), next.all());
        let mut taken: Vec<RelayUrl> = Vec::new();
        for url in after.iter().filter(|url| !before.contains(url)) {
            if let Err(refused) = registration.hold(url) {
                for url in &taken {
                    registration.release(url);
                }
                return Some(Err(refused));
            }
            taken.push(url.clone());
        }
        for url in before.iter().filter(|url| !after.contains(url)) {
            registration.release(url);
        }
        *known = next;
        Some(Ok(()))
    }

    /// The node at `relay` for its introductions, or at none when `None` (FR-022): the relay held in the
    /// registry when the node did not know it yet — refused, with nothing changed, when another endpoint
    /// of this key holds it (FR-012) —, and the one it was at given back when the node no longer knows
    /// it. `None` once the endpoint is closed.
    pub(super) fn introduce(&self, relay: Option<Relay>) -> Option<Result<(), crate::relay::Error>> {
        let mut known = self.known.write().unwrap_or_else(PoisonError::into_inner);
        let mut registration = self.registration.lock().unwrap_or_else(PoisonError::into_inner);
        let registration = registration.as_mut()?;
        let before = known.all();
        if let Some(relay) = &relay
            && !before.contains(&relay.url)
            && let Err(refused) = registration.hold(&relay.url)
        {
            return Some(Err(refused));
        }
        known.introduce(relay);
        let after = known.all();
        for url in before.iter().filter(|url| !after.contains(url)) {
            registration.release(url);
        }
        Some(Ok(()))
    }

    /// Whether the node only measures its home candidates, its record naming none (FR-019).
    pub(super) fn measuring(&self) -> bool {
        self.known.read().unwrap_or_else(PoisonError::into_inner).measuring()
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
    /// registry, or refused when another endpoint of this key holds it. Whether it was taken.
    fn announce(&self, key: PublicKey, url: RelayUrl, hold: Hold) -> Result<bool, crate::relay::Error> {
        let mut known = self.known.write().unwrap_or_else(PoisonError::into_inner);
        if known.announced().any(|(held, served)| *held == key && *served == url) {
            return Ok(false);
        }
        let mut registration = self.registration.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(registration) = registration.as_mut() else {
            return Ok(false);
        };
        if let Some(old) = known.withdraw(&key) {
            registration.release(&old);
        }
        registration.hold(&url)?;
        known.announce(key, url);
        self.holds.lock().unwrap_or_else(PoisonError::into_inner).insert(key, hold);
        Ok(true)
    }

    /// The relay of member `key` left, when it was taken: given back to the registry, the policy's hold
    /// dropped. The URL it served at.
    fn withdraw(&self, key: &PublicKey) -> Option<RelayUrl> {
        let hold = self.holds.lock().unwrap_or_else(PoisonError::into_inner).remove(key);
        let mut known = self.known.write().unwrap_or_else(PoisonError::into_inner);
        let url = known.withdraw(key)?;
        let declared = known.all().contains(&url);
        if !declared && let Some(registration) = self.registration.lock().unwrap_or_else(PoisonError::into_inner).as_mut() {
            registration.release(&url);
        }
        drop(known);
        drop(hold);
        Some(url)
    }

    /// The transport's report `net` as the application is shown it (FR-018): each home candidate now,
    /// in order, with the round trip of each probe the report gives for it; a candidate it leaves out —
    /// no probe reached it, or it was not yet probed — unreached.
    pub(super) fn report_of(&self, net: &NetReport) -> Report {
        let known = self.known.read().unwrap_or_else(PoisonError::into_inner);
        let mut relays: Vec<Reached> = known.home().iter().map(|url| Reached { relay: known.info(url), ipv4: None, ipv6: None, https: None }).collect();
        drop(known);
        for (probe, url, round_trip) in net.relay_latency.iter() {
            let Some(url) = ours(url) else {
                continue;
            };
            let Some(reached) = relays.iter_mut().find(|reached| reached.relay.url == url) else {
                continue;
            };
            let slot = match probe {
                Probe::QadIpv4 => &mut reached.ipv4,
                Probe::QadIpv6 => &mut reached.ipv6,
                Probe::Https => &mut reached.https,
                _ => continue,
            };
            *slot = Some(round_trip);
        }
        Report { relays }
    }
}

/// iroh's relay map brought to the home candidates now — each that left removed, each that joined
/// inserted —, under the map's lock, and the node's record signed anew where its place changed: a relay
/// no longer known, or one that only measures (FR-019). iroh starts a new report at once when its map
/// changes, and takes its home among the candidates it measures. iroh as released gives up a home relay
/// that leaves the map, but ends its connection to it only once a minute passes with nothing sent
/// through it (research R3 of refactor 025; spec 013, AD-01): cygnus names it no more, dials through it
/// no more, and refuses it at its next handshake.
pub(super) async fn remap<S: Store>(iroh: &iroh::Endpoint, relaying: &Relaying, members: &InUse<S>, serves: &Option<RelayUrl>) {
    {
        let mut mapped = relaying.mapped.lock().await;
        let home = relaying.home();
        for url in mapped.iter().filter(|url| !home.contains(url)).filter_map(theirs) {
            iroh.remove_relay(&url).await;
        }
        for url in home.iter().filter(|url| !mapped.contains(url)).filter_map(theirs) {
            iroh.insert_relay(url.clone(), Arc::new(RelayConfig::from(url))).await;
        }
        *mapped = home;
    }
    members.place(&super::endpoint::place_of(&iroh.addr(), relaying, serves));
}

/// Publishes each report of the transport's, `reports`, as `relaying` shows it, to `published`, until
/// the endpoint is gone; the endpoint stops it when it closes, which ends every subscription (FR-018).
pub(super) async fn report(mut reports: impl Watcher<Value = Option<NetReport>>, relaying: Arc<Relaying>, published: watch::Sender<Option<Report>>) {
    loop {
        if let Some(net) = reports.get() {
            published.send_replace(Some(relaying.report_of(&net)));
        }
        if reports.updated().await.is_err() {
            return;
        }
    }
}

/// What the announcing task needs.
pub(super) struct Announcing<S: Store> {
    /// The transport's endpoint.
    pub(super) iroh: iroh::Endpoint,
    /// The relays.
    pub(super) relaying: Arc<Relaying>,
    /// The members' table, as the endpoint uses it.
    pub(super) members: InUse<S>,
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
    let Some(url) = announcing.relaying.withdraw(key) else {
        return false;
    };
    remap(&announcing.iroh, &announcing.relaying, &announcing.members, &announcing.serves).await;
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
        Ok(false) => {}
        Ok(true) => {
            remap(&announcing.iroh, &announcing.relaying, &announcing.members, &announcing.serves).await;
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
