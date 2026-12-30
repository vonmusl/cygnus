//! Revocation lists (spec 003, FR-016): a signer that holds the role `lists` signing, for its network,
//! the keys and links it revokes.
//!
//! [`Signer::revoke`] checks [`Revocations`] against spec 003's tables and the signer's own path, in the
//! order a reader learns them, each refusal an [`Error`] that names it; writes the list in CBOR's
//! deterministic encoding, a claim of no entry left out; signs it; and gives it only once a policy of
//! that network in `cygnus-core` would take it. A list of no entry is made too: it ends what its signer
//! revoked before.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use cygnus_core::access::{Access, MAX_ENTRIES, MAX_LIST, RevocationList};
use cygnus_core::chain::{LinkId, Role, MAX_CHAIN};
use cygnus_core::identity::PublicKey;
use cygnus_core::lists::Blacklist;
use cygnus_core::order::Order;

use crate::cbor::{self, encoded};
use crate::key;
#[cfg(test)]
use crate::key::KeyPair;
use crate::link::Signer;
use crate::Error;

/// The type of a revocation list, in its protected header.
const TYPE: &str = "cygnus-revocations-v1";
/// The claim of the network's root key.
const NETWORK: &str = "cy-network";
/// The claim of the order.
const ORDER: &str = "cy-order";
/// The claim of the keys revoked.
const KEYS: &str = "cy-keys";
/// The claim of the links revoked.
const LINKS: &str = "cy-links";
/// The claim of the signer's chain.
const CHAIN: &str = "cy-chain";

/// What a revocation list says: for the network of a root key, of an order its signer gives it, the
/// keys and the links it revokes, each in the order given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Revocations {
    /// The network's root key.
    pub network: PublicKey,
    /// The list's order: a list of its signer replaces one of a smaller order.
    pub order: Order,
    /// The keys revoked.
    pub keys: Vec<PublicKey>,
    /// The links revoked, by their identifiers.
    pub links: Vec<LinkId>,
}

impl Signer {
    /// The revocation list `revocations` says, signed by this signer.
    pub fn revoke(&self, revocations: &Revocations) -> Result<RevocationList, Error> {
        let signer = self.key().public_key();
        let refused = |reason: String| Err(Error::Signer { signer, reason });
        if self.own_link().is_none() {
            return refused("an authority signs no list: it presents no chain, so no link grants it the role lists".to_string());
        }
        match self.chain().validate(&signer, &revocations.network, MAX_CHAIN as u8) {
            Err(why) => return refused(format!("its chain does not reach the network's root, {}: {why}", revocations.network)),
            Ok(path) if !path.roles().contains(Role::Lists) => return refused("its link does not grant it the role lists".to_string()),
            Ok(_) => {}
        }
        entries(self, revocations)?;
        let payload = payload(self.chain().to_bytes().as_slice(), revocations);
        let found = cbor::sign1_len(TYPE, &payload);
        if found > MAX_LIST {
            return Err(Error::ListTooLarge { found });
        }
        let bytes = cbor::sign1(self.key(), TYPE, &payload);
        Access::new(revocations.network, Vec::new(), Vec::new(), Blacklist::default()).judge_list(&bytes).map_err(Error::Judged)?;
        RevocationList::from_bytes(&bytes).map_err(Error::Judged)
    }
}

/// Whether the entries of `revocations` are ones `signer` may sign (spec 003, FR-015): at most 1 024,
/// each once, every key one `cygnus-core` takes, and none on the signer's own path — its key, the
/// network's root, an issuer on its chain, a link of its chain.
fn entries(signer: &Signer, revocations: &Revocations) -> Result<(), Error> {
    let (keys, links) = (&revocations.keys, &revocations.links);
    let found = keys.len() + links.len();
    if found > MAX_ENTRIES {
        return Err(Error::Entries { found });
    }
    if let Some((_, key)) = keys.iter().enumerate().find(|(at, key)| keys[..*at].contains(key)) {
        return Err(Error::Twice { what: format!("the key {key}") });
    }
    if let Some((_, id)) = links.iter().enumerate().find(|(at, id)| links[..*at].contains(id)) {
        return Err(Error::Twice { what: format!("the link {id}") });
    }
    for key in keys {
        key::checked(key.to_bytes())?;
    }
    let own = signer.key().public_key();
    let path = signer.chain().links();
    let on_path = |key: &PublicKey| {
        if *key == own {
            Some("its own key")
        } else if *key == revocations.network {
            Some("the network's root")
        } else if path.iter().any(|link| link.issuer() == *key) {
            Some("an issuer on its chain")
        } else {
            None
        }
    };
    if let Some((key, what)) = keys.iter().find_map(|key| on_path(key).map(|what| (key, what))) {
        return Err(Error::OwnPath { entry: format!("the key {key}"), what });
    }
    if let Some(id) = links.iter().find(|id| path.iter().any(|link| link.id() == **id)) {
        return Err(Error::OwnPath { entry: format!("the link {id}"), what: "a link of its chain" });
    }
    Ok(())
}

/// The list `revocations` says, signed by `key` presenting the chain of the bytes `chain`, in its
/// bytes. Nothing is checked: [`Signer::revoke`] checks, and the tests make lists it refuses to prove
/// the writer.
#[cfg(test)]
pub(crate) fn signed(key: &KeyPair, chain: &[u8], revocations: &Revocations) -> Vec<u8> {
    cbor::sign1(key, TYPE, &payload(chain, revocations))
}

/// The claims of the list `revocations` says, its signer presenting the chain of the bytes `chain`:
/// the claims of spec 003's table, a claim of no entry left out.
fn payload(chain: &[u8], revocations: &Revocations) -> Vec<u8> {
    let text = |name: &str| encoded(|out| cbor::text(out, name));
    let mut claims = vec![
        (text(NETWORK), encoded(|value| cbor::bytes(value, &revocations.network.to_bytes()))),
        (
            text(ORDER),
            encoded(|value| {
                cbor::array(value, 2);
                cbor::unsigned(value, revocations.order.epoch);
                cbor::unsigned(value, revocations.order.count);
            }),
        ),
        (text(CHAIN), encoded(|value| cbor::bytes(value, chain))),
    ];
    if !revocations.keys.is_empty() {
        claims.push((
            text(KEYS),
            encoded(|value| {
                cbor::array(value, revocations.keys.len());
                for key in &revocations.keys {
                    cbor::bytes(value, &key.to_bytes());
                }
            }),
        ));
    }
    if !revocations.links.is_empty() {
        claims.push((
            text(LINKS),
            encoded(|value| {
                cbor::array(value, revocations.links.len());
                for id in &revocations.links {
                    cbor::bytes(value, &id.to_bytes());
                }
            }),
        ));
    }
    encoded(|out| cbor::map(out, claims))
}
