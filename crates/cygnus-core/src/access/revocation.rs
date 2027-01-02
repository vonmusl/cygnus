//! # Revocation lists: a network's signed revocations (spec 003, FR-004, FR-010).
//!
//! A key the network's root granted the role `lists` signs a [`RevocationList`]: the keys and the link
//! identifiers it revokes, the network it is for, an [`Order`] its signer states, and the signer's own
//! chain. It is a COSE_Sign1 message like a link (`crate::cose`), of its own type,
//! `cygnus-revocations-v1`, so a signature for one never passes as the other. A list is read whole and
//! strictly, bounded before any signature is checked; then its signature is verified under its chain's
//! leaf, and the policy checks the rest: the network, the role, nothing on the signer's own path
//! revoked — its own key, the root, an issuer of its chain, a link of it: a list cannot revoke what its
//! authority comes from (spec 003, FR-015) —, the order newer than the list that signer signed before.
//!
//! cygnus keeps the newest list of each signer, at most [`MAX_SIGNERS`]: independent signers' orders
//! cannot be compared, so each signer's list replaces only its own. The revocations in force are the
//! application's blacklist and the entries of every held list whose signer's chain holds no key and no
//! link that the blacklist or any held list revokes — a stolen list key is shut out by revoking it,
//! from the application or from another signer, and two signers that revoke each other both count for
//! nothing. The set checked against is every held list's entries, whether those lists count or not, so
//! the result never depends on the order the lists arrived in.
//!
//! The order is two numbers compared first by first; cygnus gives them no meaning. A signer's tooling
//! may write an epoch it raises at each start and a count it keeps, or a time and a count.
//!
//! Pure: no lock, no clock, no I/O, on `core` and `alloc` (constitution, Principle XV).

#![warn(clippy::std_instead_of_core, clippy::std_instead_of_alloc)]

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use super::Error;
use crate::chain::{Chain, LinkId, Role, MAX_CHAIN};
use crate::cose::cbor::Value;
use crate::cose::{self, Kind};
use crate::identity::PublicKey;
use crate::lists::Blacklist;
use crate::order::Order;

/// The most keys and links one list may revoke, together.
pub const MAX_ENTRIES: usize = 1024;

/// The most bytes a list may be.
pub const MAX_LIST: usize = 40960;

/// The most signers whose lists a policy holds.
pub const MAX_SIGNERS: usize = 16;

/// The type a list's protected header names (RFC 9596).
const TYPE: Kind = Kind { name: "cygnus-revocations-v1", wrong: "the type is not cygnus-revocations-v1" };

/// The claim of the network's root key.
const NETWORK: &str = "cy-network";

/// The claim of the order.
const ORDER: &str = "cy-order";

/// The claim of the revoked keys.
const KEYS: &str = "cy-keys";

/// The claim of the revoked links.
const LINKS: &str = "cy-links";

/// The claim of the signer's chain.
const CHAIN: &str = "cy-chain";

/// The length of a key.
const KEY: usize = 32;

/// The length of a link's identifier.
const ID: usize = 16;

/// A key or a link revoked: what a refusal names.
///
/// A later release may add a kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Revocation {
    /// A revoked key.
    Key(PublicKey),
    /// A revoked link.
    Link(LinkId),
}

impl fmt::Display for Revocation {
    /// What is revoked, named.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Revocation::Key(key) => write!(f, "the key of node {}", key),
            Revocation::Link(link) => write!(f, "the link {link}"),
        }
    }
}

/// The first key or link of `chain` presented by `key` that `revoked` holds: the key, then each link and
/// the key that signed it, leaf first — every one of them verified before any policy is asked.
pub(crate) fn revoked_in(revoked: &Blacklist, key: &PublicKey, chain: &Chain) -> Option<Revocation> {
    if revoked.contains(key) {
        return Some(Revocation::Key(*key));
    }
    for link in chain.links() {
        if revoked.contains_link(&link.id()) {
            return Some(Revocation::Link(link.id()));
        }
        if revoked.contains(&link.issuer()) {
            return Some(Revocation::Key(link.issuer()));
        }
    }
    None
}

/// A network's revocation list, read and its signature verified.
#[derive(Clone, PartialEq, Eq)]
pub struct RevocationList {
    /// Its bytes, as read.
    bytes: Vec<u8>,
    /// The network's root key.
    network: PublicKey,
    /// Its order.
    order: Order,
    /// The keys it revokes.
    keys: Vec<PublicKey>,
    /// The links it revokes.
    links: Vec<LinkId>,
    /// The signer's chain, its leaf the signer.
    chain: Chain,
}

impl fmt::Debug for RevocationList {
    /// The network, the signer, the order and the sizes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevocationList")
            .field("network", &self.network)
            .field("signer", &self.chain.leaf())
            .field("order", &self.order)
            .field("keys", &self.keys.len())
            .field("links", &self.links.len())
            .finish()
    }
}

/// The claims of a list, read and kept.
struct Claims<'a> {
    /// The network's root key.
    network: PublicKey,
    /// The order.
    order: Order,
    /// The revoked keys.
    keys: Vec<PublicKey>,
    /// The revoked links.
    links: Vec<LinkId>,
    /// The signer's chain's bytes.
    chain: &'a [u8],
}

/// The `N` bytes of the byte string `value`.
fn fixed<const N: usize>(value: &Value<'_>, wrong: &'static str) -> Result<[u8; N], &'static str> {
    let Value::Bytes(bytes) = value else {
        return Err("it is not a byte string");
    };
    <[u8; N]>::try_from(*bytes).map_err(|_| wrong)
}

/// The two numbers of the order `value`: an array of two unsigned integers.
fn order_of(value: &Value<'_>) -> Result<Order, &'static str> {
    match value {
        Value::Array(items) => match items.as_slice() {
            [Value::Unsigned(epoch), Value::Unsigned(count)] => Ok(Order { epoch: *epoch, count: *count }),
            _ => Err("it is not two unsigned integers"),
        },
        _ => Err("it is not an array"),
    }
}

/// The entries of the list `value`, each `N` bytes made into a `T` by `make`: an array, not empty — an
/// empty list is left out —, each entry once, the whole within the bound on entries. Twins are found in
/// a sorted copy, so a full list costs `n log n` comparisons, not `n²`.
fn entries_of<const N: usize, T: Ord + Copy>(value: &Value<'_>, wrong: &'static str, make: fn([u8; N]) -> T) -> Result<Vec<T>, &'static str> {
    let Value::Array(items) = value else {
        return Err("it is not an array");
    };
    if items.is_empty() {
        return Err("it is empty, and an empty list is left out");
    }
    if items.len() > MAX_ENTRIES {
        return Err("it holds more than 1 024 entries");
    }
    let entries = items.iter().map(|item| fixed::<N>(item, wrong).map(make)).collect::<Result<Vec<T>, _>>()?;
    let mut sorted = entries.clone();
    sorted.sort_unstable();
    if sorted.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err("an entry is there twice");
    }
    Ok(entries)
}

/// The claims of the map `value`, each read by its row of the table *The bytes of a revocation list*,
/// and any other claim refused. The network, the order and the chain are always there; the keys and the
/// links only when the list revokes some. An error names the claim and why.
fn claims_of<'a>(value: &Value<'a>) -> Result<Claims<'a>, (String, &'static str)> {
    let Value::Map(entries) = value else {
        return Err(("set".to_string(), "the claims are not a map"));
    };
    let (mut network, mut order, mut chain) = (None, None, None);
    let (mut keys, mut links) = (Vec::new(), Vec::new());
    for (key, value) in entries {
        let named = |reason| (match key {
            Value::Text(text) => (*text).to_string(),
            _ => "of a key that is not a text".to_string(),
        }, reason);
        match key {
            Value::Text(NETWORK) => network = Some(PublicKey::from_bytes(fixed::<KEY>(value, "it is not 32 bytes").map_err(named)?)),
            Value::Text(ORDER) => order = Some(order_of(value).map_err(named)?),
            Value::Text(KEYS) => keys = entries_of::<KEY, _>(value, "a key is not 32 bytes", PublicKey::from_bytes).map_err(named)?,
            Value::Text(LINKS) => links = entries_of::<ID, _>(value, "a link's identifier is not 16 bytes", LinkId::from_bytes).map_err(named)?,
            Value::Text(CHAIN) => match value {
                Value::Bytes(bytes) => chain = Some(*bytes),
                _ => return Err(named("it is not a byte string")),
            },
            _ => return Err(named("the specification does not name it, and every claim is critical")),
        }
    }
    let missing = |claim: &str| (claim.to_string(), "it is missing");
    let (network, order, chain) = (network.ok_or_else(|| missing(NETWORK))?, order.ok_or_else(|| missing(ORDER))?, chain.ok_or_else(|| missing(CHAIN))?);
    if keys.len() + links.len() > MAX_ENTRIES {
        return Err((LINKS.to_string(), "with the keys, it holds more than 1 024 entries"));
    }
    Ok(Claims { network, order, keys, links, chain })
}

/// The key that signed a list of the checked `chain`: its leaf, which a list always has.
fn signer_of(chain: &Chain) -> PublicKey {
    chain.links()[0].subject()
}

/// The first entry of `list` on its own signer's path, and what it is there (spec 003, FR-015): the
/// signer's key, the root of the network `network`, the key of an issuer on the signer's chain, or a
/// link of that chain. Nothing a list's authority comes from can be revoked by that list: a key above a
/// list key is revoked by a list of another signer, or by the application's blacklist.
fn own_path(list: &RevocationList, signer: &PublicKey, network: &PublicKey) -> Option<(Revocation, &'static str)> {
    let key = |key: &PublicKey| {
        if key == signer {
            Some("its own signer")
        } else if key == network {
            Some("the network's root")
        } else if list.chain.links().iter().any(|link| link.issuer() == *key) {
            Some("an issuer on its signer's chain")
        } else {
            None
        }
    };
    let keys = list.keys.iter().find_map(|revoked| key(revoked).map(|what| (Revocation::Key(*revoked), what)));
    keys.or_else(|| {
        let ids = list.chain.links().iter().map(|link| link.id());
        list.links.iter().find(|revoked| ids.clone().any(|id| id == **revoked)).map(|revoked| (Revocation::Link(*revoked), "a link of its signer's chain"))
    })
}

impl RevocationList {
    /// The list of `bytes`, read whole and strictly, in this order: its bound; the envelope and its
    /// headers, exactly cygnus's; the claims, each known and in its bounds; every key one cygnus
    /// accepts; the signer's chain, read, its links each verified; the signature, strictly, under the
    /// chain's leaf. Whether the list counts for a network is the policy's to judge.
    pub fn from_bytes(bytes: &[u8]) -> Result<RevocationList, Error> {
        if bytes.len() > MAX_LIST {
            return Err(Error::ListTooLarge { found: bytes.len() });
        }
        let fault = |fault| match fault {
            cose::Fault::Encoding(part, reason) => Error::ListEncoding { part, reason },
            cose::Fault::Shape(reason) => Error::ListShape { reason },
            cose::Fault::Header(reason) => Error::ListHeader { reason },
        };
        let opened = cose::open(bytes, &TYPE).map_err(fault)?;
        let claims = claims_of(&opened.claims).map_err(|(claim, reason)| Error::ListClaim { claim, reason })?;
        let signature = opened.signature().map_err(fault)?;
        if let Some(reason) = claims.network.refusal() {
            return Err(Error::ListKey { which: "network's root key", reason });
        }
        if let Some(reason) = claims.keys.iter().find_map(PublicKey::refusal) {
            return Err(Error::ListKey { which: "revoked key", reason });
        }
        let chain = Chain::from_bytes(claims.chain).map_err(|source| Error::ListChain { source })?;
        chain.check().map_err(|source| Error::ListChain { source })?;
        let Some(signer) = chain.leaf() else {
            return Err(Error::ListClaim { claim: CHAIN.to_string(), reason: "it holds no link, and a list's signer is granted the role lists by one" });
        };
        if !signer.verifies(&opened.signed(), &signature) {
            return Err(Error::ListSignature { signer });
        }
        let Claims { network, order, keys, links, .. } = claims;
        Ok(RevocationList { bytes: bytes.to_vec(), network, order, keys, links, chain })
    }

    /// Its bytes, as read.
    pub fn to_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The network's root key it names.
    pub fn network(&self) -> PublicKey {
        self.network
    }

    /// The order its signer states.
    pub fn order(&self) -> Order {
        self.order
    }

    /// The keys it revokes.
    pub fn keys(&self) -> &[PublicKey] {
        &self.keys
    }

    /// The links it revokes.
    pub fn links(&self) -> &[LinkId] {
        &self.links
    }

    /// The key that signed it: its chain's leaf.
    pub fn signer(&self) -> PublicKey {
        signer_of(&self.chain)
    }

    /// The signer's chain.
    pub fn chain(&self) -> &Chain {
        &self.chain
    }
}

/// The lists a policy holds: the newest of each signer, at most [`MAX_SIGNERS`].
#[derive(Clone, Debug, Default)]
pub(crate) struct Held(Vec<RevocationList>);

impl Held {
    /// The lists held.
    pub(crate) fn lists(&self) -> &[RevocationList] {
        &self.0
    }

    /// `blacklist` with every entry of the lists `lists` added.
    fn joined<'a>(blacklist: &Blacklist, lists: impl Iterator<Item = &'a RevocationList> + Clone) -> Blacklist {
        let keys = blacklist.keys().chain(lists.clone().flat_map(|list| list.keys.iter())).copied();
        let links = blacklist.links().chain(lists.flat_map(|list| list.links.iter())).copied();
        Blacklist::new(keys, links)
    }

    /// The revocations in force over the application's `blacklist` (FR-010), in one pass whatever the
    /// order the lists arrived in: a list whose signer's chain holds something the blacklist revokes says
    /// nothing at all; the entries of every other list are heard; and the lists that count are those
    /// whose signer's chain holds nothing the blacklist or a heard list revokes — so two signers that
    /// revoke each other both count for nothing. A list never names its own signer's path: it is refused
    /// before it is held ([`Held::place`]).
    pub(crate) fn in_force(&self, blacklist: &Blacklist) -> Blacklist {
        let unrevoked = |by: &Blacklist, list: &&RevocationList| revoked_in(by, &signer_of(&list.chain), &list.chain).is_none();
        let heard = Held::joined(blacklist, self.0.iter().filter(|list| unrevoked(blacklist, list)));
        Held::joined(blacklist, self.0.iter().filter(|list| unrevoked(&heard, list)))
    }

    /// Where `list` goes among the lists held for the network of root `network`: in place of its
    /// signer's held list, or beside the others (`None`). It is refused when it names another network,
    /// when its signer is not granted `lists` by a chain to the root, when it revokes anything on its
    /// own signer's path (FR-015, [`own_path`]), when it is not newer than the list
    /// its signer signed before, or when it would be a seventeenth signer's (FR-010). Whether its signer
    /// is revoked is not asked here but at every count ([`Held::in_force`]), so every node holding the
    /// same lists counts them alike.
    pub(crate) fn place(&self, list: &RevocationList, network: &PublicKey) -> Result<Option<usize>, Error> {
        if list.network != *network {
            return Err(Error::ListNetwork { named: list.network, ours: *network });
        }
        let signer = signer_of(&list.chain);
        match list.chain.validate(&signer, network, MAX_CHAIN as u8) {
            Err(why) => return Err(Error::ListSigner { signer, why: why.to_string() }),
            Ok(path) if !path.roles().contains(Role::Lists) => {
                return Err(Error::ListSigner { signer, why: "its link does not grant it the role lists".to_string() });
            }
            Ok(_) => {}
        }
        if let Some((entry, what)) = own_path(list, &signer, network) {
            return Err(Error::ListOwnPath { signer, entry, what });
        }
        match self.0.iter().position(|held| signer_of(&held.chain) == signer) {
            Some(place) if list.order <= self.0[place].order => Err(Error::ListNotNewer { signer, held: self.0[place].order, given: list.order }),
            Some(place) => Ok(Some(place)),
            None if self.0.len() >= MAX_SIGNERS => Err(Error::ListSigners { signer }),
            None => Ok(None),
        }
    }

    /// Takes `list` for the network of root `network`, where [`Held::place`] puts it: it replaces its
    /// signer's list, or joins the others.
    pub(crate) fn take(&mut self, list: RevocationList, network: &PublicKey) -> Result<(), Error> {
        match self.place(&list, network)? {
            Some(place) => self.0[place] = list,
            None => self.0.push(list),
        }
        Ok(())
    }
}
