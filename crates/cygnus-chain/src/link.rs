//! Links (spec 002, FR-015): a signer's key pair and its chain, signing a subject's key with what it
//! states.
//!
//! A [`Signer`] is a key pair with the chain it presents, checked once as it is made: an authority's is
//! empty, any other's validates against the key at its top. [`Signer::issue`] then checks a
//! [`Statement`] against the tables of spec 002 and what the signer's own link lets it grant, in the
//! order a reader learns them, each refusal an [`Error`] that names it; writes the link in CBOR's
//! deterministic encoding; signs it; and gives the subject's chain — the new link, then the signer's —
//! only once `cygnus-core` validates it against the key at its top.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use cygnus_core::chain::{Chain, Link, LinkId, Role, MAX_CHAIN, MAX_CHAIN_BYTES, MAX_DEPTH, MAX_GROUP, MAX_GROUPS, MAX_LINK};
use cygnus_core::identity::PublicKey;
use cygnus_core::random::Random;

use crate::cbor::{self, encoded};
use crate::key::{self, KeyPair};
use crate::Error;

/// The type of a link, in its protected header.
const TYPE: &str = "cygnus-link-v2";
/// The claim of a link's identifier (RFC 8392, `cti`).
const IDENTIFIER: u64 = 7;
/// The claim of the subject's key (RFC 8747, `cnf`).
const CONFIRMATION: u64 = 8;
/// The COSE_Key under `cnf`.
const COSE_KEY: u64 = 1;
/// The claim of the issuer's key.
const ISSUER: &str = "cy-issuer";
/// The claim of the roles.
const ROLES: &str = "cy-roles";
/// The claim of the groups.
const GROUPS: &str = "cy-groups";
/// The claim of an issuer's depth.
const DEPTH: &str = "cy-depth";
/// The claim of what an issuer may grant.
const GRANTS: &str = "cy-grants";

/// The claim of the application's own.
const APP: &str = "cy-app";
/// The roles an issuer may grant, in its grants.
const GRANT_ROLES: &str = "roles";
/// The groups an issuer may grant, in its grants.
const GRANT_GROUPS: &str = "groups";
/// The length of a link's identifier.
pub const ID: usize = 16;

/// Every role, in the order a link names them.
const ROLE_ORDER: [Role; 4] = [Role::Member, Role::Relay, Role::Issuer, Role::Lists];

/// What a link states of its subject: the roles and groups it holds, for an issuer what it may issue
/// below it, and a claim of the application's own. A role or group named twice is refused, not merged.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Statement {
    /// The roles the subject holds; a link names them in the order member, relay, issuer, lists.
    pub roles: Vec<Role>,
    /// The groups the subject holds, in the order given: at most 16, each 1 to 64 bytes.
    pub groups: Vec<String>,
    /// What the subject may issue below it: there exactly when the roles hold `issuer`.
    pub issuing: Option<Issuing>,
    /// The application's claim, written as given (spec 002, FR-017): bytes `cygnus-core` carries and
    /// never reads, which the validated path gives back, one per link (FR-016) — `cygnus-vpn`'s grants
    /// of addresses and routes among them. Bounded only by the link's 1 024 bytes, with the rest.
    pub app: Option<Vec<u8>>,
}

impl Statement {
    /// A member, of no group: what `scripts/chain.sh` states when given no option.
    pub fn member() -> Statement {
        Statement { roles: vec![Role::Member], ..Statement::default() }
    }
}

/// What an issuer may issue below it: how many links may follow below its own, and the roles and
/// groups it may grant.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Issuing {
    /// How many links may follow below the issuer's own: 1 to 3.
    pub depth: u8,
    /// The roles it may grant.
    pub roles: Vec<Role>,
    /// The groups it may grant, in the order given.
    pub groups: Vec<String>,
}

/// A key pair and the chain it presents, checked once: what signs links and revocation lists.
#[derive(Debug)]
pub struct Signer {
    key: KeyPair,
    chain: Chain,
    top: PublicKey,
}

impl Signer {
    /// The signer of `key` presenting `chain`: empty for an authority, whose own key is the top;
    /// otherwise a chain whose leaf is `key`'s public key and which validates against the key at its
    /// top.
    pub fn new(key: KeyPair, chain: Chain) -> Result<Signer, Error> {
        let top = chain.root().unwrap_or(key.public_key());
        chain.validate(&key.public_key(), &top, MAX_CHAIN as u8).map_err(Error::SignerChain)?;
        Ok(Signer { key, chain, top })
    }

    /// The signer's key pair.
    pub fn key(&self) -> &KeyPair {
        &self.key
    }

    /// The chain the signer presents.
    pub fn chain(&self) -> &Chain {
        &self.chain
    }

    /// The key at the top of the signer's chain: its own, for an authority.
    pub fn top(&self) -> PublicKey {
        self.top
    }

    /// The key pair and the chain.
    pub fn into_parts(self) -> (KeyPair, Chain) {
        (self.key, self.chain)
    }

    /// The signer's own link, when it is not an authority.
    pub(crate) fn own_link(&self) -> Option<&Link> {
        self.chain.links().first()
    }

    /// The chain of `subject`, headed by a link of this signer that states `statement`, its identifier
    /// 16 bytes `random` draws — the application's backend.
    pub fn issue<R: Random + ?Sized>(&self, random: &R, subject: PublicKey, statement: &Statement) -> Result<Chain, Error> {
        let mut id = [0u8; ID];
        random.fill(&mut id).map_err(Error::Random)?;
        self.issue_with_id(LinkId::from_bytes(id), subject, statement)
    }

    /// The chain of `subject`, headed by a link of this signer that states `statement`, of the
    /// identifier `id`.
    pub fn issue_with_id(&self, id: LinkId, subject: PublicKey, statement: &Statement) -> Result<Chain, Error> {
        if subject == self.key.public_key() {
            return Err(Error::IssuerItself { key: subject });
        }
        let subject = key::checked(subject.to_bytes())?;
        stated(statement)?;
        if let Some(own) = self.own_link() {
            granted(own, statement)?;
        }
        let payload = payload(&self.key.public_key(), id, &subject, statement);
        self.bounded(cbor::sign1_len(TYPE, &payload))?;
        let bytes = cbor::sign1(&self.key, TYPE, &payload);
        let link = Link::from_bytes(&bytes).map_err(Error::Refused)?;
        let chain = Chain::new(core::iter::once(link).chain(self.chain.links().iter().cloned()).collect()).map_err(Error::Refused)?;
        chain.validate(&subject, &self.top, MAX_CHAIN as u8).map_err(Error::Refused)?;
        Ok(chain)
    }

    /// Whether a link of `len` bytes, heading this signer's chain, keeps to the bounds of spec 002: the
    /// link within 1 024 bytes, the chain within four links and 4 096 bytes. Through a chain
    /// [`Signer::new`] validated, the issuer's own grants already keep the chain within four links and,
    /// every link being within its bound, within 4 096 bytes; the bounds are checked all the same.
    fn bounded(&self, len: usize) -> Result<(), Error> {
        if len > MAX_LINK {
            return Err(Error::LinkTooLarge { found: len });
        }
        let links = 1 + self.chain.links().len();
        if links > MAX_CHAIN {
            return Err(Error::ChainTooLong { found: links });
        }
        let found = self.chain.to_bytes().len() + len;
        if found > MAX_CHAIN_BYTES {
            return Err(Error::ChainTooLarge { found });
        }
        Ok(())
    }
}

/// Whether `statement` is one the tables of spec 002 let a link state, whoever signs it: each role
/// and group once, groups of 1 to 64 bytes and at most 16, a depth of 1 to 3 exactly when the roles
/// hold `issuer`, and what an issuer may grant held to the same bounds.
fn stated(statement: &Statement) -> Result<(), Error> {
    once_each(&statement.roles, |role| format!("the role {role}"))?;
    groups(&statement.groups)?;
    let issues = statement.roles.contains(&Role::Issuer);
    match (&statement.issuing, issues) {
        (None, false) => Ok(()),
        (None, true) => Err(Error::Issuing { reason: "the role issuer needs a depth" }),
        (Some(_), false) => Err(Error::Issuing { reason: "a depth and grants need the role issuer" }),
        (Some(issuing), true) => {
            if !(1..=MAX_DEPTH).contains(&issuing.depth) {
                return Err(Error::Depth { depth: issuing.depth });
            }
            once_each(&issuing.roles, |role| format!("the grant of the role {role}"))?;
            groups(&issuing.groups)
        }
    }
}

/// Whether `statement` grants nothing beyond what the signer's own link `own` lets it grant
/// (spec 002, FR-012, FR-013): the role `issuer`, a depth below its own, and every role and group —
/// held or granted — among its grants.
fn granted(own: &Link, statement: &Statement) -> Result<(), Error> {
    let Some(depth) = own.depth().filter(|_| own.roles().contains(Role::Issuer)) else {
        return Err(Error::NotIssuer { key: own.subject() });
    };
    let may = own.grants();
    let beyond = |what: String| Err(Error::Beyond { what });
    if let Some(role) = statement.roles.iter().find(|role| !may.roles().contains(**role)) {
        return beyond(format!("the role {role}"));
    }
    if let Some(group) = statement.groups.iter().find(|group| !may.groups().contains(group)) {
        return beyond(format!("the group {group}"));
    }
    let Some(issuing) = &statement.issuing else {
        return Ok(());
    };
    if let Some(role) = issuing.roles.iter().find(|role| !may.roles().contains(**role)) {
        return beyond(format!("the grant of the role {role}"));
    }
    if let Some(group) = issuing.groups.iter().find(|group| !may.groups().contains(group)) {
        return beyond(format!("the grant of the group {group}"));
    }
    if issuing.depth >= depth {
        return beyond(format!("the depth {}, not less than its issuer's {depth}", issuing.depth));
    }
    Ok(())
}

/// Whether every item of `items` is there once; the first one twice named by `name`.
fn once_each<T: PartialEq>(items: &[T], name: impl Fn(&T) -> String) -> Result<(), Error> {
    match items.iter().enumerate().find(|(at, item)| items[..*at].contains(item)) {
        Some((_, item)) => Err(Error::Twice { what: name(item) }),
        None => Ok(()),
    }
}

/// Whether `groups` holds at most 16 groups, each once and of 1 to 64 bytes.
fn groups(groups: &[String]) -> Result<(), Error> {
    if groups.len() > MAX_GROUPS {
        return Err(Error::Groups { found: groups.len() });
    }
    if let Some(group) = groups.iter().find(|group| group.is_empty() || group.len() > MAX_GROUP) {
        return Err(Error::Group { group: group.clone() });
    }
    once_each(groups, |group| format!("the group {group}"))
}

/// The names of the roles `roles` holds, in the order a link names them.
fn ordered(roles: &[Role]) -> Vec<&'static str> {
    ROLE_ORDER.into_iter().filter(|role| roles.contains(role)).map(Role::name).collect()
}

/// The link of `key` for `subject`, of the identifier `id`, stating `statement`, in its bytes, signed.
/// Nothing is checked: [`stated`] and [`granted`] are the checks, and the tests make links the checks
/// refuse to prove the writer.
#[cfg(test)]
pub(crate) fn signed(key: &KeyPair, id: LinkId, subject: &PublicKey, statement: &Statement) -> Vec<u8> {
    cbor::sign1(key, TYPE, &payload(&key.public_key(), id, subject, statement))
}

/// The claims of the link of `issuer` for `subject`, of the identifier `id`, stating `statement`: the
/// claims of spec 002's table, those of nothing left out.
fn payload(issuer: &PublicKey, id: LinkId, subject: &PublicKey, statement: &Statement) -> Vec<u8> {
    let text = |name: &str| encoded(|out| cbor::text(out, name));
    let cose_key = encoded(|out| {
        cbor::map(
            out,
            vec![
                (encoded(|key| cbor::unsigned(key, 1)), encoded(|value| cbor::unsigned(value, 1))),
                (encoded(|key| cbor::negative(key, 0)), encoded(|value| cbor::unsigned(value, 6))),
                (encoded(|key| cbor::negative(key, 1)), encoded(|value| cbor::bytes(value, &subject.to_bytes()))),
            ],
        );
    });
    let mut claims = vec![
        (encoded(|key| cbor::unsigned(key, IDENTIFIER)), encoded(|value| cbor::bytes(value, &id.to_bytes()))),
        (encoded(|key| cbor::unsigned(key, CONFIRMATION)), encoded(|value| cbor::map(value, vec![(encoded(|key| cbor::unsigned(key, COSE_KEY)), cose_key)]))),
        (text(ISSUER), encoded(|value| cbor::bytes(value, &issuer.to_bytes()))),
    ];
    if !statement.roles.is_empty() {
        claims.push((text(ROLES), encoded(|value| cbor::texts(value, ordered(&statement.roles).into_iter()))));
    }
    if !statement.groups.is_empty() {
        claims.push((text(GROUPS), encoded(|value| cbor::texts(value, statement.groups.iter().map(String::as_str)))));
    }
    if let Some(issuing) = &statement.issuing {
        claims.push((text(DEPTH), encoded(|value| cbor::unsigned(value, u64::from(issuing.depth)))));
        let mut grants = Vec::new();
        if !issuing.roles.is_empty() {
            grants.push((text(GRANT_ROLES), encoded(|value| cbor::texts(value, ordered(&issuing.roles).into_iter()))));
        }
        if !issuing.groups.is_empty() {
            grants.push((text(GRANT_GROUPS), encoded(|value| cbor::texts(value, issuing.groups.iter().map(String::as_str)))));
        }
        if !grants.is_empty() {
            claims.push((text(GRANTS), encoded(|value| cbor::map(value, grants))));
        }
    }
    if let Some(app) = &statement.app {
        claims.push((text(APP), encoded(|value| cbor::bytes(value, app))));
    }
    encoded(|out| cbor::map(out, claims))
}
