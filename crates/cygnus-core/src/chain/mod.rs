//! # Chains — links in COSE, each an issuer's statement about a subject's key (spec 002).
//!
//! A network's operator holds an authority's key; a node proves it belongs with a **chain**: up to four
//! [`Link`]s, leaf first. A link is a COSE_Sign1 message (RFC 9052) over CBOR Web Token claims
//! (RFC 8392): the subject's key in a confirmation claim, the issuer's key, the link's identifier, the
//! roles and groups the subject holds, how deep it may issue and what it may grant — for an issuer —,
//! and a claim of the application's own, which cygnus carries and never reads. Its signature is
//! Ed25519, verified strictly, by the issuer's key over COSE's signature structure, whose protected
//! header names the algorithm and the type `cygnus-link-v2`: a signature made for anything else does
//! not verify as a link's.
//!
//! A link is read whole and strictly, before any signature is checked: one form of CBOR, every claim
//! known, every bound kept, both keys ones cygnus accepts, the issuer not the subject. A chain's links
//! must follow on — each one's issuer the next one's subject. [`Chain::check`] verifies every signature
//! with no authority given (FR-010); [`Chain::validate`] finds the path from the leaf to an authority
//! and holds it to the rules of the specification: only a key whose own link grants it the role
//! `issuer` signs below it, no deeper than its depth (FR-012), and no link grants more than its issuer
//! may grant (FR-013). The path gives the keys, the links' identifiers and what the leaf holds (FR-007),
//! and the application's claim of every link on it (FR-016).
//!
//! A link states no time: trust in it ends by revocation, never by age (constitution, Principle V).
//! cygnus never makes a key and never signs a link: chains are made externally.

#![warn(clippy::std_instead_of_core, clippy::std_instead_of_alloc)]

mod armour;

use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::ops::Range;
use core::sync::atomic::{AtomicU8, Ordering as AtomicOrdering};

use crate::cose::cbor::{self, Value};
use crate::cose::{self, Kind};
use crate::identity::PublicKey;

/// The most links a chain may hold (FR-004).
pub const MAX_CHAIN: usize = 4;

/// The most bytes a link may be.
pub const MAX_LINK: usize = 1024;

/// The most bytes a chain may be.
pub const MAX_CHAIN_BYTES: usize = 4096;

/// The most groups a link may name, in what it grants its subject or what it lets it grant.
pub const MAX_GROUPS: usize = 16;

/// The most bytes a group's name may be.
pub const MAX_GROUP: usize = 64;

/// The deepest an issuer may issue: the links that may follow below its own.
pub const MAX_DEPTH: u8 = 3;

/// The type a link's protected header names (RFC 9596).
const TYPE: Kind = Kind { name: "cygnus-link-v2", wrong: "the type is not cygnus-link-v2" };

/// The claim of the link's identifier (RFC 8392, `cti`).
const IDENTIFIER: u64 = 7;

/// The claim of the subject's key (RFC 8747, `cnf`).
const CONFIRMATION: u64 = 8;

/// The claim of the issuer's key.
const ISSUER: &str = "cy-issuer";

/// The claim of the roles the subject holds.
const ROLES: &str = "cy-roles";

/// The claim of the groups the subject holds.
const GROUPS: &str = "cy-groups";

/// The claim of how deep an issuer may issue.
const DEPTH: &str = "cy-depth";

/// The claim of what an issuer may grant.
const GRANTS: &str = "cy-grants";

/// The claim of the application's own, which cygnus carries and never reads.
const APP: &str = "cy-app";

/// The entry of the grants that names roles.
const GRANT_ROLES: &str = "roles";

/// The entry of the grants that names groups.
const GRANT_GROUPS: &str = "groups";

/// The length of a key.
const KEY: usize = 32;

/// The length of a link's identifier.
const ID: usize = 16;

/// What went wrong reading or validating a chain (FR-009). A link's place counts from the leaf, 0.
///
/// A later release may add a kind.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A link over the bound.
    #[error("reading link {place} failed: {found} bytes, over the limit of {MAX_LINK}")]
    LinkTooLarge {
        /// The place of the link.
        place: usize,
        /// Its length.
        found: usize,
    },
    /// A chain over the bound.
    #[error("reading a chain failed: {found} bytes, over the limit of {MAX_CHAIN_BYTES}")]
    ChainTooLarge {
        /// Its length.
        found: usize,
    },
    /// A chain that is not one array of links, in the CBOR cygnus reads.
    #[error("reading a chain failed: {reason}")]
    ChainEncoding {
        /// Why.
        reason: &'static str,
    },
    /// A part of a link that is not in the CBOR cygnus reads: deterministic, definite, of the types a
    /// link uses (FR-011).
    #[error("reading link {place} failed: its {part} is not in the CBOR cygnus reads: {reason}")]
    Encoding {
        /// The place of the link.
        place: usize,
        /// The part: the envelope, the protected header, the claims.
        part: &'static str,
        /// Why.
        reason: &'static str,
    },
    /// A link that is not a COSE_Sign1 message of a header, a payload and a signature of their kinds.
    #[error("reading link {place} failed: {reason}")]
    Shape {
        /// The place of the link.
        place: usize,
        /// Why.
        reason: &'static str,
    },
    /// A link whose headers are not exactly cygnus's: EdDSA, the type `cygnus-link-v2`, nothing
    /// unprotected (FR-011, rule 3).
    #[error("reading link {place} failed: a header is refused: {reason}")]
    Header {
        /// The place of the link.
        place: usize,
        /// Why.
        reason: &'static str,
    },
    /// A claim that is malformed, missing, out of its bounds, or one the specification does not name
    /// (FR-011, rule 6).
    #[error("reading link {place} failed: its claim {claim} is refused: {reason}")]
    Claim {
        /// The place of the link.
        place: usize,
        /// The claim's key.
        claim: String,
        /// Why.
        reason: &'static str,
    },
    /// A key cygnus refuses: not a point Ed25519 accepts, of small order, or naming no node (FR-001,
    /// rule 4).
    #[error("reading link {place} failed: its {which} is refused: {reason}")]
    Key {
        /// The place of the link.
        place: usize,
        /// Which key: the subject's or the issuer's.
        which: &'static str,
        /// Why.
        reason: &'static str,
    },
    /// A link whose issuer is its own subject.
    #[error("reading link {place} failed: its issuer, {key}, is its own subject")]
    IssuerItself {
        /// The place of the link.
        place: usize,
        /// The key.
        key: PublicKey,
    },
    /// A chain of too many links.
    #[error("reading a chain failed: {found} links, over the limit of {MAX_CHAIN}")]
    TooLong {
        /// The number of links.
        found: usize,
    },
    /// Two links of a chain that do not follow on.
    #[error("reading a chain failed: link {place} names node {named} as its issuer, and the next link is node {next}'s")]
    Broken {
        /// The place of the link.
        place: usize,
        /// The node it names as its issuer.
        named: PublicKey,
        /// The subject of the next link.
        next: PublicKey,
    },
    /// A chain's text that is not its armour.
    #[error("reading a chain's text failed: {reason}")]
    Armour {
        /// Why.
        reason: &'static str,
    },
    /// The chain's leaf is not the key it is validated for.
    #[error("validating a chain failed: its leaf is node {leaf}, and it is validated for node {expected}")]
    Leaf {
        /// The node of the leaf.
        leaf: PublicKey,
        /// The node it is validated for.
        expected: PublicKey,
    },
    /// A link's signature does not verify, strictly, under its issuer's key (FR-010, rules 4 and 8).
    #[error("validating a chain failed: the signature of link {place} by node {issuer} does not verify")]
    Signature {
        /// The place of the link.
        place: usize,
        /// The node whose signature it claims to be.
        issuer: PublicKey,
    },
    /// A link signed by a key whose own link does not grant it the role `issuer` (FR-012, rule 1).
    #[error("validating a chain failed: link {place} is signed by node {issuer}, whose own link does not grant it the role issuer")]
    NotIssuer {
        /// The place of the link signed.
        place: usize,
        /// The node that signed it.
        issuer: PublicKey,
    },
    /// An issuer with more links below it than its depth (FR-012, rule 1).
    #[error("validating a chain failed: link {place} lets {depth} links follow below it, and {below} do")]
    TooDeep {
        /// The place of the issuer's link.
        place: usize,
        /// The depth it grants.
        depth: u8,
        /// The links below it.
        below: usize,
    },
    /// A link that grants a role, a group or a depth beyond what its issuer may grant (FR-013, rule 2).
    #[error("validating a chain failed: link {place} grants {what}, beyond what its issuer may grant")]
    Beyond {
        /// The place of the link.
        place: usize,
        /// What it grants beyond.
        what: String,
    },
    /// The chain does not reach the authority within the depth.
    #[error("validating a chain failed: it does not reach the authority, node {authority}, within depth {depth}")]
    Unreached {
        /// The authority's node.
        authority: PublicKey,
        /// The depth allowed.
        depth: u8,
    },
}

/// What a key may do in its network (spec 002, the claims of a link).
///
/// A later release may add a kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Role {
    /// Be a member: connect, and be connected to.
    Member,
    /// Relay members' traffic.
    Relay,
    /// Issue links below its own.
    Issuer,
    /// Sign the network's revocation lists.
    Lists,
}

/// Every role, in the order of their bits.
const ALL_ROLES: [Role; 4] = [Role::Member, Role::Relay, Role::Issuer, Role::Lists];

/// The name of `role` in a link.
fn role_name(role: Role) -> &'static str {
    match role {
        Role::Member => "member",
        Role::Relay => "relay",
        Role::Issuer => "issuer",
        Role::Lists => "lists",
    }
}

/// The role a link names `name`, when it is one.
fn role_named(name: &str) -> Option<Role> {
    match name {
        "member" => Some(Role::Member),
        "relay" => Some(Role::Relay),
        "issuer" => Some(Role::Issuer),
        "lists" => Some(Role::Lists),
        _ => None,
    }
}

/// The bit of `role` in a set of roles.
fn role_bit(role: Role) -> u8 {
    1 << role as u8
}

impl Role {
    /// The role's name in a link: `member`, `relay`, `issuer` or `lists`.
    pub fn name(self) -> &'static str {
        role_name(self)
    }
}

impl fmt::Display for Role {
    /// The role's name in a link.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(role_name(*self))
    }
}

/// A set of roles.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Roles(u8);

impl Roles {
    /// Whether the set holds `role`.
    fn holds(self, role: Role) -> bool {
        self.0 & role_bit(role) != 0
    }

    /// The first role of the set that `other` does not hold.
    fn beyond(self, other: Roles) -> Option<Role> {
        ALL_ROLES.into_iter().find(|role| self.holds(*role) && !other.holds(*role))
    }

    /// Whether the set holds `role`.
    pub fn contains(self, role: Role) -> bool {
        self.holds(role)
    }

    /// Whether the set holds no role.
    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The roles of the set, in the order of [`Role`].
    pub fn iter(self) -> impl Iterator<Item = Role> {
        ALL_ROLES.into_iter().filter(move |role| self.holds(*role))
    }
}

impl fmt::Debug for Roles {
    /// The names of the roles.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(ALL_ROLES.into_iter().filter(|role| self.holds(*role)).map(role_name)).finish()
    }
}

/// What an issuer's link lets it grant below it: roles and groups.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Grants {
    /// The roles.
    roles: Roles,
    /// The groups.
    groups: Vec<String>,
}

impl Grants {
    /// The roles it may grant.
    pub fn roles(&self) -> Roles {
        self.roles
    }

    /// The groups it may grant.
    pub fn groups(&self) -> &[String] {
        &self.groups
    }
}

/// The 16 bytes that name a link, which a revocation names (RFC 8392, `cti`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LinkId([u8; ID]);

impl LinkId {
    /// The identifier of its 16 bytes.
    pub fn from_bytes(bytes: [u8; ID]) -> LinkId {
        LinkId(bytes)
    }

    /// The identifier's 16 bytes.
    pub fn to_bytes(self) -> [u8; ID] {
        self.0
    }
}

impl fmt::Display for LinkId {
    /// The identifier as 32 lowercase hexadecimal digits.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl fmt::Debug for LinkId {
    /// The identifier as 32 lowercase hexadecimal digits.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

/// The claims of a link, read and kept.
#[derive(Clone, PartialEq, Eq)]
struct Claims {
    /// The link's identifier.
    id: LinkId,
    /// The subject's key.
    subject: PublicKey,
    /// The issuer's key.
    issuer: PublicKey,
    /// The roles the subject holds.
    roles: Roles,
    /// The groups the subject holds.
    groups: Vec<String>,
    /// How deep the subject may issue, when it is an issuer.
    depth: Option<u8>,
    /// What the subject may grant, when it is an issuer.
    grants: Grants,
    /// Where the application's claim lies in the link's bytes, when the link carries one: kept as a
    /// range of bytes the link holds already, never copied, never read.
    app: Option<Range<usize>>,
}

/// The Ed25519 key in the 32 bytes of `value`.
fn key_of(value: &Value<'_>) -> Result<PublicKey, &'static str> {
    let Value::Bytes(bytes) = value else {
        return Err("it is not a byte string");
    };
    <[u8; KEY]>::try_from(*bytes).map(PublicKey::from_bytes).map_err(|_| "it is not 32 bytes")
}

/// The subject's key in the confirmation `value`: `{1: {1: 1, -1: 6, -2: key}}`, one COSE key of type
/// OKP on the curve Ed25519 (RFC 8747, RFC 9053), its three entries and no other.
fn subject_of(value: &Value<'_>) -> Result<PublicKey, &'static str> {
    let Value::Map(entries) = value else {
        return Err("it is not a map");
    };
    let [(Value::Unsigned(1), Value::Map(key))] = entries.as_slice() else {
        return Err("it does not hold exactly one COSE key, under 1");
    };
    let [(Value::Unsigned(1), Value::Unsigned(1)), (Value::Negative(0), Value::Unsigned(6)), (Value::Negative(1), bytes)] = key.as_slice() else {
        return Err("its key is not exactly an OKP key (1: 1) on Ed25519 (-1: 6) and its bytes (-2)");
    };
    key_of(bytes)
}

/// The texts of the list `value`: an array of texts, not empty — an empty list is left out —, each
/// once.
fn list<'a>(value: &Value<'a>) -> Result<Vec<&'a str>, &'static str> {
    let Value::Array(items) = value else {
        return Err("it is not an array");
    };
    if items.is_empty() {
        return Err("it is empty, and an empty list is left out");
    }
    let mut texts = Vec::with_capacity(items.len());
    for item in items {
        let Value::Text(text) = item else {
            return Err("an item is not a text");
        };
        if texts.contains(text) {
            return Err("an item is there twice");
        }
        texts.push(*text);
    }
    Ok(texts)
}

/// The roles of the list `value`, each one of the four.
fn roles_of(value: &Value<'_>) -> Result<Roles, &'static str> {
    let mut roles = Roles::default();
    for name in list(value)? {
        roles.0 |= role_bit(role_named(name).ok_or("it names a role other than member, relay, issuer and lists")?);
    }
    Ok(roles)
}

/// The groups of the list `value`: at most 16, each 1 to 64 bytes.
fn groups_of(value: &Value<'_>) -> Result<Vec<String>, &'static str> {
    let groups = list(value)?;
    if groups.len() > MAX_GROUPS {
        return Err("it holds more than 16 groups");
    }
    if groups.iter().any(|group| group.is_empty() || group.len() > MAX_GROUP) {
        return Err("a group is empty or longer than 64 bytes");
    }
    Ok(groups.into_iter().map(str::to_string).collect())
}

/// What the grants `value` let a subject grant: a map of `roles`, `groups` or both, not empty.
fn grants_of(value: &Value<'_>) -> Result<Grants, &'static str> {
    let Value::Map(entries) = value else {
        return Err("it is not a map");
    };
    if entries.is_empty() {
        return Err("it is empty, and empty grants are left out");
    }
    let mut grants = Grants::default();
    for (key, value) in entries {
        match key {
            Value::Text(GRANT_ROLES) => grants.roles = roles_of(value)?,
            Value::Text(GRANT_GROUPS) => grants.groups = groups_of(value)?,
            _ => return Err("it holds an entry other than roles and groups"),
        }
    }
    Ok(grants)
}

/// The depth `value` names: from 1 to 3.
fn depth_of(value: &Value<'_>) -> Result<u8, &'static str> {
    match value {
        Value::Unsigned(depth) if (1..=u64::from(MAX_DEPTH)).contains(depth) => u8::try_from(*depth).map_err(|_| "it is not a depth from 1 to 3"),
        _ => Err("it is not a depth from 1 to 3"),
    }
}

/// The 16 bytes of the identifier `value`.
fn id_of(value: &Value<'_>) -> Result<LinkId, &'static str> {
    let Value::Bytes(bytes) = value else {
        return Err("it is not a byte string");
    };
    <[u8; ID]>::try_from(*bytes).map(LinkId).map_err(|_| "it is not 16 bytes")
}

/// How the key of a claim is written in an error: its number, or its text.
fn claim_name(key: &Value<'_>) -> String {
    match key {
        Value::Unsigned(number) => number.to_string(),
        Value::Negative(number) => format!("-{}", u128::from(*number) + 1),
        Value::Text(text) => (*text).to_string(),
        _ => "of a key neither an integer nor a text".to_string(),
    }
}

/// Where the application's claim `value` lies in `bytes`, the link it was read from (FR-016): a byte
/// string, whatever it holds, kept as the range of the link's bytes its content is — the reader opens a
/// link in place, so every value it reads is a slice of the link's bytes.
fn app_of(value: &Value<'_>, bytes: &[u8]) -> Result<Range<usize>, &'static str> {
    let Value::Bytes(app) = value else {
        return Err("it is not a byte string");
    };
    let lies = app.as_ptr().addr().checked_sub(bytes.as_ptr().addr()).and_then(|start| Some(start..start.checked_add(app.len())?));
    match lies {
        Some(range) if bytes.get(range.clone()).is_some_and(|found| found.as_ptr() == app.as_ptr()) => Ok(range),
        _ => Err("it does not lie in the link's bytes"),
    }
}

/// The claims of the map `value`, read from the link's `bytes`, each read by its row of the
/// specification's table, and any claim the table does not name refused: every claim of cygnus's is
/// critical (FR-011, rule 6). The identifier, the subject and the issuer are always there; the depth is
/// there exactly when the roles hold `issuer`, and the grants only then; the application's claim when
/// the application gave one. An error names the claim and why.
fn claims_of(value: &Value<'_>, bytes: &[u8]) -> Result<Claims, (String, &'static str)> {
    let Value::Map(entries) = value else {
        return Err(("set".to_string(), "the claims are not a map"));
    };
    let (mut id, mut subject, mut issuer, mut depth, mut grants, mut app) = (None, None, None, None, None, None);
    let (mut roles, mut groups) = (Roles::default(), Vec::new());
    for (key, value) in entries {
        let named = |reason| (claim_name(key), reason);
        match key {
            Value::Unsigned(IDENTIFIER) => id = Some(id_of(value).map_err(named)?),
            Value::Unsigned(CONFIRMATION) => subject = Some(subject_of(value).map_err(named)?),
            Value::Text(ISSUER) => issuer = Some(key_of(value).map_err(named)?),
            Value::Text(ROLES) => roles = roles_of(value).map_err(named)?,
            Value::Text(GROUPS) => groups = groups_of(value).map_err(named)?,
            Value::Text(DEPTH) => depth = Some(depth_of(value).map_err(named)?),
            Value::Text(GRANTS) => grants = Some(grants_of(value).map_err(named)?),
            Value::Text(APP) => app = Some(app_of(value, bytes).map_err(named)?),
            _ => return Err(named("the specification does not name it, and every claim is critical")),
        }
    }
    let missing = |claim: &str| (claim.to_string(), "it is missing");
    let (id, subject, issuer) = (id.ok_or_else(|| missing("7"))?, subject.ok_or_else(|| missing("8"))?, issuer.ok_or_else(|| missing(ISSUER))?);
    let issues = roles.holds(Role::Issuer);
    match (issues, depth.is_some()) {
        (false, true) => return Err((DEPTH.to_string(), "it is there without the role issuer")),
        (true, false) => return Err((DEPTH.to_string(), "it is missing, and the role issuer needs it")),
        _ => {}
    }
    if grants.is_some() && !issues {
        return Err((GRANTS.to_string(), "it is there without the role issuer"));
    }
    Ok(Claims { id, subject, issuer, roles, groups, depth, grants: grants.unwrap_or_default(), app })
}

/// A link's signature not checked yet.
const UNCHECKED: u8 = 0;

/// A link's signature checked, and the issuer's.
const SOUND: u8 = 1;

/// A link's signature checked, and not the issuer's.
const UNSOUND: u8 = 2;

/// What is known of a link's signature — not checked yet, sound, or not —, remembered once checked, so
/// that a link checked once is never checked again, nor any clone of it: a chain the transport or the
/// members' table checks is then validated by the admission policy at no cost. The link's bytes never
/// change once read, so what was found of them stays true. It is no part of what a link is: two links
/// are equal whatever is known of them.
struct Checked(AtomicU8);

impl Default for Checked {
    /// Nothing known yet.
    fn default() -> Checked {
        Checked(AtomicU8::new(UNCHECKED))
    }
}

impl Clone for Checked {
    /// What is known now, carried to the clone.
    fn clone(&self) -> Checked {
        Checked(AtomicU8::new(self.0.load(AtomicOrdering::Relaxed)))
    }
}

impl PartialEq for Checked {
    /// Always: what is known of a link does not tell two links apart.
    fn eq(&self, _: &Checked) -> bool {
        true
    }
}

impl Eq for Checked {}

/// One link of a chain: what an issuer's key signs about a subject's key.
#[derive(Clone, PartialEq, Eq)]
pub struct Link {
    /// The link's bytes, as read.
    bytes: Vec<u8>,
    /// Its claims.
    claims: Claims,
    /// The signature structure its signature covers.
    signed: Vec<u8>,
    /// Its signature.
    signature: [u8; 64],
    /// What is known of its signature.
    checked: Checked,
}

impl Link {
    /// The link of `bytes`, at `place` in its chain, read whole and strictly in the order of the
    /// specification: its bound; the COSE_Sign1 envelope; the headers, exactly cygnus's; the claims, each
    /// known and in its bounds; the signature's length; the two keys, each one cygnus accepts, and not
    /// the same (FR-001, FR-011). No signature is checked here.
    fn read(bytes: &[u8], place: usize) -> Result<Link, Error> {
        if bytes.len() > MAX_LINK {
            return Err(Error::LinkTooLarge { place, found: bytes.len() });
        }
        let fault = |fault| match fault {
            cose::Fault::Encoding(part, reason) => Error::Encoding { place, part, reason },
            cose::Fault::Shape(reason) => Error::Shape { place, reason },
            cose::Fault::Header(reason) => Error::Header { place, reason },
        };
        let opened = cose::open(bytes, &TYPE).map_err(fault)?;
        let claims = claims_of(&opened.claims, bytes).map_err(|(claim, reason)| Error::Claim { place, claim, reason })?;
        let signature = opened.signature().map_err(fault)?;
        if let Some(reason) = claims.subject.refusal() {
            return Err(Error::Key { place, which: "subject", reason });
        }
        if let Some(reason) = claims.issuer.refusal() {
            return Err(Error::Key { place, which: "issuer", reason });
        }
        if claims.subject == claims.issuer {
            return Err(Error::IssuerItself { place, key: claims.subject });
        }
        Ok(Link { bytes: bytes.to_vec(), claims, signed: opened.signed(), signature, checked: Checked::default() })
    }

    /// Whether the signature is the issuer's, strictly, over the signature structure: checked the first
    /// time it is asked, then remembered.
    fn verifies(&self) -> bool {
        match self.checked.0.load(AtomicOrdering::Relaxed) {
            SOUND => true,
            UNSOUND => false,
            _ => {
                let sound = self.claims.issuer.verifies(&self.signed, &self.signature);
                self.checked.0.store(if sound { SOUND } else { UNSOUND }, AtomicOrdering::Relaxed);
                sound
            }
        }
    }

    /// The link of its bytes, read whole and strictly (FR-001, FR-011); its signature is checked with
    /// its chain.
    pub fn from_bytes(bytes: &[u8]) -> Result<Link, Error> {
        Link::read(bytes, 0)
    }

    /// The link's bytes, as read.
    pub fn to_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The key the link is about.
    pub fn subject(&self) -> PublicKey {
        self.claims.subject
    }

    /// The key that signed the link.
    pub fn issuer(&self) -> PublicKey {
        self.claims.issuer
    }

    /// The link's identifier.
    pub fn id(&self) -> LinkId {
        self.claims.id
    }

    /// The roles the link grants its subject.
    pub fn roles(&self) -> Roles {
        self.claims.roles
    }

    /// The groups the link grants its subject.
    pub fn groups(&self) -> &[String] {
        &self.claims.groups
    }

    /// How many links may follow below the subject's, when the link makes it an issuer.
    pub fn depth(&self) -> Option<u8> {
        self.claims.depth
    }

    /// What the subject may grant below it; nothing, unless the link makes it an issuer.
    pub fn grants(&self) -> &Grants {
        &self.claims.grants
    }

    /// The application's claim, when the link carries one (FR-016): the bytes signed with the link,
    /// which cygnus carries and never reads, given back as they were written.
    pub fn app_claim(&self) -> Option<&[u8]> {
        self.claims.app.clone().map(|range| &self.bytes[range])
    }
}

impl fmt::Debug for Link {
    /// The link's identifier and the two nodes it joins.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Link").field("id", &self.claims.id).field("subject", &self.claims.subject).field("issuer", &self.claims.issuer).finish()
    }
}

/// A chain that passed: its path from the leaf to the trusted authority, and what the leaf holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedPath {
    /// The chain validated, shared with whoever holds it: the links on the path are its first.
    chain: Chain,
    /// The keys on the path, leaf first, the authority last.
    keys: Vec<PublicKey>,
    /// The identifiers of the links on the path, leaf first.
    links: Vec<LinkId>,
    /// The roles the leaf holds.
    roles: Roles,
    /// The groups the leaf holds.
    groups: Vec<String>,
}

impl ValidatedPath {
    /// The key the chain grants the authority's trust to: the leaf's.
    pub fn leaf(&self) -> PublicKey {
        self.keys[0]
    }

    /// Every key on the path, from the leaf to the trusted authority.
    pub fn keys(&self) -> &[PublicKey] {
        &self.keys
    }

    /// The identifier of every link on the path, leaf first — what a revocation may name; none when the
    /// leaf is the authority.
    pub fn links(&self) -> &[LinkId] {
        &self.links
    }

    /// The roles the leaf's link grants it (FR-007); none when the leaf is the authority.
    pub fn roles(&self) -> Roles {
        self.roles
    }

    /// The groups the leaf's link grants it (FR-007); none when the leaf is the authority.
    pub fn groups(&self) -> &[String] {
        &self.groups
    }

    /// The application's claim of every link on the path, leaf first, as each link carries it or not
    /// (FR-016) — for the application to judge, whether each lies within the one above it included;
    /// none when the leaf is the authority. The links past the authority's are not given.
    pub fn app_claims(&self) -> impl ExactSizeIterator<Item = Option<&[u8]>> {
        self.chain.links()[..self.links.len()].iter().map(Link::app_claim)
    }
}

/// Whether `links` make a chain: at most four, each one's issuer the next one's subject, their bytes
/// within the chain's bound — checked before any signature is.
fn chained(links: &[Link]) -> Result<(), Error> {
    if links.len() > MAX_CHAIN {
        return Err(Error::TooLong { found: links.len() });
    }
    for (place, pair) in links.windows(2).enumerate() {
        if pair[0].claims.issuer != pair[1].claims.subject {
            return Err(Error::Broken { place, named: pair[0].claims.issuer, next: pair[1].claims.subject });
        }
    }
    let found = 1 + links.iter().map(|link| link.bytes.len()).sum::<usize>();
    if found > MAX_CHAIN_BYTES {
        return Err(Error::ChainTooLarge { found });
    }
    Ok(())
}

/// The bytes of the chain of `links`: the CBOR array of the links' own bytes.
fn bytes_of(links: &[Link]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(1 + links.iter().map(|link| link.bytes.len()).sum::<usize>());
    cbor::write_head(&mut bytes, cbor::ARRAY, links.len() as u64);
    for link in links {
        bytes.extend_from_slice(&link.bytes);
    }
    bytes
}

/// Whether `link`, at `place`, is one its issuer's own link `above` lets the issuer sign: the issuer
/// holding the role `issuer`, with no more links below it than its depth (FR-012); and nothing `link`
/// grants — roles, groups, what it lets its subject grant, its depth — beyond what `above` lets the
/// issuer grant (FR-013). The depth is judged before the grants, so a chain one level too deep names
/// FR-012.
fn judged(place: usize, link: &Link, above: &Link) -> Result<(), Error> {
    let (claims, granting) = (&link.claims, &above.claims);
    if !granting.roles.holds(Role::Issuer) {
        return Err(Error::NotIssuer { place, issuer: claims.issuer });
    }
    let depth = granting.depth.unwrap_or(0);
    let below = place + 1;
    if below > usize::from(depth) {
        return Err(Error::TooDeep { place: place + 1, depth, below });
    }
    let may = &granting.grants;
    let beyond = |what: String| Err(Error::Beyond { place, what });
    if let Some(role) = claims.roles.beyond(may.roles) {
        return beyond(format!("the role {}", role_name(role)));
    }
    if let Some(group) = claims.groups.iter().find(|group| !may.groups.contains(group)) {
        return beyond(format!("the group {group}"));
    }
    if let Some(role) = claims.grants.roles.beyond(may.roles) {
        return beyond(format!("the grant of the role {}", role_name(role)));
    }
    if let Some(group) = claims.grants.groups.iter().find(|group| !may.groups.contains(group)) {
        return beyond(format!("the grant of the group {group}"));
    }
    match claims.depth {
        Some(own) if own >= depth => beyond(format!("the depth {own}, not less than its issuer's {depth}")),
        _ => Ok(()),
    }
}

/// The links a node presents, leaf first, each one's issuer the next one's subject; empty for a node
/// whose own key is an authority. A chain never changes once read: its clones share its links, so the
/// many places that keep a peer's chain — its connection, the policy's watch, an event — hold it once
/// (spec 004, FR-044).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Chain {
    /// The links.
    links: Arc<[Link]>,
}

impl Chain {
    /// The chain of `links`, leaf first, refusing more than four, links that do not follow on, and more
    /// bytes than a chain may be — before any signature is checked (FR-004).
    pub fn new(links: Vec<Link>) -> Result<Chain, Error> {
        chained(&links)?;
        Ok(Chain { links: links.into() })
    }

    /// The chain of no link: a node whose own key is an authority.
    pub fn empty() -> Chain {
        Chain::default()
    }

    /// The chain of its bytes — a CBOR array of up to four links, empty for an authority —, read whole
    /// and strictly: its bound and its count first, then each link, then how they follow on (FR-011).
    pub fn from_bytes(bytes: &[u8]) -> Result<Chain, Error> {
        if bytes.len() > MAX_CHAIN_BYTES {
            return Err(Error::ChainTooLarge { found: bytes.len() });
        }
        let encoding = |fault: cbor::Fault| Error::ChainEncoding { reason: fault.reason() };
        let (count, mut at) = cbor::array_head(bytes).map_err(encoding)?;
        if count > MAX_CHAIN {
            return Err(Error::TooLong { found: count });
        }
        let mut links = Vec::with_capacity(count);
        for place in 0..count {
            let end = cbor::item_end(bytes, at).map_err(|fault| Error::Encoding { place, part: "envelope", reason: fault.reason() })?;
            links.push(Link::read(&bytes[at..end], place)?);
            at = end;
        }
        if at != bytes.len() {
            return Err(encoding(cbor::Fault::Trailing));
        }
        chained(&links)?;
        Ok(Chain { links: links.into() })
    }

    /// The chain of its text armour, which holds at least one link: an authority presents no text.
    pub fn from_text(text: &str) -> Result<Chain, Error> {
        let bytes = armour::unwrap(text).map_err(|reason| Error::Armour { reason })?;
        let chain = Chain::from_bytes(&bytes)?;
        if chain.links.is_empty() {
            return Err(Error::Armour { reason: "it holds no link, and an authority presents no text" });
        }
        Ok(chain)
    }

    /// The chain's bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        bytes_of(&self.links)
    }

    /// The chain's text armour, in lines of 64 characters; empty for the empty chain.
    pub fn to_text(&self) -> String {
        if self.links.is_empty() {
            return String::new();
        }
        armour::wrap(&bytes_of(&self.links))
    }

    /// The links, leaf first.
    pub fn links(&self) -> &[Link] {
        &self.links
    }

    /// The subject of the leaf, when the chain has a link.
    pub fn leaf(&self) -> Option<PublicKey> {
        self.links.first().map(|link| link.claims.subject)
    }

    /// The key the chain ends at: its last link's issuer — the root of the network its holder belongs
    /// to, when the chain is whole —; none when it has no link (spec 005, FR-003).
    pub fn root(&self) -> Option<PublicKey> {
        self.links.last().map(|link| link.claims.issuer)
    }

    /// Whether every link is sound on its own (FR-010): its signature verified, strictly, under the
    /// issuer it names — with no authority given, so that an admission policy is only ever shown a
    /// sound chain. The links already follow on, or the chain could not have been made.
    pub fn check(&self) -> Result<(), Error> {
        match self.links.iter().position(|link| !link.verifies()) {
            Some(place) => Err(Error::Signature { place, issuer: self.links[place].claims.issuer }),
            None => Ok(()),
        }
    }

    /// The path by which this chain grants `leaf` the trust of `authority`, within `depth` links
    /// (FR-002, FR-003, FR-007, FR-012, FR-013): `leaf` the authority itself at every depth, holding no
    /// role and no group; otherwise the chain's leaf must be `leaf`, the path runs to the first link
    /// whose issuer is the authority, every signature on it verifies strictly, and every link on it is
    /// one its issuer may sign. The link the authority signed is bounded by the specification's tables
    /// alone; the links after it are not read.
    pub fn validate(&self, leaf: &PublicKey, authority: &PublicKey, depth: u8) -> Result<ValidatedPath, Error> {
        if leaf == authority {
            return Ok(ValidatedPath { chain: Chain::empty(), keys: vec![*leaf], links: Vec::new(), roles: Roles::default(), groups: Vec::new() });
        }
        let unreached = Error::Unreached { authority: *authority, depth };
        let Some(first) = self.links.first() else {
            return Err(unreached);
        };
        if first.claims.subject != *leaf {
            return Err(Error::Leaf { leaf: first.claims.subject, expected: *leaf });
        }
        let Some(top) = self.links.iter().take(usize::from(depth)).position(|link| link.claims.issuer == *authority) else {
            return Err(unreached);
        };
        let path = &self.links[..=top];
        if let Some(place) = path.iter().position(|link| !link.verifies()) {
            return Err(Error::Signature { place, issuer: path[place].claims.issuer });
        }
        for (place, pair) in path.windows(2).enumerate() {
            judged(place, &pair[0], &pair[1])?;
        }
        Ok(ValidatedPath {
            chain: self.clone(),
            keys: core::iter::once(*leaf).chain(path.iter().map(|link| link.claims.issuer)).collect(),
            links: path.iter().map(|link| link.claims.id).collect(),
            roles: first.claims.roles,
            groups: first.claims.groups.clone(),
        })
    }
}

#[cfg(test)]
pub(crate) mod tests;
