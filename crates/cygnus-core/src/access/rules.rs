//! # Access rules: who may hold which connection with a node (spec 003, FR-007 to FR-009, FR-011,
//! FR-013).
//!
//! A [`Rule`] allows, for one [`Direction`], the candidates any of its [`Selector`]s matches, under its
//! qualifiers when it has any — the path the connection takes ([`Via`]) and the networks its peer's
//! outer address may lie in ([`Prefix`]). Rules only allow: a candidate is allowed when any rule of its
//! direction does, whatever order the rules are in. A chain selector matches only a leaf whose link
//! grants the role its direction calls for — `member` for `control`, `in`, `out` and `introduce`,
//! `relay` for `relay` —, whatever other roles it holds; `key:` and `anyone` name keys outright. Rules speak of
//! identities and IP addresses only, never of a port or a protocol.
//!
//! Pure: the judgement reads the rules, the candidate's chain and its path, and nothing else — no lock,
//! no clock, no I/O —, on `core` and `alloc` (constitution, Principle XV). A chain is validated at most
//! once per authority in one judgement, since every selector of every rule may ask for it.

#![warn(clippy::std_instead_of_core, clippy::std_instead_of_alloc)]

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use core::net::IpAddr;
use core::str::FromStr;

use super::Error;
use crate::admission::{GroupName, Path, Purpose, Side};
use crate::chain::{Chain, Role, ValidatedPath, MAX_CHAIN};
use crate::identity::PublicKey;

/// The deepest a chain may reach an authority from: every link it may hold.
const DEEPEST: u8 = MAX_CHAIN as u8;

/// Which connection a rule judges (the table *Directions*). A later release may add a direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Direction {
    /// A connection of the members' protocol, on either side.
    Control,
    /// The application's connection, on the accepting side: the peer opens a tunnel to the node.
    In,
    /// The application's connection, on the dialing side: the node opens a tunnel to the peer.
    Out,
    /// No connection: which announced relays the node accepts to go through.
    Relay,
    /// A connection of the introduction protocol, on either side (spec 013, FR-020): who may ask the
    /// node for an introduction, or make one to it.
    Introduce,
}

impl Direction {
    /// The direction's name in a rule: `control`, `in`, `out`, `relay` or `introduce`.
    pub fn name(self) -> &'static str {
        match self {
            Direction::Control => "control",
            Direction::In => "in",
            Direction::Out => "out",
            Direction::Relay => "relay",
            Direction::Introduce => "introduce",
        }
    }

    /// The direction of a connection for `purpose`, this end on `side` (FR-008).
    pub(crate) fn of(purpose: Purpose, side: Side) -> Direction {
        match (purpose, side) {
            (Purpose::Members, _) => Direction::Control,
            (Purpose::Relay, _) => Direction::Relay,
            (Purpose::Introduce, _) => Direction::Introduce,
            (Purpose::Application { .. }, Side::Accepting) => Direction::In,
            (Purpose::Application { .. }, Side::Dialing) => Direction::Out,
        }
    }

    /// The role a chain selector asks the leaf's link to grant, in this direction (FR-009).
    fn role(self) -> Role {
        match self {
            Direction::Relay => Role::Relay,
            Direction::Control | Direction::In | Direction::Out | Direction::Introduce => Role::Member,
        }
    }
}

impl fmt::Display for Direction {
    /// The direction's name.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for Direction {
    type Err = Error;

    /// The direction named `text`.
    fn from_str(text: &str) -> Result<Direction, Error> {
        [Direction::Control, Direction::In, Direction::Out, Direction::Relay, Direction::Introduce]
            .into_iter()
            .find(|direction| direction.name() == text)
            .ok_or_else(|| Error::Direction { text: text.to_string() })
    }
}

/// What a rule matches in a candidate (the table *Selectors*): keys always named by all their bytes.
///
/// A later release may add a kind.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Selector {
    /// `root:K`: a chain that validates to `K`.
    Root(PublicKey),
    /// `authority:K depth n`: a chain that validates to `K` within `n` links, 1 to 4.
    Authority {
        /// The authority's key.
        key: PublicKey,
        /// The most links between the leaf and it.
        depth: u8,
    },
    /// `group:G`: a chain that validates to the network's root, its leaf's link granting `G`.
    Group(GroupName),
    /// `key:K`: the proven key `K`, whatever roles it holds.
    Key(PublicKey),
    /// `any-root`: a chain that validates to any root the policy is given.
    AnyRoot,
    /// `anyone`: any proven key.
    Anyone,
}

impl fmt::Display for Selector {
    /// The selector as a rule writes it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Selector::Root(key) => write!(f, "root:{key}"),
            Selector::Authority { key, depth } => write!(f, "authority:{key} depth {depth}"),
            Selector::Group(group) => write!(f, "group:{}", group.as_str()),
            Selector::Key(key) => write!(f, "key:{key}"),
            Selector::AnyRoot => f.write_str("any-root"),
            Selector::Anyone => f.write_str("anyone"),
        }
    }
}

/// The key of a selector's text `hex`, or the reason it is refused.
fn selector_key(hex: &str) -> Result<PublicKey, String> {
    PublicKey::from_text(hex).map_err(|error| error.to_string())
}

impl FromStr for Selector {
    type Err = Error;

    /// The selector `text`, in the words of the table *Selectors*.
    fn from_str(text: &str) -> Result<Selector, Error> {
        let refused = |reason: String| Error::Selector { text: text.to_string(), reason };
        let selector = match text {
            "any-root" => Selector::AnyRoot,
            "anyone" => Selector::Anyone,
            _ => match text.split_once(':') {
                Some(("root", hex)) => Selector::Root(selector_key(hex).map_err(refused)?),
                Some(("key", hex)) => Selector::Key(selector_key(hex).map_err(refused)?),
                Some(("group", name)) => Selector::Group(GroupName::new(name).ok_or_else(|| refused("a group's name is 1 to 64 bytes".to_string()))?),
                Some(("authority", rest)) => {
                    let Some((hex, depth)) = rest.split_once(" depth ") else {
                        return Err(refused("an authority is written authority:<key> depth <n>".to_string()));
                    };
                    let depth = depth.parse::<u8>().ok().filter(|depth| (1..=DEEPEST).contains(depth));
                    let depth = depth.ok_or_else(|| refused("an authority's depth is a number from 1 to 4".to_string()))?;
                    Selector::Authority { key: selector_key(hex).map_err(refused)?, depth }
                }
                _ => return Err(refused("it is not root:, authority:, group:, key:, any-root or anyone".to_string())),
            },
        };
        Ok(selector)
    }
}

/// The path a rule's qualifier asks a connection to take now (the table *Qualifiers*).
///
/// A later release may add a kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Via {
    /// Straight to the peer.
    Direct,
    /// Through a relay.
    Relay,
}

impl Via {
    /// The qualifier's word: `direct` or `relay`.
    pub fn name(self) -> &'static str {
        match self {
            Via::Direct => "direct",
            Via::Relay => "relay",
        }
    }
}

impl fmt::Display for Via {
    /// The qualifier's word.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for Via {
    type Err = Error;

    /// The path named `text`.
    fn from_str(text: &str) -> Result<Via, Error> {
        [Via::Direct, Via::Relay].into_iter().find(|via| via.name() == text).ok_or_else(|| Error::Via { text: text.to_string() })
    }
}

/// An IP network: an address and a prefix length, no bit set past the length (RFC 4291 §2.3, RFC 4632
/// §3.1) — so a mistyped network matches nothing rather than more.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Prefix {
    /// The network's address.
    address: IpAddr,
    /// How many leading bits name it.
    length: u8,
}

/// The bits of `address`, as a number of its own width, and that width.
fn bits_of(address: IpAddr) -> (u128, u8) {
    match address {
        IpAddr::V4(v4) => (u128::from(u32::from(v4)), 32),
        IpAddr::V6(v6) => (u128::from(v6), 128),
    }
}

/// The mask of the first `length` of `width` bits.
fn mask(length: u8, width: u8) -> u128 {
    let all = if width == 128 { u128::MAX } else { (1u128 << width) - 1 };
    all & !all.checked_shr(u32::from(length)).unwrap_or(0)
}

/// Whether `address`, in its plain form — an IPv4 address mapped into IPv6 taken as IPv4 —, lies in
/// `prefix`.
fn lies_in(prefix: &Prefix, address: IpAddr) -> bool {
    let (network, width) = bits_of(prefix.address);
    let (bits, its_width) = bits_of(address.to_canonical());
    width == its_width && (bits ^ network) & mask(prefix.length, width) == 0
}

impl Prefix {
    /// The network of `address` and `length`, refused when the length is past the address's width or
    /// a bit past it is set.
    pub fn new(address: IpAddr, length: u8) -> Result<Prefix, Error> {
        let refused = |reason| Error::Prefix { text: alloc::format!("{address}/{length}"), reason };
        let (bits, width) = bits_of(address);
        if length > width {
            return Err(refused("its length is longer than its address"));
        }
        if bits & !mask(length, width) != 0 {
            return Err(refused("its address has a bit set past its length"));
        }
        Ok(Prefix { address, length })
    }

    /// The network's address.
    pub fn address(&self) -> IpAddr {
        self.address
    }

    /// Its prefix length.
    pub fn length(&self) -> u8 {
        self.length
    }

    /// Whether `address`, in its plain form — an IPv4 address mapped into IPv6 taken as IPv4 —, lies in
    /// the network.
    pub fn contains(&self, address: IpAddr) -> bool {
        lies_in(self, address)
    }
}

impl fmt::Display for Prefix {
    /// The network as `address/length`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.length)
    }
}

impl FromStr for Prefix {
    type Err = Error;

    /// The network of the text `address/length`.
    fn from_str(text: &str) -> Result<Prefix, Error> {
        let refused = |reason| Error::Prefix { text: text.to_string(), reason };
        let (address, length) = text.split_once('/').ok_or_else(|| refused("it is not written address/length"))?;
        let address = address.parse::<IpAddr>().map_err(|_| refused("its address is not an IP address"))?;
        let length = length.parse::<u8>().map_err(|_| refused("its length is not a number from 0 to 128"))?;
        Prefix::new(address, length).map_err(|_| refused("its length is longer than its address, or its address has a bit set past it"))
    }
}

/// One access rule: a direction, the selectors any of which allows, and the qualifiers every one of
/// which must hold (FR-007, FR-011).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    /// The connection it judges.
    direction: Direction,
    /// What it allows.
    selectors: Vec<Selector>,
    /// The path it asks for, when it asks.
    via: Option<Via>,
    /// The networks the peer's outer address may lie in; empty when it asks none.
    underlay: Vec<Prefix>,
}

impl Rule {
    /// The rule allowing, for `direction`, what any of `selectors` matches, under `via` and `underlay`;
    /// refused with no selector, or with a qualifier on a `relay` rule, which judges no connection.
    pub fn new(direction: Direction, selectors: Vec<Selector>, via: Option<Via>, underlay: Vec<Prefix>) -> Result<Rule, Error> {
        if selectors.is_empty() {
            return Err(Error::Rule { reason: "it names no selector, and so allows nothing" });
        }
        if direction == Direction::Relay && (via.is_some() || !underlay.is_empty()) {
            return Err(Error::Rule { reason: "a relay rule judges no connection, and takes no qualifier" });
        }
        Ok(Rule { direction, selectors, via, underlay })
    }

    /// The connection it judges.
    pub fn direction(&self) -> Direction {
        self.direction
    }

    /// What it allows.
    pub fn selectors(&self) -> &[Selector] {
        &self.selectors
    }

    /// The path it asks for, if any.
    pub fn via(&self) -> Option<Via> {
        self.via
    }

    /// The networks the peer's outer address may lie in; empty when it asks none.
    pub fn underlay(&self) -> &[Prefix] {
        &self.underlay
    }

    /// Whether every qualifier of the rule holds on `path`: a path cygnus cannot place satisfies none; a
    /// member's record, which no path carries, is asked none (spec 003, FR-011).
    fn qualifies(&self, path: &Path) -> bool {
        if *path == Path::Record {
            return true;
        }
        let via = match (self.via, path) {
            (None, _) => true,
            (Some(Via::Direct), Path::Direct(_)) | (Some(Via::Relay), Path::Relayed) => true,
            (Some(_), _) => false,
        };
        let underlay = match path {
            _ if self.underlay.is_empty() => true,
            Path::Direct(outer) => self.underlay.iter().any(|prefix| lies_in(prefix, outer.ip())),
            Path::Relayed | Path::Unknown | Path::Record => false,
        };
        via && underlay
    }
}

/// A candidate's key and chain as one judgement sees them: each authority's validation done once and
/// kept for the rest of the judgement.
pub(crate) struct Facts<'a> {
    /// The proven key.
    key: &'a PublicKey,
    /// Its chain.
    chain: &'a Chain,
    /// The validations done so far: an authority, and the path to it, or none.
    validated: Vec<(PublicKey, Option<ValidatedPath>)>,
}

impl<'a> Facts<'a> {
    /// The facts of `key` and its `chain`, nothing validated yet.
    pub(crate) fn new(key: &'a PublicKey, chain: &'a Chain) -> Facts<'a> {
        Facts { key, chain, validated: Vec::new() }
    }

    /// The path by which the chain reaches `authority`, as deep as a chain may hold, validated the
    /// first time it is asked for (spec 002, FR-002).
    fn to(&mut self, authority: &PublicKey) -> Option<&ValidatedPath> {
        let place = match self.validated.iter().position(|(seen, _)| seen == authority) {
            Some(place) => place,
            None => {
                self.validated.push((*authority, self.chain.validate(self.key, authority, DEEPEST).ok()));
                self.validated.len() - 1
            }
        };
        self.validated[place].1.as_ref()
    }

    /// Whether the chain reaches `authority` within `depth` links, its leaf granted `role`. The first
    /// link the authority signed is the one a validation within any depth finds, so the deepest
    /// validation answers every depth.
    fn reaches(&mut self, authority: &PublicKey, depth: u8, role: Role) -> bool {
        self.to(authority).is_some_and(|path| path.links().len() <= usize::from(depth) && path.roles().contains(role))
    }

    /// The group a peer is admitted into: the first its leaf's link grants as the chain validates to
    /// `network`'s root, or none (FR-007).
    pub(crate) fn group(&mut self, network: &PublicKey) -> Option<GroupName> {
        self.to(network).and_then(|path| path.groups().first()).and_then(|name| GroupName::new(name))
    }

    /// Whether `selector` matches the candidate, a chain selector only when its leaf is granted `role`
    /// (FR-009).
    fn selects(&mut self, selector: &Selector, role: Role, network: &PublicKey, roots: &[PublicKey]) -> bool {
        match selector {
            Selector::Key(key) => self.key == key,
            Selector::Anyone => true,
            Selector::Root(root) => self.reaches(root, DEEPEST, role),
            Selector::Authority { key, depth } => self.reaches(key, *depth, role),
            Selector::Group(group) => {
                self.to(network).is_some_and(|path| path.roles().contains(role) && path.groups().iter().any(|name| name.as_str() == group.as_str()))
            }
            Selector::AnyRoot => core::iter::once(network).chain(roots).any(|root| self.reaches(root, DEEPEST, role)),
        }
    }

    /// Whether any rule of `direction` among `rules` allows the candidate on `path`, under the network
    /// of root `network` and the other `roots` `any-root` matches (FR-007, FR-008, FR-011): no rule
    /// denies, so their order never matters.
    pub(crate) fn allowed(&mut self, rules: &[Rule], direction: Direction, path: &Path, network: &PublicKey, roots: &[PublicKey]) -> bool {
        let role = direction.role();
        for rule in rules.iter().filter(|rule| rule.direction == direction && rule.qualifies(path)) {
            for selector in &rule.selectors {
                if self.selects(selector, role, network, roots) {
                    return true;
                }
            }
        }
        false
    }
}
