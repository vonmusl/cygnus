# Contract: `cygnus-core`'s Access Interface

**Plan**: [../plan.md](../plan.md)

## Admission (`admission`)

```rust
pub struct GroupName(/* text, 1 to 64 bytes */);   // new(&str) -> Option<GroupName>, as_str(), Display
pub enum Side { Dialing, Accepting }                // moved here; tls::Side re-exports it
pub enum Purpose { Application { version: u16 }, Members }
pub enum Path { Direct(core::net::SocketAddr), Relayed, Unknown }

impl Candidate {
    pub fn key(&self) -> PublicKey;
    pub fn chain(&self) -> &Chain;
    pub fn network(&self) -> PublicKey;             // the root key the peer asks to be admitted to
    pub fn purpose(&self) -> Purpose;
    pub fn side(&self) -> Side;                     // this node's side
    pub fn path(&self) -> Path;                     // the connection's path when admission runs (Copy)
}

pub enum Verdict { Revoked(Refused), Regrouped(Option<GroupName>) }

pub trait Follow: Send + Sync { fn moved(&self, path: &Path); }
impl Hold {
    pub fn new(kept: impl Send + Sync + 'static) -> Hold;
    pub fn following(kept: impl Follow + 'static) -> Hold;   // also told every move of the path
    pub fn none() -> Hold;
}

pub trait Admission: Send + Sync {
    fn admit(&self, candidate: &Candidate, on: OnVerdict) -> Result<(Option<GroupName>, Hold), Refused>;
}
// Stack: a stack's hold tells every layer's hold of a move. Judge: F returns Result<Option<GroupName>, Refused>.
```

## Access (`access`)

```rust
pub const NO_RULE: u16 = 1;           // no rule allows; another network
pub const REVOKED: u16 = 2;           // a revoked key or link on the path
pub const MAX_ENTRIES: usize = 1024;  // revoked keys and links in one list
pub const MAX_LIST: usize = 40960;    // bytes of one list
pub const MAX_SIGNERS: usize = 16;    // lists held per network

pub enum Direction { Control, In, Out, Relay }      // FromStr/Display: control, in, out, relay
pub enum Selector {                                 // FromStr/Display, as spec 003's table
    Root(PublicKey), Authority { key: PublicKey, depth: u8 }, Group(GroupName),
    Key(PublicKey), AnyRoot, Anyone,
}
pub enum Via { Direct, Relay }                      // FromStr/Display: direct, relay
pub struct Prefix { /* address, length */ }         // FromStr/Display "address/length"; contains(IpAddr)

impl Rule {
    pub fn new(direction: Direction, selectors: Vec<Selector>, via: Option<Via>, underlay: Vec<Prefix>)
        -> Result<Rule, Error>;                     // refuses no selector; a qualifier on a relay rule
    pub fn direction(&self) -> Direction;
    pub fn selectors(&self) -> &[Selector];
    pub fn via(&self) -> Option<Via>;
    pub fn underlay(&self) -> &[Prefix];
}

pub struct Order { pub epoch: u64, pub count: u64 }  // Ord: epoch, then count; no meaning to cygnus

impl RevocationList {
    pub fn from_bytes(bytes: &[u8]) -> Result<RevocationList, Error>;  // read, links and signature verified
    pub fn to_bytes(&self) -> &[u8];
    pub fn network(&self) -> PublicKey;
    pub fn order(&self) -> Order;
    pub fn keys(&self) -> &[PublicKey];
    pub fn links(&self) -> &[LinkId];
    pub fn signer(&self) -> PublicKey;
    pub fn chain(&self) -> &Chain;
}

#[derive(Clone)]
pub struct Access(/* shared */);
impl Access {
    pub fn new(network: PublicKey, roots: Vec<PublicKey>, rules: Vec<Rule>, blacklist: Blacklist) -> Access;
    pub fn network(&self) -> PublicKey;
    pub fn roots(&self) -> Vec<PublicKey>;          // the other roots any-root matches, beside the network's
    pub fn rules(&self) -> Vec<Rule>;
    pub fn blacklist(&self) -> Blacklist;
    pub fn lists(&self) -> Vec<RevocationList>;     // held, one per signer, counting or not
    pub fn revoked(&self) -> Blacklist;             // the revocations in force
    pub fn set_roots(&self, roots: Vec<PublicKey>);
    pub fn set_rules(&self, rules: Vec<Rule>);
    pub fn set_blacklist(&self, blacklist: Blacklist);
    pub fn take_list(&self, bytes: &[u8]) -> Result<(), Error>;
    pub fn judge_relay(&self, key: &PublicKey, chain: &Chain) -> Result<(), Refused>;  // the relay direction
}
impl Admission for Access { /* revocations, network, rules; follows the path */ }

pub enum Refused { Network { asked: NodeId, ours: NodeId }, NoRule { direction: Direction }, Revoked { what: Revocation } }
pub enum Revocation { Key(PublicKey), Link(LinkId) }
pub enum Error { /* a selector, prefix or rule refused; every refusal of a list, naming its bound or place */ }
```

## Lists (`lists`)

```rust
impl Blacklist {
    pub fn new(keys: impl IntoIterator<Item = PublicKey>, links: impl IntoIterator<Item = LinkId>) -> Blacklist;
    pub fn contains(&self, key: &PublicKey) -> bool;
    pub fn contains_link(&self, link: &LinkId) -> bool;
    pub fn keys(&self) -> impl Iterator<Item = &PublicKey>;
    pub fn links(&self) -> impl Iterator<Item = &LinkId>;
}
// Group::new(authority, depth, name: GroupName); Group::name(&self) -> &GroupName
```

## Transport (`transport`)

```rust
impl Peer {
    pub fn network(&self) -> PublicKey;
    pub fn group(&self) -> Option<&GroupName>;
}
// Event::GroupChanged { id, group: Option<GroupName> }; Groups::now() -> Option<GroupName>
// Garbled::Network: the network named is a key cygnus refuses
```

## Configuration (`config`)

```rust
pub struct Options { /* …, */ pub network: Option<PublicKey> /* none: the root its chain ends at */ }
pub struct Config { pub options: Options, pub credentials: Credentials, pub access: Access, pub whitelist: Whitelist }
```

```toml
[endpoint]
network = "<64 hex>"                     # optional: the root the chain ends at

[access]
roots = ["<64 hex>"]                     # optional: other roots any-root matches

[[access.rules]]
direction = "in"                         # control, in, out or relay
peers = ["root:<64 hex>", "group:staff"] # one or more selectors
via = "direct"                           # optional: direct or relay
underlay = ["192.0.2.0/24"]              # optional

[blacklist]
keys = ["<64 hex>"]
links = ["<32 hex>"]

[[whitelist]]                            # optional
authority = "<64 hex>"
depth = 1
name = "staff"
```

## The tooling (`scripts/chain.sh`)

```text
sh scripts/chain.sh revoke <signer> <network.pub> <epoch> <count> <out> [--keys k,…] [--links l,…]
    a revocation list signed by <signer>: <out>.revocations, its bytes in hexadecimal
```
