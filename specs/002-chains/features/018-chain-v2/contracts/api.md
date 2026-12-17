# Contract: `cygnus-core`'s Chain Interface, and the Tooling

**Plan**: [../plan.md](../plan.md)

## The library

```rust
pub const MAX_CHAIN: usize = 4;          // links
pub const MAX_LINK: usize = 1024;        // bytes
pub const MAX_CHAIN_BYTES: usize = 4096; // bytes
pub const MAX_GROUPS: usize = 16;        // groups in a list
pub const MAX_GROUP: usize = 64;         // bytes of a group's name
pub const MAX_DEPTH: u8 = 3;             // links below an issuer

pub enum Role { Member, Relay, Issuer, Lists }   // name(), Display
pub struct Roles(/* a set */);           // contains(Role), iter(), is_empty()
pub struct Grants { /* roles: Roles, groups */ }   // roles(), groups()
pub struct LinkId(/* 16 bytes */);       // from_bytes, to_bytes; Display: 32 hexadecimal digits

impl Link {
    pub fn from_bytes(bytes: &[u8]) -> Result<Link, Error>;
    pub fn to_bytes(&self) -> &[u8];
    pub fn subject(&self) -> PublicKey;
    pub fn issuer(&self) -> PublicKey;
    pub fn id(&self) -> LinkId;
    pub fn roles(&self) -> Roles;
    pub fn groups(&self) -> &[String];
    pub fn depth(&self) -> Option<u8>;
    pub fn grants(&self) -> &Grants;
}

impl Chain {
    pub fn new(links: Vec<Link>) -> Result<Chain, Error>;   // follow on, at most four
    pub fn empty() -> Chain;
    pub fn from_bytes(bytes: &[u8]) -> Result<Chain, Error>;
    pub fn from_text(text: &str) -> Result<Chain, Error>;   // the armour
    pub fn to_bytes(&self) -> Vec<u8>;
    pub fn to_text(&self) -> String;                         // the armour; "" for the empty chain
    pub fn links(&self) -> &[Link];
    pub fn leaf(&self) -> Option<PublicKey>;
    pub fn check(&self) -> Result<(), Error>;                                    // FR-010
    pub fn validate(&self, leaf: &PublicKey, authority: &PublicKey, depth: u8)
        -> Result<ValidatedPath, Error>;                                         // FR-002, FR-003, FR-012, FR-013
}

impl ValidatedPath {
    pub fn leaf(&self) -> PublicKey;
    pub fn keys(&self) -> &[PublicKey];
    pub fn links(&self) -> &[LinkId];
    pub fn roles(&self) -> Roles;
    pub fn groups(&self) -> &[String];
}
```

Leaving: `LINK`, `Link::from_slice`, `Link::from_text`, `Link::key`, `Link::above`, a link's `Display`
as hexadecimal.

`chain::Error` names the operation (read, validate), the link's place — the leaf 0 —, the field or the
rule, and the limit: `LinkTooLarge`, `ChainTooLarge`, `ChainEncoding`, `Encoding`, `Shape`, `Header`,
`Claim`, `Key`, `IssuerItself`, `TooLong`, `Broken`, `Armour`, `Leaf`, `Signature`, `NotIssuer`,
`TooDeep`, `Beyond`, `Unreached`.

`transport::Garbled` loses `Count`, `Link` and `Unlinked`: a chain the admission message holds and
cannot be read is `Garbled::Chain { why }`, carrying the chain's error, and a length over 4 096 is
`Garbled::TooLong { length, limit }`. `config::Error::Chain { why }` is a configuration's chain that
cannot be read.

## The tooling

```text
sh scripts/chain.sh root    <out>
sh scripts/chain.sh issue   <issuer> <out> [options]
sh scripts/chain.sh sign    <issuer> <pub.pem> <out> [options]
sh scripts/chain.sh inspect <file>
sh scripts/chain.sh testset <dir>

options:  --roles r,…  --groups g,…  --depth n  --grant-roles r,…  --grant-groups g,…
          (default: --roles member)
```

`<out>.chain` is the armour of `<out>`'s link followed by its issuer's chain; `<out>.link` that link's
bytes in hexadecimal.
