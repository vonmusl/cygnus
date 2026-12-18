# Contract: Keys only

**Plan**: [../plan.md](../plan.md)

## `cygnus-core`

```rust
// identity
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublicKey(/* [u8; 32] */);
impl PublicKey {
    pub fn from_bytes(bytes: [u8; 32]) -> PublicKey;
    pub fn from_text(text: &str) -> Result<PublicKey, Error>;   // 64 hexadecimal digits
    pub fn to_bytes(&self) -> [u8; 32];
    pub fn as_bytes(&self) -> &[u8; 32];
}
impl From<[u8; 32]> for PublicKey;
impl From<PublicKey> for [u8; 32];
// Display: 64 lowercase hexadecimal digits

// members
pub trait Store: Send + 'static {
    type Held<'a>: core::ops::Deref<Target = Record> where Self: 'a;
    fn get(&self, key: &PublicKey) -> Option<Self::Held<'_>>;
    fn keep(&mut self, record: Record);
    fn remove(&mut self, key: &PublicKey);
    fn len(&self) -> usize;
    fn keys(&self) -> impl Iterator<Item = PublicKey> + '_;
}
#[derive(Debug, Default)]
pub struct MemoryStore;            // impl Store, Held<'a> = &'a Record
pub struct Members<S: Store = MemoryStore>;
impl<S: Store> Members<S> {
    pub fn take(&self, record: &[u8]) -> Result<Taken, Error>;
    pub fn judge(&self, record: &[u8]) -> Result<(), Error>;
    pub fn own(&self) -> Own;
    pub fn get(&self, key: &PublicKey) -> Result<Member, Error>;
    pub fn watch(&self) -> Watch<S>;
    pub fn refused_at_start(&self) -> Vec<(PublicKey, Error)>;
}
pub struct Member;                 // key(), locators(), order()

// record
pub struct Record;
impl Record {
    pub fn from_stored(bytes: &[u8]) -> Result<Record, Malformed>;   // no signature checked
    pub fn to_bytes(&self) -> &[u8];
    pub fn network(&self) -> PublicKey;
    pub fn key(&self) -> PublicKey;
    pub fn order(&self) -> Order;
    pub fn locators(&self) -> &[SocketAddr];
    pub fn chain(&self) -> &Chain;
}

// transport
pub struct Endpoint<S: Store = MemoryStore>;
impl Endpoint {
    pub async fn bind(options, credentials, policy, random, ordering) -> Result<Endpoint, Error>;
}
impl<S: Store> Endpoint<S> {
    pub async fn bind_with(options, credentials, policy, random, ordering, store: S) -> Result<Endpoint<S>, Error>;
    pub fn members(&self) -> &Members<S>;
}
// Peer: chain(), public_key(), network(), group(), remote address; no id(), address(), subnet()
```

Every error field that named a node by `NodeId` names it by `PublicKey`.

## `cygnus-vpn`

```rust
pub mod address {
    pub struct NodeId;    // of(&PublicKey), address(Prefix), from_address, subnet(), partial_key(),
                          // uuid(), from_uuid, uuid_text, urn, from_uuid_text, FromStr, Display
    pub struct Prefix;    // new(octet), octet(), DEFAULT (fd)
    pub struct Subnet;    // network(Prefix), from_address, text, from_text, partial_key()
    pub struct PartialKey;// bits(), known(), matches(&PublicKey)
    pub enum Error;
}
```
