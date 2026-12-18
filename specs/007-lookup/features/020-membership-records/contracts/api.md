# Contract: `cygnus-core`'s Members Interface

**Plan**: [../plan.md](../plan.md)

## Order (`order`)

```rust
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Order { pub epoch: u64, pub count: u64 }
impl Order {
    pub const fn new(epoch: u64, count: u64) -> Order;
    pub const fn after(self) -> Option<Order>;           // count + 1, else the next epoch, else none
}                                                         // Display: "epoch.count"

pub trait Ordering: Send {
    fn next(&mut self) -> Option<Order>;                 // greater than every order given or passed
    fn pass(&mut self, seen: Order);                     // every later order greater than `seen`
}

pub struct Timeless { /* … */ }
impl Timeless { pub const fn new(epoch: u64) -> Timeless; }   // the application persists and raises the epoch

pub trait Clock: Send { fn now(&self) -> Option<u64>; }  // microseconds since 1970, UTC
pub const FLOOR: u64 = 1_796_083_200_000_000;            // 2026-12-01 00:00 UTC
pub struct Timed<C: Clock> { /* … */ }
impl<C: Clock> Timed<C> { pub fn new(clock: C) -> Timed<C>; }
pub struct SystemClock;                                  // std::time::SystemTime
```

## Admission (`admission`)

```rust
pub enum Path { Direct(core::net::SocketAddr), Relayed, Unknown, Record }   // Record: no connection
```

## Access (`access`)

```rust
impl Access {
    pub fn judge_list(&self, bytes: &[u8]) -> Result<(), Error>;   // take_list's checks, nothing kept
    pub fn offered(&self) -> Offered;                             // every list taken from now on
}
pub struct Offered { /* … */ }
impl Offered { pub async fn next(&mut self) -> Option<Vec<u8>>; }   // None once the policy is gone
```

## Members (`members`)

```rust
pub const MAX_MEMBERS: usize = 4096;
pub const MAX_RECORD: usize = 65_536;
pub const MAX_LOCATORS: usize = 16;
pub const MEMBERS_VERSION: u16 = 1;
pub use crate::record::Malformed;                         // what a record's bytes lack

pub struct Member { /* … */ }
impl Member {
    pub fn key(&self) -> PublicKey;
    pub fn address(&self) -> Ipv6Addr;
    pub fn subnet(&self) -> Ipv6Addr;
    pub fn locators(&self) -> &[SocketAddr];
    pub fn order(&self) -> Order;
}

pub enum Taken { Kept, Same, Passed }
pub enum Dropped { Revoked(Refused) }                     // a replacement is told as `Change::Taken`
pub enum Change {
    Whole { members: Vec<Member>, links: Vec<PublicKey> },
    Taken(Member),
    Dropped { key: PublicKey, why: Dropped },
    Opened(PublicKey),
    Ended(PublicKey),
    Full { key: PublicKey, bound: usize },
    Unsigned(Error),
}

impl Members {                                            // a clone is the same table
    pub fn take(&self, record: &[u8]) -> Result<Taken, Error>;      // FR-016, FR-017
    pub fn judge(&self, record: &[u8]) -> Result<(), Error>;        // FR-015: nothing kept
    pub fn own(&self) -> Own;                                       // FR-001, FR-011
    pub fn lookup(&self, address: Ipv6Addr) -> Result<Member, Error>;   // an address or one in a subnet
    pub fn get(&self, key: &PublicKey) -> Result<Member, Error>;
    pub fn watch(&self) -> Watch;                                   // FR-013
}
pub struct Own { /* … */ }
impl Own { pub fn now(&self) -> Option<Vec<u8>>; pub async fn changed(&mut self) -> Option<Vec<u8>>; }
pub struct Watch { /* … */ }
impl Watch { pub async fn next(&mut self) -> Option<Change>; }

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error { /* research R14: take and judge name their Operation, look up and offer their own */ }
pub enum Operation { Take, Judge }
```

## Transport (`transport`)

```rust
impl Endpoint {
    pub async fn bind(options: Options, credentials: Credentials, policy: Arc<dyn Admission>,
                      random: SharedRandom, ordering: Box<dyn Ordering>) -> Result<Endpoint, Error>;
    pub fn members(&self) -> &Members;
    pub async fn dial(&self, key: PublicKey, locators: &[SocketAddr]) -> Result<Connection, Error>;
        // no locator given: the table's (when found.records) and the named peers'
    pub async fn dial_members(&self, key: PublicKey, locators: &[SocketAddr]) -> Result<Connection, Error>;
    pub async fn accept_members(&self) -> Option<Connection>;       // None when off or closed
}
pub enum Error { /* …, */ Unserved }   // the members' protocol is off
```

## Configuration (`config`)

```rust
pub struct Options { /* …, */ pub members: bool, pub members_alpn: Vec<u8>, pub found: Found }
pub struct Found { pub records: bool, pub peers: Vec<Named> }
pub struct Named { pub key: PublicKey, pub locators: Vec<SocketAddr> }
pub const MAX_NAMED: usize = 4096;
```

```toml
[endpoint]
members = true                 # serve the members' protocol; off by default
members-alpn = "cygnus-members"

[found]
records = true                 # a dial with no locators reads the members' table

[[found.peers]]
key = "<64 hexadecimal digits>"
locators = ["192.0.2.7:7523", "[2001:db8::7]:7523"]
```
