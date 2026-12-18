# Contract: the relays in `cygnus-core`'s interface

**Plan**: [plan.md](plan.md)

Additions only. Nothing public is removed.

## `cygnus_core::relay`

```rust
pub const MAX_HOME: usize = 4;
pub const MAX_DIAL: usize = 16;
pub const MAX_URL: usize = 256;

pub struct RelayUrl(/* private */);
impl RelayUrl {
    pub fn parse(text: &str) -> Result<RelayUrl, Error>;
    pub fn as_str(&self) -> &str;
}
impl Display for RelayUrl;  // its text

pub enum Check { Key(PublicKey), WebPki }
pub struct Relay { pub url: RelayUrl, pub check: Check }
#[derive(Default)]
pub struct Relays { pub home: Vec<Relay>, pub dial: Option<Vec<Relay>> }

pub struct RelayInfo { pub url: RelayUrl, pub key: Option<PublicKey>, pub rules: bool }

#[non_exhaustive]
pub enum Error {
    Url { url: String, why: &'static str },                        // reading
    Declare { list: &'static str, url: String, why: &'static str }, // declaring
    Shared { url: RelayUrl, key: PublicKey },                       // registering (FR-012)
    Judged { key: PublicKey, url: RelayUrl, refused: Refused },     // judging an announced relay
    NotRelay { key: PublicKey, url: RelayUrl },                     // its chain grants no `relay`
    Certificate { host: String, why: &'static str },                // checking a relay's certificate
    Unreachable { key: PublicKey, peer: Listed<RelayRef>, dial: Listed<RelayUrl> }, // choosing
}
```

## `cygnus_core::config`

```rust
pub struct Options { /* … */ pub relays: Relays, pub serves: Option<RelayUrl> }
```

The TOML form:

```toml
[endpoint]
serves = "https://relay.example.net"      # only for a node that runs a relay server

[[relays.home]]
url = "https://relay.example.net"
key = "<64 hexadecimal digits>"           # or: webpki = true

[[relays.dial]]                           # left out: the home relays
url = "https://relay.example.org"
webpki = true
```

A relay table holds a `url` and exactly one of `key` and `webpki = true`.

## `cygnus_core::record::Record` and `cygnus_core::members::Member`

```rust
pub enum RelayRef { Key(PublicKey), Url(RelayUrl) }
impl Record { pub fn relays(&self) -> &[RelayRef]; pub fn serves(&self) -> Option<&RelayUrl>; }
impl Member { pub fn relays(&self) -> &[RelayRef]; pub fn serves(&self) -> Option<&RelayUrl>; }
```

## `cygnus_core::transport`

```rust
impl<S: Store> Endpoint<S> {
    pub fn home(&self) -> Option<RelayInfo>;        // the relay the node is at now
    pub fn relays(&self) -> Vec<RelayInfo>;         // every relay it may use now
}
pub enum Route { Direct(SocketAddr), Relay(RelayInfo) }   // not `Path`: admission::Path is the policy's
impl Connection { pub fn route(&self) -> Option<Route>; }

// Event becomes non_exhaustive, and gains:
Event::Home(Option<RelayInfo>)
Event::Path { key: PublicKey, route: Route }
Event::RelayRefused(relay::Error)                                 // a known relay's certificate refused
Event::Relay { key: PublicKey, url: RelayUrl, announced: Announced } // an announced relay
#[non_exhaustive] pub enum Announced { Taken, Refused(relay::Error), Left(String) }

// Error gains:
Error::Relay(relay::Error)
```

## `cygnus_core::access`

```rust
// Error gains:
Error::ListOwnPath { signer: PublicKey, entry: Revocation, what: &'static str }
// what: "its own signer", "the network's root", "an issuer on its signer's chain", "a link of its signer's chain"
```
