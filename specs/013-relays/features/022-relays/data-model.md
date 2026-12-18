# Data Model: Relays, the peer's side

**Plan**: [plan.md](plan.md)

## RelayUrl

- An `https` URL of at most 256 bytes (the table *Limits*), held as its text.
- Its host is a DNS name or an IP address, and its port defaults to 443.
- Refused at validation: another scheme; a user, password, query or fragment; text over the bound;
  text that does not parse.

## Relay — a relay the configuration declares

| Field | Type | Meaning |
|---|---|---|
| `url` | `RelayUrl` | Where it serves |
| `check` | `Check` | `Key(PublicKey)`: its certificate's key must be this one (R3); `WebPki`: checked under the Web PKI, a stock relay that applies no rule (FR-011) |

## Relays — the options of an endpoint

| Field | Type | Default | Bound |
|---|---|---|---|
| `home` | `Vec<Relay>` | empty: found at no relay but those its network announces | 4, with announced relays filling only what is left |
| `dial` | `Option<Vec<Relay>>` | `None`: the home relays | 16 |

Validation refuses any of these, naming the list and the place:
- a URL twice in one list;
- one URL declared with two checks;
- a list over its bound.

`Options::serves: Option<RelayUrl>` is the relay server the node runs: written into its record as
`cy-serves`, and `None` by default. Only `cygnus-relay` sets it.

## Known relays (`relay::known`, pure)

| Entry | From | Check | Home candidate | Dial relay |
|---|---|---|---|---|
| Declared home | `Relays::home` | its own | yes, first | yes when `dial` is `None` |
| Declared dial | `Relays::dial` | its own | no | yes |
| Announced | a member's record: role `relay`, `cy-serves`, a `relay` rule | `Key` of the record's signer | yes, after the declared, by key, while fewer than 4 | yes |

Operations:
- `announce(key, url)`, `withdraw(key)`: each returns what changed in the home candidates, for iroh's
  map.
- `check(host) -> Vec<Check>`: what the verifier accepts for a host.
- `dial_for(relays of a record) -> Vec<RelayUrl>`: the relays in common.
- `info(url) -> RelayInfo`: what the application is shown.

## RelayInfo — what the application is shown

| Field | Type | Meaning |
|---|---|---|
| `url` | `RelayUrl` | Where |
| `key` | `Option<PublicKey>` | The key it proves, when pinned |
| `rules` | `bool` | Whether it applies the network's rules: true only for a member of the network with the role `relay`. A relay under the Web PKI, or pinned but no member, applies none (FR-011) |

## Record claims (spec 007, the table *The record*)

| Claim | CBOR | Bound |
|---|---|---|
| `cy-relays` | an array of byte strings of 32 (a key) or text strings (a URL, for a relay under the Web PKI), none twice | 4; left out when empty |
| `cy-serves` | a text string, an `https` URL | 256 bytes; left out when none |

The node's **place** is its locators, its home relay and the URL it serves. A new record is signed when
the place differs from the one its last record names (007 FR-011).

## Events and errors

- `Event::Home(Option<RelayInfo>)`: the relay the node is at, when it changes.
- `Event::Path { key, route }`: a connection's path, at its opening and at each change. The route
  is `Route::Direct(SocketAddr)` or `Route::Relay(RelayInfo)` (not `Path`: `admission::Path` is the
  policy's).
- `Event::Relay { key, url, announced }`: what became of an announced relay — `Announced::Taken`,
  `Refused(relay::Error)` when it was not taken (the rules, a chain without the role, another
  endpoint of the same key), or `Left(why)` after it was.
- `Event::RelayRefused(relay::Error)`: a known relay's certificate refused at its handshake.
- `relay::Error` (FR-014) says the operation, the relay and the cause:
  - `Url { url, why }`: reading a URL;
  - `Declare { list, url, why }`;
  - `Shared { url, key }`: another endpoint with the same key holds it (FR-012);
  - `Judged { key, url, refused }`: the policy does not allow an announced relay;
  - `NotRelay { key, url }`: a member announces a relay its chain does not grant it to serve;
  - `Certificate { host, why }`: a relay's certificate refused;
  - `Unreachable { key, peer, dial }`: no relay in common, no locator.
- `access::Error::ListOwnPath { signer, entry, what }` (003 FR-015).
