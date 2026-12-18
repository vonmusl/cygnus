# Data Model: Keys only

**Plan**: [plan.md](plan.md)

## Identity (`cygnus-core`, `identity/`)

| Entity | Fields | Rules |
|---|---|---|
| `PublicKey` | 32 bytes | transparent over `[u8; 32]`; refused when no Ed25519 point or of small order; written as 64 lowercase hexadecimal digits for a person; the one name of a node |
| `IdentityKey` | the signing key | unchanged; gives its `PublicKey` |
| `identity::Error` | reading a key | the operations draw and read alone (001 FR-009) |

`NodeId`, `Prefix`, `Subnet` and `PartialKey` leave for `cygnus-vpn`.

## Members (`cygnus-core`, `members/`)

| Entity | Fields | Rules |
|---|---|---|
| `Store` (trait) | — | keep, remove and get a record by key; count; go through the keys; `Held` lends or owns a `Record` |
| `MemoryStore` | records by key | the default; lends what it keeps |
| `Members<S>` | the store, the holds and orders followed, the ordering, the own record, the bound, the members' connections, the refusals at start | the bound counted by `Members`, the node's own place kept; one lock, changed through one function |
| `Member` | key, locators, order | no address, no subnet |
| `Record` | bytes, network, key, order, locators, chain | public; `from_stored` reads a stored record without checking its signature |

## Transport (`cygnus-core`, `transport/`)

| Entity | Change |
|---|---|
| `Endpoint<S>` | generic over the store, `MemoryStore` by default; `bind_with` takes the store |
| `Peer` | chain, key, network, group; no identifier, address or subnet |
| `Error`, `Event` | name the key |

## Address (`cygnus-vpn`, `address/`)

| Entity | Fields | Rules |
|---|---|---|
| `NodeId` | 120 bits | `NodeId::of(&PublicKey)`; as `cygnus-core` had it |
| `Prefix` | one octet | `fd` by default; the octets with a meaning refused |
| `Subnet` | 56 bits | as before |
| `PartialKey` | bits and their count | as before; matches a `PublicKey` |
| `address::Error` | derive, read, convert | as before (014 FR-035) |
