# Data Model: Membership records

## Order (`order/`, new, pure)

| Entity | Fields | Rules |
|---|---|---|
| `Order` | `epoch: u64`, `count: u64` | compared by `epoch`, then by `count`; moved here from `access/revocation.rs`, shared by revocation lists and records |
| `Ordering` (trait) | `next() -> Option<Order>`, `pass(Order)` | `next` gives an order greater than every one given or passed, or `None` when none is left; the application may implement it |
| `Timeless` | epoch, count | the default: built from the epoch the application persists and raises at each start; counts in memory; the next epoch when the count runs out |
| `Clock` (trait) | `now() -> Option<u64>` | microseconds since 1970 in UTC, `None` when it cannot be read |
| `Timed<C: Clock>` | clock, last order | epoch = the greatest of the reading, `FLOOR` and the last epoch; count 0 on a new epoch, counting on otherwise |
| `FLOOR` | `1 796 083 200 000 000` | 2026-12-01 00:00 UTC, fixed in the source |
| `SystemClock` (`order/clock.rs`, the edge) | — | reads `std::time::SystemTime` |

## Record (`record/`, new, pure)

| Entity | Fields | Rules |
|---|---|---|
| `Record` | network, key, order, locators (≤ 16), chain, its bytes | read from a COSE_Sign1 message of the type `cygnus-record-v1` (spec 007, *The record*); the signature checked apart (`verify`), so that the order can be compared first |
| `Fields` | network, key, order, locators, chain | what the node signs; `Record::sign(&Fields, &IdentityKey)` writes the message |
| `record::Error` | `Shape`, `Claim { claim, reason }`, `Locator { reason }`, `Chain(chain::Error)`, `Signature` | what a record's bytes lack |
| `MAX_RECORD` | 65 536 | the bytes handed in, checked before anything is read (FR-012) |
| `MAX_LOCATORS` | 16 | a record's locators |

## Table (`members/table.rs`, new, pure)

| Entity | Fields | Rules |
|---|---|---|
| `Table` | records by key, address → keys, subnet → keys, the bound, the prefix, the node's own key | holds at most `MAX_MEMBERS` (4 096), the node's own counted and its place always kept; a new key is refused at the bound; a newer record of a key held always replaces it |
| `Unput` | `NotNewer { held }` · `Full` | why a record is not put in |
| `Found` | one key, or two keys that match | a lookup by address, by subnet or by key |

## Members (`members/mod.rs`, new, the live part)

| Entity | Fields | Rules |
|---|---|---|
| `Members` | the table, the holds, the own record, the ordering, the policy, the network, the members' connections, the subscribers | one `Mutex`, changed through one function (hard rule 7); the policy never called with it held (research R7) |
| `Member` | key, address, subnet, locators, order | what a lookup and a subscription show: no bytes, no signature (FR-013) |
| `Taken` | `Kept` · `Same` · `Passed` | a record kept; the record already held; the own key's record brought back, the node signing past it (research R3) |
| `Change` | `Whole { members, links }` · `Taken(Member)` · `Dropped { key, why }` · `Opened(key)` · `Ended(key)` · `Full { key, bound }` · `Unsigned(Error)` | the subscription: the whole table first, then each change |
| `Dropped` | `Revoked(Refused)` | why a record left the table; one replaced by a newer record is told as `Taken` |
| `Own` | a watch of the own record's bytes | what the replication offers (FR-001) |
| `members::Error` | as research R14 | each names the operation and the key or address |

## Admission (`admission/`)

| Entity | Change |
|---|---|
| `Path` | gains `Record`: no connection, a member's record judged for the members' table; a policy's qualifiers are not asked of it (003 FR-011) |

## Access (`access/`)

| Entity | Change |
|---|---|
| `Access` | gains `judge_list(bytes)` and `offered()`, a subscription to every list taken (FR-015, FR-019); asks no qualifier on `Path::Record` |
| `Order` | moves to `order/` |

## Configuration (`config/`)

| Entity | Fields | Rules |
|---|---|---|
| `Options::members` | `bool`, off | whether the endpoint serves the members' protocol |
| `Options::members_alpn` | bytes, `cygnus-members` | 1 to 255 bytes, never the application's name |
| `Options::found` | `Found { records: bool, peers: Vec<Named> }` | `records` on: a dial with no locators reads the members' table |
| `Named` | key, locators | at most 4 096 peers, each with 1 to 16 locators, no key twice |

## Transport (`transport/`)

| Entity | Change |
|---|---|
| `Endpoint::bind` | takes the ordering, `Box<dyn Ordering>` |
| `Endpoint::members()` | the members' handle |
| `Endpoint::dial` | with no locator, the table's and the named peers' (004 FR-025) |
| `Error` | `Unserved`: the members' protocol is off |
