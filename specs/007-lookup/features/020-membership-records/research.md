# Research: Membership records

Every decision of the plan that was not the maintainer's, with what was weighed.

## R1 — A record is a COSE_Sign1 message, like a link and a list

- **Decision**: a record is a tagged COSE_Sign1 message whose protected header is exactly
  `{1: -8, 16: "cygnus-record-v1"}`, its unprotected header empty, and its payload a map of the claims of
  spec 007's table *The record*. Every claim is known and written once. Empty lists are left out, in
  CBOR's deterministic form. It is read by `cose::open`, the strict reader that links and revocation
  lists already share.
- **Why**: links and lists already are COSE_Sign1 messages under a type of their own. The maintainer
  kept COSE and CWT, with cygnus's own strict decoder, over ad hoc formats (chain-v2 work). A third
  format in the same envelope adds no reader, no parser and no test path. The type in the protected
  header keeps a record from passing as a link or a list, whatever roles its key holds (Principle V).
  The specification's earlier fixed layout, `cygnus-record-v2` with a version byte, counted the binary
  record of the lookup among linked nodes, deleted in the explicit-connections work: nothing reads it.
- **Alternatives**: the fixed binary layout (a second parser, its own bounds, its own errors); CBOR
  without COSE (the type and the signature structure written by hand, again).

## R2 — The order is shared, the ordering is a trait

- **Decision**: `Order` (an `epoch` and a `count`, compared first by first) moves from
  `access/revocation.rs` to a new pure module `order/`, which the lists and the records share. The same
  module declares the ordering interface:

  ```rust
  pub trait Ordering: Send {
      /// An order greater than every order given or passed; `None` when there is none.
      fn next(&mut self) -> Option<Order>;
      /// Every order given from now on is greater than `seen`.
      fn pass(&mut self, seen: Order);
  }
  ```

  It ships two implementations:
  - `Timeless`, the default. It is built from the epoch the application persists and raises at each
    start; it counts from there in memory, and when the count runs out it moves to the next epoch.
  - `Timed<C: Clock>`. Its epoch is the microseconds since 1970 that the clock reads, never below
    `FLOOR` and never below the last epoch it gave. Its count is 0 on a new epoch, and counts on when the
    reading has not moved. `Clock` is a trait of one method, `now() -> Option<u64>`. `SystemClock` reads
    `std::time::SystemTime`, at the edge (`order/clock.rs`).

  `FLOOR` is a date fixed in the source, 2026-12-01 00:00 UTC (1 796 083 200 000 000 µs).
- **Why**: the maintainer's answer (access-rules work, Q5): an interface, two implementations shipped,
  timeless the default, with merkv and egregora each declaring the same interface and none depending on
  another. `Timed` is generic over its clock, so it costs one direct call and stays pure, on `core`. A
  microcontroller gives it its own clock (Principles XV, XVI). The application hands the ordering in as
  `Box<dyn Ordering>`: one call per record signed, never on a packet's path.
- **The floor**: a date in the source keeps the build reproducible. A floor from the build's own time
  (the earlier idea, `build.rs`) would make two builds of the same source differ. A host whose clock
  has not been set — near 1970 until it syncs, as this project's own Pi is — starts from the floor and
  counts, and moves to the clock's reading once that passes it.
- **Alternatives**: one ordering with options (couples the core to both); the time-based ordering the
  default (cygnus reads no clock unless asked: Principle II's "a clock it may not have").

## R3 — A record of the node's own key that comes back newer

- **Decision**: the replication may bring a record of the node's own key that is not the one it signed
  last, with an order not below its own. Then the node calls `pass` with that order, signs a new record
  at once and offers it, and the record brought back is neither kept nor offered. One that is older is
  ignored. The node's own record is never judged by its policy: it is the node's.
- **Why**: a node whose application lost its epoch signs, at its start, below what its network holds,
  and every member ignores that record as not newer. The network's record of it then reaches it, and it
  takes its place back in one round, with no message of its own and no timer (Principle XIII). Two
  nodes sharing one key — a key copied — keep raising each other's order, one step at a time. The
  remedy is the owner's: revoke the key. A stolen key's thief can sign any order, the greatest
  included, but a stolen key is revoked anyway (Principle V).
- **Alternatives**: refuse the record brought back and wait (the node stays unreachable by its record
  until it restarts with a greater epoch); trust any record of the own key (a copy of the key would
  rewrite the node's locators unseen).

## R4 — When the node signs, and what

- **Decision**: the endpoint signs its record:
  - when it binds;
  - each time the transport reports that its own addresses changed (iroh's `Endpoint::watch_addr`,
    through `iroh::Watcher`, re-exported: no new dependency), and only when the set of locators changed;
  - on R3.

  The locators are the IP addresses and ports iroh reports, without duplicates and sorted, the first 16
  of them. The claims `cy-relays` and `cy-distances` stay out until the relays work, which gives them
  values (spec 013, FR-002, FR-005). 007 FR-011's deviation row narrows to them then.
- **Why**: the record changes only on an event (FR-011, FR-018). iroh publishes its addresses as a
  watcher, so the endpoint follows events and runs no timer. Sorting makes the record of the same
  addresses the same record, so the endpoint never signs anew for a reordering.

## R5 — Judging a record: the cheap checks first

- **Decision**: `take` and `judge` (FR-015) run, in this order:
  1. size: at most 64 KiB, before anything is read;
  2. COSE and the claims, strictly;
  3. the network;
  4. the node's own key (R3);
  5. the order against the one held (no signature is checked for a record that is not newer);
  6. the chain: it validates to the network's root with `cy-key` as its leaf, or it is empty and
     `cy-key` is the root;
  7. the record's signature under `cy-key`;
  8. the policy, as a candidate (R6);
  9. the table's bound, for a new key.

  `judge` stops there; `take` keeps the record, and its hold.
- **Why**: hard rule 4, and SC-001. A replay of a record already held — the commonest thing a
  replication brings — costs a decode and a comparison, never a signature. Refusing a record whose
  order is not greater before its signature is checked refuses nothing a member could not have sent: a
  valid record that is not newer is ignored anyway.

## R6 — A record is judged with no path

- **Decision**: `admission::Path` gains `Record`: no connection, a member's record judged for the
  members' table. A record is judged as a candidate of the members' protocol (`Purpose::Members`) on the
  accepting side, on `Path::Record`. `access` asks no qualifier of it (003 FR-011, the maintainer's
  answer Q1). A policy of the application's sees `Path::Record` and decides for itself.
- **Why**: a rule's qualifiers say how a member's connections must go, not whether it is a member; the
  connections of the members' protocol are still asked them. Judging a record on `Path::Unknown` would
  leave out of the table every member whose `control` rule has a qualifier.

## R7 — Holds, verdicts and locks

- **Decision**: the members' state is one `Mutex`, changed through one function (hard rule 7). The
  policy is never called with it held, and holds are dropped after it is released. A record's verdicts
  reach the table through a flag of the record's own: `on` sets the flag, then removes the record when
  it is the one held. `take` puts the record in, then reads the flag under the same lock. A verdict that
  comes between the judgement and the putting in is never lost. `Regrouped` changes nothing in the
  table.
- **Why**: `access` calls `on` with its own lock held. If the table called the policy with its lock
  held, the two locks would be taken in both orders, and could deadlock. Taken this way, the order is
  always the policy's, then the table's.

## R8 — The table

- **Decision**: a pure `Table` (`members/table.rs`, on `alloc`). It holds:
  - the records, by key, in a `BTreeMap`;
  - an index of addresses to keys and one of /64 subnets to keys, each a `BTreeMap` to a small set, so
    that two records matching one lookup are named, never chosen between (FR-009);
  - the bound, 4 096 records, the node's own counted.

  An entry keeps the record's bytes and what was read from them.
- **Memory**: a record is at most about 5.3 KiB — four links of 1 024 bytes, 16 locators, the claims —,
  and typically under 700 bytes (one or two links). At the bound: at most about 21 MiB, typically under
  3 MiB.
- **Tuned both ways**: one form for now. An index costs about 100 bytes a record, against a scan of
  4 096 records per lookup. A form for small devices — no index, the bound lowered by the application —
  comes when a device needs it (Principle XV, "Tuned both ways").

## R9 — The members' protocol on the endpoint

- **Decision**:
  - `Options::members` turns the protocol on (off by default). `Options::members_alpn` names it,
    `cygnus-members` by default, which the configuration refuses when it equals the application's name.
    Its version is 1.
  - The endpoint holds a second admission (`Purpose::Members`). When the protocol is on, its server
    configuration takes both protocols' ALPNs.
  - An accepted connection goes to the members' queue when its ALPN is the members' protocol, and to the
    application's otherwise. Both kinds share one ceiling of connections.
  - `Endpoint::dial_members` and `Endpoint::accept_members` give the replication its connections; with
    the protocol off, `dial_members` fails with `Error::Unserved` and `accept_members` gives `None`.
    (Planned as `Members::dial` and `Members::accept`; built on the endpoint, so the table holds no
    transport, and the endpoint gives the table with `Endpoint::members`.)
- **Why**: FR-001, FR-002. The members' name may differ from `cygnus-members` for the same reason the
  application's may: the name is readable in the first packet of every connection (QUIC's Initial
  packets are protected by keys anyone can derive), and the maintainer wants nothing cygnus-specific
  readable when an owner says so. egregora's adapter already asks for "the protocol name the
  application gives — cygnus's members' protocol when it gives none" (egregora 001 FR-012).

## R10 — A dial by key alone

- **Decision**: `Endpoint::dial(key, &[])` and `Endpoint::dial_members(key, &[])` take the locators the table
  holds for the key, when the configuration uses the members' records, together with those the
  configuration names for it (the maintainer's answer Q2). With none, the dial fails at once, naming the
  key. Locators given by the dial are taken alone.
- **Why**: 004 FR-025 as amended. iroh tries every address of an `EndpointAddr` and keeps the path that
  works, so a stale locator costs a probe, not the dial. The handshake proves the key either way.

## R11 — The lists, for the replication

- **Decision**: `Access` gains:
  - `judge_list(bytes)`: the checks of `take_list`, nothing kept (FR-015);
  - `offered()`: a subscription to every list the revocations took, newer than its signer's last, from
    the replication or the application (FR-019).

  `take_list` stays as it is. Every record held stays judged through its hold, so a list that revokes a
  member drops its record at once, as it closes the member's connections.
- **Why**: the lists live with the revocations they feed; the table holds records only. A replication
  talks to the table for records and to the policy for lists, and the policy stays pluggable.

## R12 — The subscription to the table

- **Decision**: `Members::watch()` gives the whole table first: every member, with its key, address,
  subnet, locators and order, and the open connections of the members' protocol, by their peer's key.
  Then come the changes: a record taken — a new member's, or a newer one replacing a member's record —,
  a record dropped and why, a connection opened or ended, a new key refused at the bound (once per key),
  and a record that could not be signed, with the error why. A bounded broadcast
  carries the changes. A subscriber that falls behind gets the whole table again, never a gap. No
  record's bytes or signature are shown (FR-013).

## R13 — Signing

- **Decision**: `IdentityKey::sign` leaves `#[cfg(test)]`: ed25519-dalek's signing (RFC 8032 §5.1.6,
  deterministic), with the key the identity already holds in ed25519-dalek's `SigningKey`. `cose/` gains
  the writing half: a deterministic CBOR writer (head, unsigned integer, bytes, text, array, map) and
  `cose::sign`, which builds the protected header and the signature structure the reader checks.
- **Why**: no new cryptography and no new dependency. ed25519-dalek already verifies every link and
  list, and iroh signs with it too.

## R14 — Errors

- **Decision**: `members::Error` (thiserror), each variant naming the operation — take or judge
  (`Operation`), look up and offer in their own words — and the key or the address:
  - over the size: the size and the limit;
  - not a record: the reader's fault;
  - another network;
  - not newer: the order held and the order brought;
  - a chain that does not reach the root;
  - a signature that does not verify;
  - refused by the policy, with its code and reason;
  - the table full: the bound;
  - nothing found;
  - two matches, naming both keys;
  - no greater order.

  `record::Malformed` says what a record's bytes lack; the members' protocol off is the transport's
  `Error::Unserved`.

## R15 — Configuration

- **Decision**: `Options` gains:
  - `members` (off) and `members_alpn` (`cygnus-members`);
  - `found`: `records`, on — whether a dial reads the members' table — and `peers`, the peers named,
    each a key and at most 16 locators, at most 4 096 of them.

  The TOML form is `[endpoint] members`, `members-alpn`, `[found] records`, and `[[found.peers]]` with
  `key` and `locators`. A bad entry is refused at its path. 005 FR-001's deviation row keeps the relays
  alone.

## R16 — Measuring

- **Decision**: a test times `take` of a record with a chain of two links, and a lookup, over 1 000
  runs each, in the test container on this Pi (the "small host" of SC-001 and SC-002). A four-link
  record is timed and reported too. The chain-v2 work measured a four-link validation at 1.22 ms here,
  so SC-001's 1 ms may not hold for the longest chain; if it does not, the result goes to the maintainer
  as it is, and the criterion is not loosened.
- **Measured** (debug build, ed25519-dalek and sha2 compiled optimized; mean and fastest tenth of 1 000
  runs, the fastest tenth judged, since the suite runs tests side by side):
  - one Ed25519 check: 0.36 ms — the floor no build goes under;
  - the first record of a key, two links: 1.88 ms at first — five checks, the chain checked by the table
    and again by the policy —, then 1.33 ms mean, 1.25 ms fastest tenth — three checks, 1.06 ms of it;
  - a newer record of a key held, the same chain: 0.82 ms mean, 0.69 ms fastest tenth — one check;
  - the first record of four links: 3.41 ms at first, then 2.1 ms;
  - a lookup: 5 µs.

  SC-002 holds; SC-001 holds for a newer record, not for a first one on this host, whose three checks
  alone pass the millisecond. Reported to the maintainer as it is.
- **Two changes the measuring brought** (not in the plan above):
  - a link remembers that its signature was checked, and what was found, in the parsed link and every
    clone of it (`chain`): the bytes never change once read, so a chain checked by the table — or the
    transport — is validated again by the policy at no cost;
  - a newer record whose chain is the same links as the held record's takes the held chain, so its
    links are not checked again (`record::Unverified::reusing`).
