# Research: Keys only

**Plan**: [plan.md](plan.md)

## R1 — A key is its 32 bytes

- **Decision**: `PublicKey` stays a newtype over `[u8; 32]`, made `#[repr(transparent)]`, `Copy`,
  ordered and hashed by its bytes, with `as_bytes() -> &[u8; 32]`, `from_bytes`, `to_bytes`, and
  `From` both ways with `[u8; 32]`. Every structure, event and error that named a node by its
  `NodeId` holds the `PublicKey` itself; `Display` writes the 64 lowercase hexadecimal digits, the only
  text form, for a person.
- **Rationale**: the maintainer asked that a key be carried as bytes wherever it can be; a transparent
  newtype is those bytes in memory (Principle XVI: a type that only names a value is that value), and
  keeps a key apart from any other 32 bytes at compile time.
- **Alternatives**: `[u8; 32]` bare in every signature — loses the type, and the strictness checks
  `from_text` and the chain's reader make; a short form of the key in errors — a derived name, which
  Principle VII now refuses.

## R2 — What leaves `cygnus-core`

- **Decision**: `identity` keeps the identity key, the public key and their errors. `NodeId`,
  `Prefix`, `Subnet`, `PartialKey`, the UUID forms, `PublicKey::id`, `Peer::id`, `address`, `subnet`,
  `Endpoint::id`, `Credentials::id`, `Member::address`, `subnet`, `Members::lookup`, the table's
  address and subnet indexes, `Options::prefix` and `[endpoint] prefix` all leave. The refusal of a
  key whose first 128 bits are zero leaves `PublicKey::refusal` and the chain's reader; the refusals of
  a key that is no point, or of small order, stay.
- **Rationale**: constitution 10.0.0, Principle VII; spec 001 FR-014, 002 FR-001.
- **Consequence**: a configuration that names `prefix` under `[endpoint]` is refused as an unknown key,
  as any unknown key is; `cygnus-vpn` will read the prefix from its own grammar (014 FR-012, FR-034).

## R3 — `cygnus-vpn`, a crate with one module for now

- **Decision**: `crates/cygnus-vpn`, a library crate (`publish = false` until the VPN is built), its
  module `address` the identity module's derivation moved over unchanged — `NodeId`, `Prefix`,
  `Subnet`, `PartialKey`, their text forms and conversions, their error enum —, `NodeId::of(&PublicKey)`
  in place of `PublicKey::id`, which `cygnus-core` no longer has. Its tests move with it,
  Yggdrasil's vectors among them. It depends on `cygnus-core` — the workspace's own crate, by path and
  version — and `thiserror`, both already in the lock. The module is pure: `core` and `alloc`.
- **Rationale**: Q5; the code is tested and specified, and moving it keeps both.
- **The contract**: `tests/contracts/cargo-deps.sh` holds a closed list per manifest and refuses a path
  dependency. `cygnus-vpn`'s manifest gets its own closed list, `cygnus-core thiserror`, and the one path
  the contract allows: `cygnus-core`, the workspace's own crate, which carries a version too, so that
  the manifest still names what crates.io would give. A path to anything else stays refused.

## R4 — The store

- **Decision**: a public trait in `members/store.rs`, pure:

  ```rust
  pub trait Store: Send + 'static {
      type Held<'a>: core::ops::Deref<Target = Record> where Self: 'a;
      fn get(&self, key: &PublicKey) -> Option<Self::Held<'_>>;
      fn keep(&mut self, record: Record);
      fn remove(&mut self, key: &PublicKey);
      fn len(&self) -> usize;
      fn keys(&self) -> impl Iterator<Item = PublicKey> + '_;
  }
  ```

  `MemoryStore`, the default, keeps the records in a map by key and lends them (`Held = &Record`). A
  store that keeps bytes — a merkv collection — reads a record back from them and gives it owned (a
  `Box<Record>`, or a type of its own that derefs to one).
- **Rationale**: Q1 and Q2. A generic resolves at build time, so the default store is a map read with
  no indirection (Principle XVI); the associated type lets a store lend or own without a copy for the
  one that can lend. Counting and going through the keys are what the bound, the subscription and the
  judgement at start need.
- **What `cygnus-core` keeps beside the store**: the policy's hold and the order of each record it
  follows, the node's own record as last signed, and nothing else of a record — so the store holds the
  one copy.
- **Trust**: the store is the application's, chosen when it is built. Between the node's start and its
  end, `cygnus-core` trusts what the store gives back for what it put in: a store that lied could only
  hand the transport a wrong locator, which the handshake catches, or a wrong order, which would make
  the node refuse newer records of that member. At the start, it trusts nothing (R6).
- **Alternatives**: a trait object — a vtable on every lookup, which Principle XVI reserves for choices
  made at run time; a store of bytes alone — every lookup on the default store would read a record
  again.

## R5 — `Record`, public

- **Decision**: the `record` module becomes public, `Record` with its reading accessors (`network`,
  `key`, `order`, `locators`, `chain`, `to_bytes`) and `Record::from_stored(bytes)`: a record read and
  parsed from bytes a store kept, its signature not checked — the judgement at start checks it.
  `Fields`, `Unverified` and signing stay inside the crate.
- **Rationale**: a store that keeps bytes must give back a `Record`; the type says what it holds, and
  `from_stored` says in its name that it checks nothing.

## R6 — Judged again at start

- **Decision**: `Members::new` goes through every key the store holds. The node's own record is
  passed to the ordering, so the node signs past it at once (007 FR-011). Every other record is judged
  as one the replication brings — its network, its chain to the root, its signature, the policy for
  `control` —; a refused one is removed from the store, and the refusals are kept, one per key, for the
  application to read (`Members::refused_at_start`). The records left are followed by the policy, as
  taken ones are. A store that holds more records than the bound — filled outside the node — has the
  records past it, in the order of its keys, removed and refused as `Full`.
- **Cost**: three Ed25519 checks for a record of two links, about 1.1 ms on the Pi: at most about
  4.5 s for a full table of 4 096. `Endpoint::bind_with` runs it on a blocking thread, never on the
  executor.
- **Rationale**: Q3. A store kept on disk may have been changed at rest, and the rules and lists may
  have changed while the node was down.

## R7 — The endpoint over a store

- **Decision**: `Endpoint<S: Store = MemoryStore>`. `Endpoint::bind(options, credentials, policy,
  random, ordering)` binds over a new `MemoryStore`, as today; `Endpoint::bind_with(…, store)` binds
  over the application's. `Endpoint::members()` gives `&Members<S>`; `Watch<S>` follows.
- **Rationale**: Q1. The default type keeps every application that plugs nothing in unchanged.

## R8 — The table by key

- **Decision**: `members::Table` and its indexes are gone: `Members` asks the store, and counts the
  bound itself — the node's own record always has its place. `Member` holds the key, the locators and
  the order. `Members::get(key)` is the one lookup.
- **Rationale**: 007 FR-009, FR-017, FR-021.

## R9 — Measuring

- **Decision**: the table's timing test (`taking_and_looking_up_are_timed`) times `get` by key; a new
  test times the judgement at start of 256 records, and the result for 4 096 is reported from it.
