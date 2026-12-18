# Quickstart: Keys only

**Plan**: [plan.md](plan.md)

## A store of the application's own

```rust
struct Kept { records: BTreeMap<PublicKey, Vec<u8>> }        // bytes, as a replicated store keeps them

impl Store for Kept {
    type Held<'a> = Box<Record>;
    fn get(&self, key: &PublicKey) -> Option<Box<Record>> {
        self.records.get(key).and_then(|bytes| Record::from_stored(bytes).ok()).map(Box::new)
    }
    fn keep(&mut self, record: Record) { self.records.insert(record.key(), record.to_bytes().to_vec()); }
    fn remove(&mut self, key: &PublicKey) { self.records.remove(key); }
    fn len(&self) -> usize { self.records.len() }
    fn keys(&self) -> impl Iterator<Item = PublicKey> + '_ { self.records.keys().copied() }
}

let endpoint = Endpoint::bind_with(options, credentials, policy, random, ordering, kept).await?;
for (key, why) in endpoint.members().refused_at_start() { /* taken out of the store */ }
let member = endpoint.members().get(&key)?;
```

## An address, in `cygnus-vpn`

```rust
let id = cygnus_vpn::address::NodeId::of(&key);
let address = id.address(Prefix::DEFAULT);       // fd00:…
```

## Validate the outcomes

| Scenario | Where | Expect | Covers |
|---|---|---|---|
| Yggdrasil's vectors, the round trips, every count, the prefixes | `crates/cygnus-vpn/src/address/tests.rs` | as before the move | 014 FR-028 to FR-035, SC-008 to SC-010 |
| A key with 128 leading zero bits, as text and in a link | `crates/cygnus-core/src/identity/key.rs`, `chain/tests.rs` | read like any key | 002 FR-001 |
| Every error and event names the key | the module tests | the key's 64 digits | 001 FR-014, SC-006 |
| The table's tests over a store made for the test | `crates/cygnus-core/src/members/tests.rs` | the same table as over `MemoryStore` | 007 FR-021 |
| A store holding four records at start: a member's, another network's, a revoked one, a forged one | same | three taken out and told; one followed | 007 FR-021, US1 |
| A store holding the node's own record at start | same | signed past at once | 007 FR-011 |
| The members find and dial each other by key | `crates/cygnus-core/src/transport/tests.rs` | as before, by key | 007 FR-009 |
| `mise run spec-status` | — | 005 FR-001 and 007 FR-010, FR-011, FR-013 left for the relays; 014 for the VPN | |
