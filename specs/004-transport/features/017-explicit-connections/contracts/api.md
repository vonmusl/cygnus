# Contract: What Changes in `cygnus-core`'s Public Interface

**Plan**: [../plan.md](../plan.md)

Removed:

```rust
pub mod lookup;                                   // the whole module, with the feature `lookup`
config::Table; config::Lookup; config::LookupPeer; // and Options::table, Options::lookup
admission::Purpose::Lookup;
// the features `table` and `lookup`
```

Changed:

```rust
impl Default for config::Options { /* port_mapping: false */ }
pub enum transport::Error {
    // ...
    /// A dial named a key and no locator, and nothing else holds one for it (spec 004, FR-025).
    NoLocator { key: PublicKey },
}
```

`Endpoint::dial(key, locators)` keeps its signature; with no locator it now fails at once.
