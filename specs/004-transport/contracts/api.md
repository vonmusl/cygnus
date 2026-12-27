# Contract: cygnus-aws-lc

**Plan**: [plan.md](../plan.md) · **Requirement**: 004 FR-043

```rust
/// A key exchange the crate offers.
pub enum Exchange { X25519MlKem768, X25519 }

impl Exchange {
    /// The key exchange, as `cygnus-core`'s interface takes it; one object for the process.
    pub fn get(self) -> &'static dyn cygnus_core::backend::KeyExchange;
}

/// A cipher suite the crate offers.
pub enum Suite { ChaCha20Poly1305, Aes256Gcm, Aes128Gcm }

impl Suite {
    /// The suite, as `cygnus-core`'s interface takes it; one object for the process.
    pub fn get(self) -> &'static dyn cygnus_core::backend::CipherSuite;
}

/// AWS-LC's signature checks of the Web PKI; one table for the process.
pub fn web_pki() -> &'static [&'static dyn cygnus_core::backend::WebPki];

/// AWS-LC's generator.
pub struct Generator;
impl cygnus_core::random::Random for Generator { /* … */ }

/// A backend on AWS-LC: key exchanges and suites in the application's order, every Web PKI check,
/// AWS-LC's generator.
pub struct AwsLc { /* … */ }

impl AwsLc {
    /// X25519MLKEM768, X25519; ChaCha20-Poly1305, AES-256-GCM, AES-128-GCM — one for the process.
    pub fn recommended() -> &'static AwsLc;
    /// The application's lists, in its order; refused when one is empty, names a value twice, or the
    /// suites leave out AES-128-GCM.
    pub fn new(exchanges: &[Exchange], suites: &[Suite]) -> Result<AwsLc, Error>;
}

impl cygnus_core::random::Random for AwsLc { /* AWS-LC's generator */ }
impl cygnus_core::backend::Backend for AwsLc { /* its lists, every Web PKI check */ }

/// Why a list was refused.
pub enum Error {
    /// No key exchange, or no suite.
    Empty { what: &'static str },
    /// A value named twice.
    Twice { what: &'static str, name: &'static str },
    /// Suites without AES-128-GCM, which QUIC's Initial packets need.
    NoInitialSuite,
}
```

The endpoint takes the backend as `&'static`: `recommended()` is one already; what `new` gives is kept
for the process by the application.
