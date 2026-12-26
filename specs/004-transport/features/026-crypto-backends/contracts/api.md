# Contract: `cygnus-core` 0.2.0's interface, as this feature changes it

What an application writes against. Everything not listed keeps its 0.1.0 form.

## New: `cygnus_core::backend`

```rust
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;
pub const SAMPLE_LEN: usize = 16;
pub const INITIAL_SUITE: u16 = 0x1301;      // TLS_AES_128_GCM_SHA256, which every backend gives
pub const MAX_KEY_EXCHANGES: usize = 16;
pub const MAX_CIPHER_SUITES: usize = 16;
pub const MAX_WEB_PKI: usize = 64;
pub const MAX_KEY_LEN: usize = 32;

pub trait Backend: Random + Sync + 'static {
    fn key_exchanges(&self) -> &[&'static dyn KeyExchange];
    fn cipher_suites(&self) -> &[&'static dyn CipherSuite];
    fn web_pki(&self) -> &[&'static dyn WebPki] { &[] }
}

pub trait KeyExchange: Send + Sync + core::fmt::Debug {
    fn group(&self) -> u16;
    fn start(&self) -> Result<Box<dyn PendingExchange>, CryptoError>;
    fn respond(&self, peer: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError>; // provided
}
pub trait PendingExchange: Send + Sync {
    fn share(&self) -> &[u8];
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError>;
}

pub trait CipherSuite: Send + Sync + core::fmt::Debug {
    fn suite(&self) -> u16;
    fn key_len(&self) -> usize;
    fn key_schedule(&self) -> &'static dyn KeySchedule;
    fn aead(&self, key: &[u8]) -> Result<Box<dyn Aead>, CryptoError>;
    fn header_protection(&self, key: &[u8]) -> Result<Box<dyn HeaderProtection>, CryptoError>;
    fn confidentiality_limit(&self) -> u64; // provided: 1 << 23
    fn integrity_limit(&self) -> u64;       // provided: 1 << 36
}
pub trait Aead: Send + Sync {
    fn seal(&self, nonce: &[u8; NONCE_LEN], aad: &[u8], in_out: &mut [u8]) -> Result<[u8; TAG_LEN], CryptoError>;
    fn open(&self, nonce: &[u8; NONCE_LEN], aad: &[u8], in_out: &mut [u8], tag: &[u8; TAG_LEN]) -> Result<(), CryptoError>;
}
pub trait HeaderProtection: Send + Sync {
    fn mask(&self, sample: &[u8; SAMPLE_LEN]) -> Result<[u8; 5], CryptoError>;
}

pub enum Hash { Sha256, Sha384 }            // const fn output_len(self) -> usize: 32 or 48
pub trait KeySchedule: Send + Sync + core::fmt::Debug {
    fn hash(&self) -> Hash;
    fn start(&self) -> Box<dyn HashState>;
    fn hmac(&self, key: &[u8], parts: &[&[u8]], tag: &mut [u8]);
    fn extract(&self, salt: &[u8], ikm: &[u8], prk: &mut [u8]);
    fn expand(&self, prk: &[u8], info: &[&[u8]], okm: &mut [u8]);
}
pub trait HashState: Send + Sync {
    fn update(&mut self, data: &[u8]);
    fn fork(&self) -> Box<dyn HashState>;
    fn finish(self: Box<Self>, out: &mut [u8]);
}

pub trait WebPki: Send + Sync + core::fmt::Debug {
    fn scheme(&self) -> Option<u16>;
    fn public_key_algorithm(&self) -> &[u8];
    fn signature_algorithm(&self) -> &[u8];
    fn verify(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), CryptoError>;
}

pub struct CryptoError { /* a reason */ }   // new(reason), reason()
pub enum Refused { /* data-model.md, "The check" */ }
pub fn check<B: Backend>(backend: &B) -> Result<(), Refused>;
```

## Changed: binding an endpoint

| 0.1.0 | 0.2.0 |
|---|---|
| `Endpoint::bind(options, credentials, policy, random: SharedRandom, ordering)` | `Endpoint::bind<B: Backend>(options, credentials, policy, backend: &'static B, ordering)` |
| `Endpoint::bind_with(options, credentials, policy, random, ordering, store)` | `Endpoint::bind_with<B: Backend>(options, credentials, policy, backend: &'static B, ordering, store)` |
| — | `transport::Error::Backend(Refused)`, `transport::Error::Unverifiable { url }` |

## Gone

`tls::{Profile, KeyExchange, CipherSuite, DEFAULT_GROUP}`, `tls::custom` (moved to `backend`),
`random::OsRandom` and the feature `os-random`, `config::Options::{peers, group}`, the TOML table
`[endpoint.crypto]`. `random::SharedRandom` stays only if a public signature still takes it; none does
once `bind` takes the backend, so it goes too.

## Unchanged, and why it matters here

`Credentials`, `IdentityKey`, `PublicKey` and every chain, record and admission type: the identity's
Ed25519 is `cygnus-core`'s own. `random::{Random, RandomError}` stay: a backend is a `Random`, and
`cygnus-sntrup761` draws through it.

## `cygnus-sntrup761` 0.1.0

```rust
pub const GROUP: u16 = 0xFE31;
pub struct Sntrup761X25519 { /* … */ }
impl Sntrup761X25519 { pub fn new(group: u16, random: &'static dyn Random) -> Sntrup761X25519; }
impl KeyExchange for Sntrup761X25519 { /* … */ }
```
