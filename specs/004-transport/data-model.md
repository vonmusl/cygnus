# Data Model: The application's cryptography

The interfaces a backend fills, the check every backend passes before an endpoint is built, and what
leaves. All of it lives in `cygnus-core`'s module `backend/` — pure, on `core` and `alloc` —, but the
adapters, which live in `tls/`.

## The backend

| Item | What it is |
|---|---|
| `Backend: Random + Sync + 'static` | What an application plugs into an endpoint, handed to `bind` as `&'static B` |
| `Backend::key_exchanges(&self) -> &[&'static dyn KeyExchange]` | Its key exchanges, in its order of preference (FR-032) |
| `Backend::cipher_suites(&self) -> &[&'static dyn CipherSuite]` | Its cipher suites, in its order of preference, `TLS_AES_128_GCM_SHA256` among them (FR-033, R4) |
| `Backend::web_pki(&self) -> &[&'static dyn WebPki]` | Its signature checks for the Web PKI; none by default (FR-040) |
| `Random::fill(&self, dest: &mut [u8]) -> Result<(), RandomError>` | Its generator, every random value of the handshake and of the key exchanges (001 FR-001, FR-018) |

## A key exchange

| Item | What it is |
|---|---|
| `KeyExchange: Send + Sync + Debug` | A TLS group, as today's `CustomKeyExchange` |
| `group(&self) -> u16` | Its TLS group number |
| `start(&self) -> Result<Box<dyn PendingExchange>, CryptoError>` | The dialing end's half: a fresh exchange and its public share |
| `respond(&self, peer: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), CryptoError>` | The accepting end's whole part: its share and the secret; by default `start` then `complete` |
| `PendingExchange::share(&self) -> &[u8]` | This end's public share |
| `PendingExchange::complete(self: Box<Self>, peer: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError>` | The secret, from the peer's share; refused when the share is not one |

## A cipher suite

| Item | What it is |
|---|---|
| `CipherSuite: Send + Sync + Debug` | A TLS 1.3 suite |
| `suite(&self) -> u16` | Its TLS suite number |
| `key_len(&self) -> usize` | The length of its keys, in bytes: the AEAD's and the header protection's, at most 32 |
| `key_schedule(&self) -> &'static dyn KeySchedule` | The hash, HMAC and HKDF of its key schedule |
| `aead(&self, key: &[u8]) -> Result<Box<dyn Aead>, CryptoError>` | Its AEAD under `key`, expanded once |
| `header_protection(&self, key: &[u8]) -> Result<Box<dyn HeaderProtection>, CryptoError>` | QUIC's header protection under `key`, expanded once |
| `confidentiality_limit(&self) -> u64`, `integrity_limit(&self) -> u64` | RFC 9001 §6.6's limits; 2^23 and 2^36 by default |
| `Aead::seal(&self, nonce: &[u8; 12], aad: &[u8], in_out: &mut [u8]) -> Result<[u8; 16], CryptoError>` | Seals in place, gives the tag |
| `Aead::open(&self, nonce: &[u8; 12], aad: &[u8], in_out: &mut [u8], tag: &[u8; 16]) -> Result<(), CryptoError>` | Opens in place; refused when the tag does not check |
| `HeaderProtection::mask(&self, sample: &[u8; 16]) -> Result<[u8; 5], CryptoError>` | The mask of a packet's header from a sample (RFC 9001 §5.4.1) |

The adapter makes from one `Aead` the TLS library's QUIC packet key — the nonce the IV with the packet
number folded in —, its record encrypter and decrypter — the nonce the IV with the record's sequence
number folded in, the associated data the record's header (RFC 8446 §5.2–§5.3) —, and through them the
transport's token key (R5).

## A key schedule

| Item | What it is |
|---|---|
| `Hash` | `Sha256` or `Sha384`, with `len()`: 32 or 48 |
| `KeySchedule: Send + Sync + Debug` | The hash of a suite and what is built on it |
| `hash(&self) -> Hash` | Which |
| `start(&self) -> Box<dyn HashState>` | A running hash of the transcript |
| `hmac(&self, key: &[u8], parts: &[&[u8]], tag: &mut [u8])` | HMAC of the parts, concatenated, under `key`; `tag` is the hash's length |
| `extract(&self, salt: &[u8], ikm: &[u8], prk: &mut [u8])` | HKDF-Extract; an empty `salt` is the hash's length of zeros; `prk` is the hash's length |
| `expand(&self, prk: &[u8], info: &[&[u8]], okm: &mut [u8])` | HKDF-Expand of the parts of `info`, concatenated; `okm` at most 255 times the hash's length, which the adapter checks before it asks |
| `HashState::update(&mut self, data: &[u8])`, `fork(&self) -> Box<dyn HashState>`, `finish(self: Box<Self>, out: &mut [u8])` | Feed, copy, end; `out` is the hash's length |

None of them fails: the TLS library's own never do, and every length they take is fixed by the hash.

## The Web PKI's signature checks

| Item | What it is |
|---|---|
| `WebPki: Send + Sync + Debug` | One signature algorithm of the Web PKI |
| `scheme(&self) -> Option<u16>` | The TLS signature scheme it checks, when a TLS handshake may use it |
| `public_key_algorithm(&self) -> &[u8]`, `signature_algorithm(&self) -> &[u8]` | Its X.509 algorithm identifiers, DER, without the outer sequence |
| `verify(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), CryptoError>` | Checks `signature` over `message` by `public_key` |

## The check (`backend::check`), before an endpoint is built

Each refusal is a variant of `backend::Refused`, carried by `transport::Error::Backend`, naming what
lacks:

| Refusal | When |
|---|---|
| `NoKeyExchange` / `NoCipherSuite` | the list is empty |
| `TooMany { what, count, limit }` | more than 16 key exchanges, 16 suites or 64 Web PKI checks |
| `Twice { what, number }` | a group or a suite number given twice |
| `NoInitial` | no `TLS_AES_128_GCM_SHA256` (0x1301) among the suites |
| `Suite { number, why }` | a suite of RFC 8446 §B.4 that QUIC may carry — 0x1301, 0x1302, 0x1303, 0x1304 — whose hash or key length is not the standard's; `TLS_AES_128_CCM_8_SHA256` (0x1305), whose 8-byte tag QUIC refuses; or any suite whose key length is 0 or above 32 |

And at `bind`, from the options: `transport::Error::Unverifiable { url }` when a declared relay is
checked under the Web PKI (`relay::Check::WebPki`) and the backend gives no Web PKI check (FR-040).

## What leaves

| Item | Where | Why |
|---|---|---|
| `tls::Profile`, `tls::KeyExchange`, `tls::CipherSuite`, `tls::DEFAULT_GROUP` | `tls/mod.rs` | The lists are the backend's (FR-002, 005 FR-001) |
| `tls::custom::{CustomKeyExchange, CustomCipherSuite, Hash, CryptoError, PendingExchange}` | `tls/custom.rs` | Become `backend::{KeyExchange, CipherSuite, Hash, CryptoError, PendingExchange}` |
| The hybrid, `tls/kx.rs` | `cygnus-core` | Moves to `cygnus-sntrup761` (FR-042) |
| `random::OsRandom`, feature `os-random` | `random/mod.rs` | No generator shipped (001 FR-001) |
| `config::Options::{peers, group}`, TOML `[endpoint.crypto]` | `config/` | No cryptography in the configuration (005 FR-001) |
| `tls::web_pki_provider` | `tls/mod.rs` | The Web PKI's checks are the backend's (FR-040) |

## `cygnus-sntrup761`

| Item | What it is |
|---|---|
| `Sntrup761X25519` | The hybrid as a `KeyExchange` (FR-042) |
| `Sntrup761X25519::new(group: u16, random: &'static dyn Random) -> Sntrup761X25519` | Under the group number the backend chooses, drawing from `random` |
| `GROUP: u16 = 0xFE31` | The private-use number cygnus has used, offered |
| Shares and secret | sntrup761's public key (1158 bytes) then X25519's (32) from the dialing end; the ciphertext (1039) then X25519's from the accepting end; the secret sntrup761's (32) then X25519's (32) — unchanged |
