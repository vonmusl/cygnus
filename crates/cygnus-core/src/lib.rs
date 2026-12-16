//! # cygnus-core — the transfer layer of cygnus.
//!
//! cygnus proves who a peer is, admits or refuses it, and carries bytes and packets between peers under
//! one end-to-end cipher. A node is its key: the key gives a 120-bit identifier, an IPv6 address in
//! `fd00::/8` and a UUID, all three convertible into one another ([`identity`]). The transport's
//! handshake proves a peer's key; its chain of keys, each signed by the key above it, grants that key an
//! authority's trust ([`chain`]), and a whitelist of groups admits it while a blacklist of keys refuses
//! it ([`lists`]). Connections run on iroh's protocol: QUIC whose handshake is mutual TLS 1.3 with raw
//! public keys, ChaCha20-Poly1305 and the sntrup761 + X25519 hybrid ([`tls`], [`transport`]).
//!
//! cygnus persists nothing, makes no key and signs no link: the application hands it its configuration
//! ([`config`]), its key and its chain, made externally, and the generator every random byte comes from
//! ([`random`]).

pub mod admission;
pub mod chain;
pub mod config;
pub mod identity;
pub mod lists;
#[cfg(feature = "lookup")]
pub mod lookup;
pub mod random;
pub mod tls;
pub mod transport;
