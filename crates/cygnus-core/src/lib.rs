//! # cygnus-core — the transfer layer of cygnus.
//!
//! cygnus proves who a peer is, admits or refuses it, and carries bytes and packets between peers under
//! one end-to-end cipher. A node is its Ed25519 key — 32 bytes —, its one name: cygnus-core derives
//! no other from it and maps no key to an address; an application that wants one, as the VPN does,
//! makes it above ([`identity`]). The transport's
//! handshake proves a peer's key; its chain of keys, each signed by the key above it, grants that key an
//! authority's trust ([`chain`]). The application's admission policy judges it ([`admission`]): by
//! default, rules that only allow, after the revocations, which always win — the application's own and
//! the network's signed revocation lists ([`access`]); a whitelist of groups and a blacklist are offered
//! too ([`lists`]). Connections run on iroh's protocol: QUIC whose handshake is mutual TLS 1.3 with raw
//! public keys ([`tls`], [`transport`]), on the application's own cryptography: cygnus implements none
//! but the identity's Ed25519, and every key exchange, cipher, hash and random byte comes from the
//! backend the application builds and hands over, cygnus shipping none ([`backend`]). Every
//! member signs a record of where it is reached, and every member holds its network's records in a
//! table, kept in a store of its own or one the application plugs in: a lookup by key reads it, and a
//! dial by key alone takes the locators it holds ([`members`], [`record`]), the records carried between members by a replication the application plugs
//! in, over the members' protocol, and ordered by the ordering it picks ([`order`]). Where no direct
//! path opens, a peer goes through its network's relays — those its configuration declares, each
//! checked by its key or under the Web PKI, and those its network announces —, at home at one of them,
//! on iroh's relay protocol unchanged, so a stock iroh relay serves it too ([`relay`]). A member of a
//! network no relay serves is reached from outside through an introducer, a member of two networks,
//! which tells it whom to expect and at which relay, and carries nothing of the connection
//! ([`introduce`]). An endpoint
//! contacts nothing its configuration does not name: a peer is dialed at the locators the application
//! gives, its network's records hold, or its configuration names, through the relays both sides know,
//! and nothing is published or announced anywhere.
//!
//! cygnus persists nothing, makes no key and signs no link or list — only the node's own record —: the
//! application hands it its configuration ([`config`]), its key and its chain, made externally, and its
//! cryptographic backend, whose generator every random byte comes from ([`random`]).

#![warn(clippy::exhaustive_enums)]

extern crate alloc;

pub mod access;
pub mod admission;
pub mod backend;
pub mod chain;
pub mod config;
mod cose;
pub mod identity;
pub mod introduce;
pub mod lists;
pub mod members;
pub mod order;
pub mod random;
pub mod record;
pub mod relay;
pub mod tls;
pub mod transport;

/// The stable profile's vectors, read for the tests (spec 004, FR-050).
#[cfg(test)]
pub(crate) mod vectors;

/// The tests' backend — AWS-LC through aws-lc-rs, X25519MLKEM768 first —, the one file the unit tests
/// and the integration tests share (`tests/backend/mod.rs`; spec 004, research R8).
#[cfg(test)]
pub(crate) mod test_backend {
    use crate as cygnus_core;
    include!("../tests/backend/mod.rs");
}
