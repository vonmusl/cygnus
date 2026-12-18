//! # cygnus-vpn — the VPN of cygnus.
//!
//! An application on `cygnus-core`, which names every node by its Ed25519 key alone: `cygnus-vpn` is
//! where a key becomes an IPv6 address (constitution, Principle VII). Its names are Yggdrasil's
//! derivation — an identifier, an address under the network's prefix octet, a /64 subnet and a UUID —,
//! which carry the key's own leading bits and convert into one another without loss ([`address`]).
//!
//! The tunnel, its configuration and the members' table, a merkv collection carried by egregora, come
//! with the rest of spec 014.

#![no_std]

extern crate alloc;

pub mod address;
