//! # cygnus-releases — this release against the ones published before it.
//!
//! The crate holds one suite, `tests/releases.rs`, and no code of its own: a node of this release and a
//! node of each release published before it admit each other both ways, carry messages and datagrams,
//! and tell each other's close codes, so that the stable profile `cygnus-stable-v1` is proven on the
//! wire between releases, not only against its vectors (spec 004, FR-050, SC-013). It is never
//! published.

#![no_std]
#![forbid(unsafe_code)]
