//! The maker of cygnus's chains: Ed25519 key pairs, links and revocation lists, in the bytes
//! `cygnus-core` reads (specs 002 and 003), each checked by `cygnus-core` before it is given.
//!
//! cygnus's chain format is its own — COSE_Sign1 messages carrying CBOR claims, no X.509 —, so its
//! maker lives beside it, in a crate of its own: `cygnus-core` validates chains and makes none, and
//! never depends on this crate. What this crate makes is byte for byte what `scripts/chain.sh` makes
//! with openssl for the same keys, identifiers and claims; the two are proven against each other.
//!
//! | What | How |
//! |---|---|
//! | A key pair | [`KeyPair::generate`] from 32 bytes of the application's backend, [`KeyPair::from_seed`]; read and written as PKCS #8 in PEM, as openssl writes it |
//! | A link | [`Signer::issue`]: a signer — a key pair with its chain, empty for an authority — signs a subject's key with a [`Statement`]: roles, groups, what an issuer may grant, and a claim of the application's own, which `cygnus-core` carries and gives back |
//! | A revocation list | [`Signer::revoke`]: a signer that holds the role `lists` signs [`Revocations`] for its network |
//!
//! Before it signs, it refuses whatever `cygnus-core` would refuse, each refusal an [`Error`] that says
//! what was refused; then it gives a chain only once `cygnus-core` validates it against the key at its
//! top, and a list only once a policy of its network would take it. It keeps nothing and writes no
//! file: the application stores keys, chains and lists where it chooses.
//!
//! ```
//! use cygnus_chain::{Issuing, KeyPair, Revocations, Signer, Statement};
//! use cygnus_core::chain::{Chain, Role};
//! use cygnus_core::order::Order;
//! # struct Backend;
//! # impl cygnus_core::random::Random for Backend {
//! #     fn fill(&self, dest: &mut [u8]) -> Result<(), cygnus_core::random::RandomError> {
//! #         static NEXT: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(1);
//! #         dest.fill(NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
//! #         Ok(())
//! #     }
//! # }
//! # let backend = Backend;
//! // The network's root: an authority, so its chain is empty.
//! let root = Signer::new(KeyPair::generate(&backend)?, Chain::empty())?;
//!
//! // An issuer below it, which may issue members of the group staff, one link below its own.
//! let issuing = Issuing { depth: 1, roles: vec![Role::Member], groups: vec!["staff".to_string()] };
//! let statement = Statement { roles: vec![Role::Issuer], issuing: Some(issuing), ..Statement::default() };
//! let key = KeyPair::generate(&backend)?;
//! let chain = root.issue(&backend, key.public_key(), &statement)?;
//! let anchor = Signer::new(key, chain)?;
//!
//! // A member of staff below the issuer, with a claim of the application's own: the chain it
//! // presents, and its private key, to keep.
//! let node = KeyPair::generate(&backend)?;
//! let member = Statement { groups: vec!["staff".to_string()], app: Some(b"ours".to_vec()), ..Statement::member() };
//! let chain = anchor.issue(&backend, node.public_key(), &member)?;
//! let path = chain.validate(&node.public_key(), &root.key().public_key(), 4).map_err(cygnus_chain::Error::Refused)?;
//! assert_eq!(path.app_claims().next(), Some(Some(&b"ours"[..])));
//! let (armour, pem) = (chain.to_text(), node.to_pkcs8_pem());
//!
//! // A key that signs the network's revocation lists, revoking the issuer's link.
//! let key = KeyPair::generate(&backend)?;
//! let chain = root.issue(&backend, key.public_key(), &Statement { roles: vec![Role::Lists], ..Statement::default() })?;
//! let lists = Signer::new(key, chain)?;
//! let revoked = Revocations {
//!     network: root.key().public_key(),
//!     order: Order { epoch: 1, count: 0 },
//!     keys: Vec::new(),
//!     links: vec![anchor.chain().links()[0].id()],
//! };
//! let list = lists.revoke(&revoked)?;
//! # let _ = (armour, pem, list.to_bytes());
//! # Ok::<(), cygnus_chain::Error>(())
//! ```

#![no_std]
#![forbid(unsafe_code)]
#![warn(clippy::exhaustive_enums)]

extern crate alloc;
#[cfg(test)]
extern crate std;

mod cbor;
mod key;
mod link;
mod list;
#[cfg(test)]
mod tests;

use alloc::string::String;

use cygnus_core::chain;
use cygnus_core::identity::PublicKey;
use cygnus_core::random::RandomError;

pub use key::{KeyPair, SEED};
pub use link::{Issuing, Signer, Statement, ID};
pub use list::Revocations;

/// Why a key pair, a link or a revocation list was not made.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The backend gave no random bytes.
    #[error("drawing random bytes failed: {0}")]
    Random(#[source] RandomError),
    /// A private key's text is not PKCS #8 in PEM as openssl writes it.
    #[error("reading a private key failed: {reason}")]
    Pem {
        /// Why.
        reason: &'static str,
    },
    /// A key `cygnus-core` refuses (spec 002, FR-001).
    #[error("the key {key} is refused: {reason}")]
    Key {
        /// The key.
        key: PublicKey,
        /// Why.
        reason: &'static str,
    },
    /// A signer's chain does not grant its key the trust of the key at its top.
    #[error("the signer's chain is refused: {0}")]
    SignerChain(#[source] chain::Error),
    /// A link would name its issuer as its subject.
    #[error("the issuer, {key}, would be its own subject")]
    IssuerItself {
        /// The issuer's key.
        key: PublicKey,
    },
    /// A role, a group, a key or a link named twice.
    #[error("{what} is named twice")]
    Twice {
        /// What.
        what: String,
    },
    /// A group of no byte, or of more than 64.
    #[error("the group {group:?} is refused: it is empty or longer than 64 bytes")]
    Group {
        /// The group.
        group: String,
    },
    /// More than 16 groups.
    #[error("{found} groups are named, over the limit of 16")]
    Groups {
        /// How many.
        found: usize,
    },
    /// A depth outside 1 to 3.
    #[error("the depth {depth} is refused: a depth is 1 to 3")]
    Depth {
        /// The depth.
        depth: u8,
    },
    /// A depth and grants without the role `issuer`, or the role without them.
    #[error("the statement is refused: {reason}")]
    Issuing {
        /// Why.
        reason: &'static str,
    },
    /// A signer whose own link does not grant it the role `issuer` (spec 002, FR-012).
    #[error("node {key} may issue no link: its own link does not grant it the role issuer")]
    NotIssuer {
        /// The signer's key.
        key: PublicKey,
    },
    /// A link that would grant more than its issuer may (spec 002, FR-012, FR-013).
    #[error("the link would grant {what}, beyond what its issuer may grant")]
    Beyond {
        /// What.
        what: String,
    },
    /// A link of more than 1 024 bytes.
    #[error("the link would be {found} bytes, over the limit of 1024")]
    LinkTooLarge {
        /// How many bytes.
        found: usize,
    },
    /// A chain of more than four links.
    #[error("the chain would hold {found} links, over the limit of 4")]
    ChainTooLong {
        /// How many links.
        found: usize,
    },
    /// A chain of more than 4 096 bytes.
    #[error("the chain would be {found} bytes, over the limit of 4096")]
    ChainTooLarge {
        /// How many bytes.
        found: usize,
    },
    /// A signer that may not sign the network's revocation lists (spec 003, FR-010).
    #[error("node {signer} may sign no revocation list of this network: {reason}")]
    Signer {
        /// The signer's key.
        signer: PublicKey,
        /// Why.
        reason: String,
    },
    /// An entry on the signer's own path (spec 003, FR-015).
    #[error("{entry} is refused: it is {what} of the signer")]
    OwnPath {
        /// The entry.
        entry: String,
        /// What it is on the path.
        what: &'static str,
    },
    /// More than 1 024 entries.
    #[error("{found} entries are named, over the limit of 1024")]
    Entries {
        /// How many.
        found: usize,
    },
    /// A list of more than 40 KiB.
    #[error("the list would be {found} bytes, over the limit of 40960")]
    ListTooLarge {
        /// How many bytes.
        found: usize,
    },
    /// A link or a chain made that `cygnus-core` refuses: a fault of this crate, never of the input,
    /// which every check above has passed.
    #[error("cygnus-core refuses the chain made: {0}")]
    Refused(#[source] chain::Error),
    /// A list made that `cygnus-core` would not take: a fault of this crate, as [`Error::Refused`].
    #[error("cygnus-core refuses the list made: {0}")]
    Judged(#[source] cygnus_core::access::Error),
}
