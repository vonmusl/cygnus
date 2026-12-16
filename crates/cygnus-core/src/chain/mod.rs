//! # Chains — Ed25519 keys, each signed by the key above it (spec 002).
//!
//! A network's operator holds an authority's key; a node proves it belongs with a **chain**: up to four
//! [`Link`]s, leaf first, each holding a key, the key above it, and the signature of the key above over
//! both — `cygnus-chain-v1`, a zero byte, the key above, the key. A link names both ends of what it signs
//! under a context of its own, so it cannot be forged, moved under another key, or made by a signature
//! meant for anything else; one whose key above is its own key is refused as it is read. A chain's links
//! must follow on — each one's key above the next one's key — or the chain is refused before any
//! signature is checked.
//!
//! [`Chain::validate`] walks up from the leaf, checking each signature strictly, until the link whose key
//! above is the authority's, within the depth allowed; the links after it are not read. A node whose own
//! key is the authority fits at every depth, with any chain or none. cygnus never makes a key and never
//! signs a link: chains are made externally (constitution, Principle V).

use std::fmt;

use crate::identity::{hex_bytes, NodeId, PublicKey};

/// The most links a chain may hold (FR-004).
pub const MAX_CHAIN: usize = 4;

/// The length of a link: its key, the key above, the signature.
pub const LINK: usize = 128;

/// What a link's signature begins with: cygnus's context and a zero byte (FR-002).
const CONTEXT: &[u8] = b"cygnus-chain-v1\0";

/// The length of a key.
const KEY: usize = 32;

/// What went wrong reading or validating a chain (FR-009).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A link of the wrong length.
    #[error("reading a link failed: {found} bytes where a link has {LINK}")]
    Length {
        /// The length given.
        found: usize,
    },
    /// A link's text of the wrong length, or with a character that is not a hexadecimal digit.
    #[error("reading a link's text failed: {reason}")]
    Text {
        /// Why.
        reason: String,
    },
    /// One of a link's keys is one cygnus refuses: not a point Ed25519 accepts, of small order, or a key
    /// that names no node.
    #[error("reading a link failed: its {which} is refused: {reason}")]
    Key {
        /// Which key: the key, or the key above.
        which: &'static str,
        /// Why.
        reason: &'static str,
    },
    /// A link whose key above is its own key.
    #[error("reading a link failed: its key above, node {id}, is its own key")]
    AboveItself {
        /// The node of the key.
        id: NodeId,
    },
    /// A chain of too many links.
    #[error("reading a chain failed: {found} links, over the limit of {MAX_CHAIN}")]
    TooLong {
        /// The number of links.
        found: usize,
    },
    /// Two links of a chain that do not follow on.
    #[error("reading a chain failed: link {place} names node {named} above it, and the next link is node {next}")]
    Broken {
        /// The place of the link, the leaf being 0.
        place: usize,
        /// The node it names above it.
        named: NodeId,
        /// The node of the next link.
        next: NodeId,
    },
    /// The chain's leaf is not the key it is validated for.
    #[error("validating a chain failed: its leaf is node {leaf}, and it is validated for node {expected}")]
    Leaf {
        /// The node of the leaf.
        leaf: NodeId,
        /// The node it is validated for.
        expected: NodeId,
    },
    /// A link's signature does not verify.
    #[error("validating a chain failed: the signature of link {place} by node {above} does not verify")]
    Signature {
        /// The place of the link.
        place: usize,
        /// The node whose signature it claims to be.
        above: NodeId,
    },
    /// The chain does not reach the authority within the depth.
    #[error("validating a chain failed: it does not reach the authority, node {authority}, within depth {depth}")]
    Unreached {
        /// The authority's node.
        authority: NodeId,
        /// The depth allowed.
        depth: u8,
    },
}

/// One link of a chain: a key, the key above it, and the signature of the key above over both.
#[derive(Clone, PartialEq, Eq)]
pub struct Link {
    /// The key.
    key: PublicKey,
    /// The key above.
    above: PublicKey,
    /// The signature of the key above.
    signature: [u8; 64],
}

impl Link {
    /// The link of its 128 bytes — the key, the key above, the signature —, refusing a key cygnus refuses
    /// (not a point, of small order, or naming no node) and a key above that is the link's own (FR-001).
    pub fn from_bytes(bytes: &[u8; LINK]) -> Result<Link, Error> {
        let (key, rest) = bytes.split_first_chunk::<KEY>().ok_or(Error::Length { found: LINK })?;
        let (above, signature) = rest.split_first_chunk::<KEY>().ok_or(Error::Length { found: LINK })?;
        let signature: [u8; 64] = signature.try_into().map_err(|_| Error::Length { found: LINK })?;
        let (key, above) = (PublicKey::from_bytes(*key), PublicKey::from_bytes(*above));
        if let Some(reason) = key.refusal() {
            return Err(Error::Key { which: "key", reason });
        }
        if let Some(reason) = above.refusal() {
            return Err(Error::Key { which: "key above", reason });
        }
        if key == above {
            return Err(Error::AboveItself { id: key.id() });
        }
        Ok(Link { key, above, signature })
    }

    /// The link of `bytes`, which must be its 128 bytes.
    pub fn from_slice(bytes: &[u8]) -> Result<Link, Error> {
        let bytes: &[u8; LINK] = bytes.try_into().map_err(|_| Error::Length { found: bytes.len() })?;
        Link::from_bytes(bytes)
    }

    /// The link of its text: 256 hexadecimal digits, upper or lower case.
    pub fn from_text(text: &str) -> Result<Link, Error> {
        if text.len() != 2 * LINK {
            return Err(Error::Text { reason: format!("{} characters where a link's text has {}", text.len(), 2 * LINK) });
        }
        let position = text.bytes().position(|byte| !byte.is_ascii_hexdigit());
        let bytes = match (position, hex_bytes(text)) {
            (None, Some(bytes)) => bytes,
            (position, _) => return Err(Error::Text { reason: format!("the character at {} is not a hexadecimal digit", position.unwrap_or(0)) }),
        };
        Link::from_slice(&bytes)
    }

    /// The link's 128 bytes.
    pub fn to_bytes(&self) -> [u8; LINK] {
        let mut bytes = [0u8; LINK];
        bytes[..KEY].copy_from_slice(&self.key.to_bytes());
        bytes[KEY..2 * KEY].copy_from_slice(&self.above.to_bytes());
        bytes[2 * KEY..].copy_from_slice(&self.signature);
        bytes
    }

    /// The key the link signs.
    pub fn key(&self) -> PublicKey {
        self.key
    }

    /// The key above, whose signature the link carries.
    pub fn above(&self) -> PublicKey {
        self.above
    }

    /// The bytes the signature covers: the context, the key above, the key.
    fn signed(&self) -> [u8; CONTEXT.len() + 2 * KEY] {
        let mut signed = [0u8; CONTEXT.len() + 2 * KEY];
        signed[..CONTEXT.len()].copy_from_slice(CONTEXT);
        signed[CONTEXT.len()..CONTEXT.len() + KEY].copy_from_slice(&self.above.to_bytes());
        signed[CONTEXT.len() + KEY..].copy_from_slice(&self.key.to_bytes());
        signed
    }

    /// Whether the signature is the key above's, strictly, over what a link signs.
    fn verifies(&self) -> bool {
        self.above.verifies(&self.signed(), &self.signature)
    }
}

impl fmt::Display for Link {
    /// The link as 256 lowercase hexadecimal digits.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.to_bytes() {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Link {
    /// The two nodes the link joins.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Link").field("key", &self.key.id()).field("above", &self.above.id()).finish()
    }
}

/// A chain that passed: the keys of its path, the leaf's first and the trusted authority's last.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedPath {
    /// The keys on the path, leaf first.
    keys: Vec<PublicKey>,
}

impl ValidatedPath {
    /// The key the chain grants the authority's trust to: the leaf's.
    pub fn leaf(&self) -> PublicKey {
        self.keys[0]
    }

    /// Every key on the path, from the leaf to the trusted authority.
    pub fn keys(&self) -> &[PublicKey] {
        &self.keys
    }
}

/// The links a node presents, leaf first, each one's key above the next one's key; empty for a node
/// whose own key is an authority.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Chain {
    /// The links.
    links: Vec<Link>,
}

impl Chain {
    /// The chain of `links`, leaf first, refusing more than four and links that do not follow on — before
    /// any signature is checked (FR-002, FR-004).
    pub fn new(links: Vec<Link>) -> Result<Chain, Error> {
        if links.len() > MAX_CHAIN {
            return Err(Error::TooLong { found: links.len() });
        }
        for (place, pair) in links.windows(2).enumerate() {
            if pair[0].above != pair[1].key {
                return Err(Error::Broken { place, named: pair[0].above.id(), next: pair[1].key.id() });
            }
        }
        Ok(Chain { links })
    }

    /// The chain of no link: a node whose own key is an authority.
    pub fn empty() -> Chain {
        Chain::default()
    }

    /// The links, leaf first.
    pub fn links(&self) -> &[Link] {
        &self.links
    }

    /// The key of the leaf, when the chain has a link.
    pub fn leaf(&self) -> Option<PublicKey> {
        self.links.first().map(Link::key)
    }

    /// Whether every link is sound on its own (FR-010): its signature verified, strictly, under the key
    /// above it names — with no authority given, so that an admission policy is only ever shown a sound
    /// chain. The links already follow on, or the chain could not have been made.
    pub fn check(&self) -> Result<(), Error> {
        match self.links.iter().enumerate().find(|(_, link)| !link.verifies()) {
            Some((place, link)) => Err(Error::Signature { place, above: link.above.id() }),
            None => Ok(()),
        }
    }

    /// The path by which this chain grants `leaf` the trust of `authority`, within `depth` signatures
    /// (FR-002, FR-003, FR-005): `leaf` the authority itself at every depth; otherwise the chain's leaf
    /// must be `leaf`, and each link's signature must verify, strictly, until the link whose key above is
    /// the authority — the links after it are not read.
    pub fn validate(&self, leaf: &PublicKey, authority: &PublicKey, depth: u8) -> Result<ValidatedPath, Error> {
        if leaf == authority {
            return Ok(ValidatedPath { keys: vec![*leaf] });
        }
        let unreached = Error::Unreached { authority: authority.id(), depth };
        let Some(first) = self.links.first() else {
            return Err(unreached);
        };
        if first.key != *leaf {
            return Err(Error::Leaf { leaf: first.key.id(), expected: leaf.id() });
        }
        let mut keys = vec![*leaf];
        for (place, link) in self.links.iter().enumerate().take(usize::from(depth)) {
            if !link.verifies() {
                return Err(Error::Signature { place, above: link.above.id() });
            }
            keys.push(link.above);
            if link.above == *authority {
                return Ok(ValidatedPath { keys });
            }
        }
        Err(unreached)
    }
}

#[cfg(test)]
pub(crate) mod tests;
