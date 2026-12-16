//! # The names of a node (spec 001, FR-005 to FR-013).
//!
//! A node is its Ed25519 key, and its names carry the key's own leading bits, as Yggdrasil's addresses
//! do. Its **identifier** is a zero bit, the count of the key's leading zero bits in seven bits, then the
//! 112 bits after the key's first one bit, inverted. Under a [`Prefix`] octet — `fd`, the Unique Local
//! range (RFC 4193), unless the configuration names another — the identifier is the node's **IPv6
//! address**; the same octet with the next bit set opens its **subnet**, a /64 holding the count and the
//! next 48 bits; its **UUID** lays the identifier's bits around the version and variant bits of a version
//! 8 UUID (RFC 9562). A cygnus address is the address Yggdrasil gives the same key, with Yggdrasil's first
//! octet, `02`, replaced by the prefix.
//!
//! No name holds a whole key — an address has 128 bits, a key 256 —: each gives the key's leading bits
//! back as a [`PartialKey`], and a whole key found elsewhere is taken only when it matches. A name is
//! never a proof: whoever claims one proves it with the key, in the handshake.

mod key;

use std::fmt;
use std::net::Ipv6Addr;
use std::str::FromStr;

pub use key::{IdentityKey, PublicKey};

/// The length of an identifier: 120 bits.
const ID: usize = 15;

/// The length of a subnet's bits after the prefix octet: 56.
const SUBNET: usize = 7;

/// The most leading zero bits a name counts: what seven bits hold.
const MAX_COUNT: u32 = 127;

/// The bits of the key an identifier carries after its count and the key's first one bit.
const ID_KEY_BITS: u32 = 112;

/// The bits of the key a subnet carries after its count and the key's first one bit.
const SUBNET_KEY_BITS: u32 = 48;

/// The version nibble of a version 8 UUID.
const VERSION: u128 = 0x8;

/// The two variant bits of an RFC 9562 UUID: `10`.
const VARIANT: u128 = 0b10;

/// A mask of the `bits` lowest bits, all 128 included.
const fn mask(bits: u32) -> u128 {
    if bits >= 128 { u128::MAX } else { (1u128 << bits) - 1 }
}

/// What went wrong reading a key or a name.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The key is not an Ed25519 PKCS #8 key.
    #[error("reading the identity key failed: it is not an Ed25519 key in PKCS #8")]
    KeyAlgorithm,
    /// The key has the length of no Ed25519 PKCS #8 key.
    #[error("reading the identity key failed: {found} bytes where an Ed25519 PKCS #8 key has {expected}")]
    KeyLength {
        /// The key's length.
        found: usize,
        /// The length its version has.
        expected: usize,
    },
    /// The key's structure is inconsistent.
    #[error("reading the identity key failed: {reason}")]
    KeyMalformed {
        /// What is inconsistent.
        reason: &'static str,
    },
    /// The key's PEM text could not be read.
    #[error("reading the identity key's PEM failed: {reason}")]
    KeyPem {
        /// Why.
        reason: String,
    },
    /// The octet's range already has a meaning on the Internet, so no cygnus name may take it.
    #[error("taking {octet:#04x} as the prefix of cygnus addresses failed: its range holds {range}")]
    Prefix {
        /// The octet given.
        octet: u8,
        /// The range it falls in.
        range: &'static str,
    },
    /// The address names no cygnus node, or no cygnus subnet, under the prefix.
    #[error("reading the cygnus address {address} failed: {reason}")]
    NotCygnusAddress {
        /// The address given.
        address: Ipv6Addr,
        /// Why it names none.
        reason: &'static str,
    },
    /// The bits are not a node's identifier.
    #[error("reading a cygnus identifier failed: {reason}")]
    NotNodeId {
        /// Why.
        reason: &'static str,
    },
    /// The UUID is not one a cygnus identifier gives.
    #[error("reading a cygnus UUID failed: {reason}")]
    NotCygnusUuid {
        /// Which of the UUID's fixed bits is wrong.
        reason: &'static str,
    },
    /// A text form could not be read.
    #[error("reading the {form} {text:?} failed: {reason}")]
    Text {
        /// Which form: identifier, UUID, subnet.
        form: &'static str,
        /// The text given.
        text: String,
        /// Why it was refused.
        reason: &'static str,
    },
}

/// The range of `octet`'s /8, when the Internet already gives the addresses in it a meaning (RFC 4291
/// §2.4): the unspecified, loopback and IPv4-mapped addresses, the discard prefix, global unicast,
/// link-local and multicast.
fn assigned(octet: u8) -> Option<&'static str> {
    match octet {
        0x00 => Some("the unspecified, loopback and IPv4-mapped addresses"),
        0x01 => Some("the discard prefix, 100::/64"),
        0x20..=0x3f => Some("global unicast addresses, 2000::/3"),
        0xfe => Some("link-local addresses, fe80::/10"),
        0xff => Some("multicast addresses, ff00::/8"),
        _ => None,
    }
}

/// The octet a network's addresses and subnets begin with (FR-012): `fd` unless the configuration names
/// another, never one whose range already has a meaning.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Prefix(u8);

impl Prefix {
    /// `fd`: the Unique Local range (RFC 4193), the prefix of every network that names no other.
    pub const DEFAULT: Prefix = Prefix(0xfd);

    /// The prefix `octet`, refused when its /8 holds addresses the Internet already gives a meaning to.
    pub fn new(octet: u8) -> Result<Prefix, Error> {
        match assigned(octet) {
            Some(range) => Err(Error::Prefix { octet, range }),
            None => Ok(Prefix(octet)),
        }
    }

    /// The octet.
    pub fn octet(self) -> u8 {
        self.0
    }
}

impl Default for Prefix {
    /// `fd`, [`Prefix::DEFAULT`].
    fn default() -> Prefix {
        Prefix::DEFAULT
    }
}

impl fmt::Display for Prefix {
    /// The octet as two lowercase hexadecimal digits.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:02x}", self.0)
    }
}

impl fmt::Debug for Prefix {
    /// The octet, named.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Prefix({self})")
    }
}

/// A key's 256 bits as two numbers, its first byte the most significant of the first.
fn halves(key: &[u8; 32]) -> (u128, u128) {
    let mut high = [0u8; 16];
    let mut low = [0u8; 16];
    high.copy_from_slice(&key[..16]);
    low.copy_from_slice(&key[16..]);
    (u128::from_be_bytes(high), u128::from_be_bytes(low))
}

/// The identifier of a key's bits, as a 120-bit number (FR-005): the count of the key's leading zero
/// bits, at most 127, then the 112 bits after the bit that ends the count, inverted; its top bit zero.
/// Yggdrasil walks the inverted key bit by bit; the same bits come from one count and one shift here.
fn identifier(key: &[u8; 32]) -> u128 {
    let (high, low) = halves(key);
    let count = high.leading_zeros().min(MAX_COUNT);
    let skip = count + 1;
    // The 128 bits of the inverted key after its first `skip`, which runs from 1 to 128.
    let window = if skip == 128 { !low } else { (!high << skip) | (!low >> (128 - skip)) };
    (u128::from(count) << ID_KEY_BITS) | (window >> (128 - ID_KEY_BITS))
}

/// The 256-bit number, as two halves, holding the `width` low bits of `value` at `at` bits from the
/// top; `at + width` is at most 256 and `width` at most 128.
fn placed(value: u128, width: u32, at: u32) -> (u128, u128) {
    let shift = 256 - at - width;
    if shift >= 128 {
        (value << (shift - 128), 0)
    } else if shift + width <= 128 {
        (0, value << shift)
    } else {
        (value >> (128 - shift), value << shift)
    }
}

/// The leading bits of a key that a name carries, and how many (FR-011): every other bit of the key is
/// unknown, and left zero here.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PartialKey {
    /// The known bits, from the key's first; the rest zero.
    bits: [u8; 32],
    /// How many leading bits are known.
    known: u16,
}

/// The partial key a name gives back: `count` zero bits, a one bit, then the `carried` low bits of
/// `key_bits`, inverted back.
fn partial(count: u32, key_bits: u128, carried: u32) -> PartialKey {
    let restored = (1u128 << carried) | (!key_bits & mask(carried));
    let (high, low) = placed(restored, carried + 1, count);
    let mut bits = [0u8; 32];
    bits[..16].copy_from_slice(&high.to_be_bytes());
    bits[16..].copy_from_slice(&low.to_be_bytes());
    PartialKey { bits, known: (count + 1 + carried) as u16 }
}

impl PartialKey {
    /// The known bits, from the key's first, every unknown bit zero.
    pub fn bits(&self) -> [u8; 32] {
        self.bits
    }

    /// How many of the key's leading bits are known.
    pub fn known(&self) -> u16 {
        self.known
    }

    /// Whether `key`'s leading bits are exactly the known ones, every other bit left free.
    pub fn matches(&self, key: &PublicKey) -> bool {
        let (high, low) = halves(&key.0);
        let (bits_high, bits_low) = halves(&self.bits);
        let known = u32::from(self.known);
        if known <= 128 {
            high & !mask(128 - known) == bits_high
        } else {
            high == bits_high && low & !mask(256 - known) == bits_low
        }
    }
}

impl fmt::Debug for PartialKey {
    /// The known bits in hexadecimal, and how many.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PartialKey(")?;
        for byte in self.bits {
            write!(f, "{byte:02x}")?;
        }
        write!(f, ", {} bits)", self.known)
    }
}

/// A node's identifier: 120 bits taken from its public key, the first of them zero.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId([u8; ID]);

/// The identifier as a 120-bit number, its first bit the most significant.
fn as_number(id: &[u8; ID]) -> u128 {
    id.iter().fold(0u128, |number, byte| (number << 8) | u128::from(*byte))
}

/// The identifier of a 120-bit number.
fn from_number(number: u128) -> [u8; ID] {
    let mut id = [0u8; ID];
    for (place, byte) in id.iter_mut().enumerate() {
        *byte = (number >> (8 * (ID - 1 - place))) as u8;
    }
    id
}

/// The bits `start..end` of an identifier, counted from its most significant bit.
fn bits(id: u128, start: u32, end: u32) -> u128 {
    (id >> (120 - end)) & mask(end - start)
}

/// One hexadecimal digit's value, or `None`.
fn hex_digit(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}

/// The bytes of a text of hexadecimal digits, two per byte, or `None`.
pub(crate) fn hex_bytes(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    text.as_bytes().chunks(2).map(|pair| Some((hex_digit(pair[0])? << 4) | hex_digit(pair[1])?)).collect()
}

/// The seven bytes of a subnet's 56-bit number.
fn subnet_bytes(bits: u128) -> [u8; SUBNET] {
    let mut subnet = [0u8; SUBNET];
    subnet.copy_from_slice(&bits.to_be_bytes()[16 - SUBNET..]);
    subnet
}

/// The subnet's bits as a 56-bit number.
fn subnet_number(subnet: &[u8; SUBNET]) -> u128 {
    subnet.iter().fold(0u128, |number, byte| (number << 8) | u128::from(*byte))
}

/// Why the octets of `address` name no node under `prefix`, if they do not: another octet, or the
/// subnets' half of the prefix.
fn not_a_node(octets: &[u8; 16], prefix: Prefix) -> Option<&'static str> {
    if octets[0] != prefix.0 {
        Some("it is not under the prefix")
    } else if octets[1] & 0x80 != 0 {
        Some("its ninth bit is set, so it lies in the subnets' half of the prefix")
    } else {
        None
    }
}

/// The reason first-bit-set bits are not a node's.
const SUBNET_BITS: &str = "its first bit is set, which marks a subnet's bits, not a node's";

impl NodeId {
    /// The identifier of a public key (FR-005).
    pub fn of(key: &PublicKey) -> NodeId {
        NodeId(from_number(identifier(&key.0)))
    }

    /// The identifier's 15 bytes.
    pub fn to_bytes(&self) -> [u8; ID] {
        self.0
    }

    /// The identifier of its 15 bytes, refused when its first bit is set.
    pub fn from_bytes(bytes: [u8; ID]) -> Result<NodeId, Error> {
        if bytes[0] & 0x80 != 0 {
            return Err(Error::NotNodeId { reason: SUBNET_BITS });
        }
        Ok(NodeId(bytes))
    }

    /// The node's IPv6 address under `prefix`: the octet followed by the identifier (FR-006).
    pub fn address(&self, prefix: Prefix) -> Ipv6Addr {
        let mut octets = [0u8; 16];
        octets[0] = prefix.0;
        octets[1..].copy_from_slice(&self.0);
        Ipv6Addr::from(octets)
    }

    /// The identifier an address carries under `prefix`; an address under another octet, or in the
    /// subnets' half of the prefix, names no node.
    pub fn from_address(address: Ipv6Addr, prefix: Prefix) -> Result<NodeId, Error> {
        let octets = address.octets();
        if let Some(reason) = not_a_node(&octets, prefix) {
            return Err(Error::NotCygnusAddress { address, reason });
        }
        let mut id = [0u8; ID];
        id.copy_from_slice(&octets[1..]);
        Ok(NodeId(id))
    }

    /// The node's subnet (FR-010): a one bit, then the identifier's count and the 48 bits after it.
    pub fn subnet(&self) -> Subnet {
        let bits = (as_number(&self.0) >> (120 - 8 * SUBNET as u32)) | (1u128 << (8 * SUBNET as u32 - 1));
        Subnet(subnet_bytes(bits))
    }

    /// The leading bits of the key this identifier carries (FR-011): its count, a one bit, then 112.
    pub fn partial_key(&self) -> PartialKey {
        let id = as_number(&self.0);
        partial(((id >> ID_KEY_BITS) & mask(7)) as u32, id & mask(ID_KEY_BITS), ID_KEY_BITS)
    }

    /// The node's UUID (FR-007): identifier bits 0–47, version `1000`, bits 48–59, variant `10`, bits
    /// 60–119, then `00`.
    pub fn uuid(&self) -> [u8; 16] {
        let id = as_number(&self.0);
        let uuid = (bits(id, 0, 48) << 80)
            | (VERSION << 76)
            | (bits(id, 48, 60) << 64)
            | (VARIANT << 62)
            | (bits(id, 60, 120) << 2);
        uuid.to_be_bytes()
    }

    /// The identifier a cygnus UUID carries; a UUID of another version or variant, whose two spare bits
    /// are not zero, or whose first identifier bit is set, carries none.
    pub fn from_uuid(uuid: [u8; 16]) -> Result<NodeId, Error> {
        let uuid = u128::from_be_bytes(uuid);
        if (uuid >> 76) & mask(4) != VERSION {
            return Err(Error::NotCygnusUuid { reason: "its version is not 8" });
        }
        if (uuid >> 62) & mask(2) != VARIANT {
            return Err(Error::NotCygnusUuid { reason: "its variant is not RFC 9562's" });
        }
        if uuid & mask(2) != 0 {
            return Err(Error::NotCygnusUuid { reason: "its two last bits are not zero" });
        }
        let id = (((uuid >> 80) & mask(48)) << 72) | (((uuid >> 64) & mask(12)) << 60) | ((uuid >> 2) & mask(60));
        if id >> 119 != 0 {
            return Err(Error::NotCygnusUuid { reason: SUBNET_BITS });
        }
        Ok(NodeId(from_number(id)))
    }

    /// The UUID as lowercase hyphenated text (RFC 9562 §4).
    pub fn uuid_text(&self) -> String {
        let hex: String = self.uuid().iter().map(|byte| format!("{byte:02x}")).collect();
        format!("{}-{}-{}-{}-{}", &hex[0..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..32])
    }

    /// The UUID as a URN: `urn:uuid:` followed by its text.
    pub fn urn(&self) -> String {
        format!("urn:uuid:{}", self.uuid_text())
    }

    /// The identifier a UUID's text — hyphenated, or as a `urn:uuid:` — carries.
    pub fn from_uuid_text(text: &str) -> Result<NodeId, Error> {
        let bare = text.strip_prefix("urn:uuid:").unwrap_or(text);
        let refused = |reason| Error::Text { form: "UUID", text: text.to_string(), reason };
        let groups: Vec<&str> = bare.split('-').collect();
        if groups.iter().map(|group| group.len()).collect::<Vec<_>>() != [8, 4, 4, 4, 12] {
            return Err(refused("it is not five groups of 8, 4, 4, 4 and 12 digits"));
        }
        let bytes = hex_bytes(&groups.concat()).ok_or_else(|| refused("it holds a character that is not a hexadecimal digit"))?;
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&bytes);
        NodeId::from_uuid(uuid)
    }
}

impl PublicKey {
    /// The identifier this key gives (FR-005).
    pub fn id(&self) -> NodeId {
        NodeId::of(self)
    }
}

impl fmt::Display for NodeId {
    /// The identifier as 30 lowercase hexadecimal digits (FR-008).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for NodeId {
    /// The identifier's digits, named.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NodeId({self})")
    }
}

impl FromStr for NodeId {
    type Err = Error;

    /// The identifier of 30 hexadecimal digits, the first of them below 8.
    fn from_str(text: &str) -> Result<NodeId, Error> {
        let refused = |reason| Error::Text { form: "identifier", text: text.to_string(), reason };
        if text.len() != 2 * ID {
            return Err(refused("it is not 30 hexadecimal digits"));
        }
        let bytes = hex_bytes(text).ok_or_else(|| refused("it holds a character that is not a hexadecimal digit"))?;
        if bytes[0] & 0x80 != 0 {
            return Err(refused("its first digit is 8 or above, which marks a subnet's bits, not a node's"));
        }
        let mut id = [0u8; ID];
        id.copy_from_slice(&bytes);
        Ok(NodeId(id))
    }
}

/// A node's /64 subnet: the 56 bits after the prefix octet — a one bit, the count, then 48 bits of the
/// key (FR-010).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Subnet([u8; SUBNET]);

impl Subnet {
    /// The subnet's 56 bits as 7 bytes, its first bit set — its form on a lookup's wire (spec 007).
    #[cfg(feature = "lookup")]
    pub(crate) fn to_bytes(self) -> [u8; SUBNET] {
        self.0
    }

    /// The subnet of 7 bytes, when their first bit is set, as every subnet's is.
    #[cfg(feature = "lookup")]
    pub(crate) fn from_bytes(bytes: [u8; SUBNET]) -> Option<Subnet> {
        (bytes[0] & 0x80 != 0).then_some(Subnet(bytes))
    }

    /// The first address of the /64 under `prefix`: the octet, the subnet's 56 bits, then zeros.
    pub fn network(&self, prefix: Prefix) -> Ipv6Addr {
        let mut octets = [0u8; 16];
        octets[0] = prefix.0;
        octets[1..=SUBNET].copy_from_slice(&self.0);
        Ipv6Addr::from(octets)
    }

    /// The subnet an address lies in under `prefix`; an address under another octet, or in the nodes'
    /// half of the prefix, lies in none.
    pub fn from_address(address: Ipv6Addr, prefix: Prefix) -> Result<Subnet, Error> {
        let octets = address.octets();
        if octets[0] != prefix.0 {
            return Err(Error::NotCygnusAddress { address, reason: "it is not under the prefix" });
        }
        if octets[1] & 0x80 == 0 {
            return Err(Error::NotCygnusAddress { address, reason: "its ninth bit is zero, so it is a node's address, in no subnet" });
        }
        let mut subnet = [0u8; SUBNET];
        subnet.copy_from_slice(&octets[1..=SUBNET]);
        Ok(Subnet(subnet))
    }

    /// The subnet's text under `prefix` (FR-008): its first address, then `/64`.
    pub fn text(&self, prefix: Prefix) -> String {
        format!("{}/64", self.network(prefix))
    }

    /// The subnet of its text under `prefix`: its first address — the last 64 bits zero — then `/64`.
    pub fn from_text(text: &str, prefix: Prefix) -> Result<Subnet, Error> {
        let refused = |reason| Error::Text { form: "subnet", text: text.to_string(), reason };
        let (address, length) = text.split_once('/').ok_or_else(|| refused("it is not an address followed by /64"))?;
        if length != "64" {
            return Err(refused("its prefix length is not 64"));
        }
        let address: Ipv6Addr = address.parse().map_err(|_| refused("its address is not RFC 4291 text"))?;
        if u128::from(address) & mask(64) != 0 {
            return Err(refused("its last 64 bits are not zero"));
        }
        Subnet::from_address(address, prefix)
    }

    /// The leading bits of the key this subnet carries (FR-011): its count, a one bit, then 48.
    pub fn partial_key(&self) -> PartialKey {
        let bits = subnet_number(&self.0);
        partial(((bits >> SUBNET_KEY_BITS) & mask(7)) as u32, bits & mask(SUBNET_KEY_BITS), SUBNET_KEY_BITS)
    }
}

impl fmt::Debug for Subnet {
    /// The subnet's 56 bits in hexadecimal, named.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Subnet(")?;
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        write!(f, ")")
    }
}

#[cfg(test)]
mod tests;
