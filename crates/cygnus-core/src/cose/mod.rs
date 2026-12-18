//! # COSE_Sign1 — the envelope cygnus's signed formats share (RFC 9052).
//!
//! A link (spec 002), a revocation list (spec 003) and a member's record (spec 007) are each a
//! COSE_Sign1 message: the tag 18 over an array of the protected header, an empty unprotected header,
//! the payload — the format's claims — and an Ed25519 signature over COSE's signature structure. The protected header names EdDSA and the
//! format's own type (RFC 9596), so a signature made for one format never verifies as another's, even
//! under a key that signs both. This module opens a message of a given type, strictly and in one order,
//! and leaves reading the claims and checking the signature to the format; it also writes one, in the
//! one form it reads, for the record a node signs.
//!
//! Pure: it reads bytes and allocates only what it hands back, on `core` and `alloc` (constitution,
//! Principle XV).

#![warn(clippy::std_instead_of_core, clippy::std_instead_of_alloc)]

pub(crate) mod cbor;

use alloc::vec::Vec;

use cbor::Value;

use crate::identity::IdentityKey;

/// The tag of a COSE_Sign1 message.
const COSE_SIGN1: u64 = 18;

/// The protected header's label of the algorithm.
const ALGORITHM: u64 = 1;

/// The protected header's label of the type.
const KIND: u64 = 16;

/// EdDSA, −8, as CBOR holds a negative integer: −1 − 7.
const EDDSA: u64 = 7;

/// The length of an Ed25519 signature.
pub(crate) const SIGNATURE: usize = 64;

/// A format's type, as its protected header names it, and the words an error says when another is
/// named.
pub(crate) struct Kind {
    /// The type's text.
    pub(crate) name: &'static str,
    /// Why a header naming another type is refused.
    pub(crate) wrong: &'static str,
}

/// Why bytes are not a COSE_Sign1 message of the type asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fault {
    /// A part not in the CBOR cygnus reads: the part — the envelope, the protected header, the claims —
    /// and why.
    Encoding(&'static str, &'static str),
    /// Not a message of a header, a payload and a signature of their kinds.
    Shape(&'static str),
    /// Headers that are not exactly the format's: EdDSA, its type, nothing unprotected.
    Header(&'static str),
}

/// A message opened: its claims read, the bytes its signature covers and the signature as written.
pub(crate) struct Opened<'a> {
    /// The claims, read.
    pub(crate) claims: Value<'a>,
    /// The protected header's bytes.
    protected: &'a [u8],
    /// The payload's bytes.
    payload: &'a [u8],
    /// The signature's bytes, of a length not checked yet.
    signature: &'a [u8],
}

impl Opened<'_> {
    /// The signature, refused unless it is 64 bytes.
    pub(crate) fn signature(&self) -> Result<[u8; SIGNATURE], Fault> {
        self.signature.try_into().map_err(|_| Fault::Shape("its signature is not 64 bytes"))
    }

    /// The signature structure the signature covers (RFC 9052, §4.4): the header and the payload
    /// exactly as read.
    pub(crate) fn signed(&self) -> Vec<u8> {
        cbor::signature_structure(self.protected, self.payload)
    }
}

/// The COSE_Sign1 message of type `kind` whose payload is the map of `claims`, each key and value already
/// written, signed by `key`: the protected header `{1: -8, 16: kind}`, the unprotected header empty, the
/// claims in the deterministic encoding, and the Ed25519 signature over the signature structure — the
/// message [`open`] reads back, and the only form cygnus writes (spec 007, FR-011).
pub(crate) fn sign(kind: &Kind, claims: Vec<(Vec<u8>, Vec<u8>)>, key: &IdentityKey) -> Vec<u8> {
    let protected = cbor::map(alloc::vec![(cbor::unsigned(ALGORITHM), cbor::negative(EDDSA)), (cbor::unsigned(KIND), cbor::text(kind.name))]);
    let payload = cbor::map(claims);
    let signature = key.sign(&cbor::signature_structure(&protected, &payload));
    let parts = [cbor::bytes(&protected), cbor::map(Vec::new()), cbor::bytes(&payload), cbor::bytes(&signature)];
    cbor::tag(COSE_SIGN1, &cbor::array(&parts))
}

/// Whether the protected header `value` is exactly `{1: -8, 16: kind}`.
fn header(value: &Value<'_>, kind: &Kind) -> Result<(), Fault> {
    let Value::Map(entries) = value else {
        return Err(Fault::Header("the protected header is not a map"));
    };
    let [(Value::Unsigned(ALGORITHM), algorithm), (Value::Unsigned(KIND), named)] = entries.as_slice() else {
        return Err(Fault::Header("the protected header does not hold exactly the algorithm (1) and the type (16)"));
    };
    if *algorithm != Value::Negative(EDDSA) {
        return Err(Fault::Header("the algorithm is not EdDSA (-8)"));
    }
    if *named != Value::Text(kind.name) {
        return Err(Fault::Header(kind.wrong));
    }
    Ok(())
}

/// The COSE_Sign1 message of type `kind` in `bytes`, opened in this order: the envelope in strict CBOR,
/// the tag and the four parts of their kinds, the unprotected header empty, the protected header
/// exactly the format's, the payload's claims in strict CBOR. The signature's length is the format's to
/// check, after its claims, and the signature itself after that.
pub(crate) fn open<'a>(bytes: &'a [u8], kind: &Kind) -> Result<Opened<'a>, Fault> {
    let Value::Tag(COSE_SIGN1, message) = cbor::read(bytes).map_err(|fault| Fault::Encoding("envelope", fault.reason()))? else {
        return Err(Fault::Shape("it is not a COSE_Sign1 message, tag 18"));
    };
    let Value::Array(parts) = *message else {
        return Err(Fault::Shape("its message is not an array"));
    };
    let [Value::Bytes(protected), unprotected, Value::Bytes(payload), Value::Bytes(signature)] = parts.as_slice() else {
        return Err(Fault::Shape("its message is not the protected header, the unprotected header, the payload and the signature, the three byte strings"));
    };
    if *unprotected != Value::Map(Vec::new()) {
        return Err(Fault::Header("the unprotected header is not the empty map"));
    }
    header(&cbor::read(protected).map_err(|fault| Fault::Encoding("protected header", fault.reason()))?, kind)?;
    let claims = cbor::read(payload).map_err(|fault| Fault::Encoding("claims", fault.reason()))?;
    Ok(Opened { claims, protected, payload, signature })
}
