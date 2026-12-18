//! # The CBOR links, chains and revocation lists are written in, read strictly (spec 002, FR-011;
//! spec 003, FR-010).
//!
//! A reader of the part of CBOR (RFC 8949) cygnus's signed formats use — unsigned and negative
//! integers, byte and text strings, arrays, maps and tags — in its core deterministic encoding
//! (§4.2.1), and no other: every head the shortest that holds its value, every length definite, a map's
//! keys in the bytewise order of their encodings and none twice, every text UTF-8. Anything else — a
//! floating point, a simple value, an indefinite length, a reserved head — is refused where it stands,
//! so one value has one form and a message has one set of bytes. No length read from the input sizes an
//! allocation: a length must fit in the bytes still there, and an array or a map grows by the items
//! actually read.
//!
//! The writer writes the heads cygnus itself needs: those of the signature structure a signature covers,
//! and of the array a chain's links make.

use alloc::boxed::Box;
use alloc::vec::Vec;

/// How deep items may nest: a chain's array, a message's tag and array hold two, a link's claims a
/// confirmation, a key and the grants' lists three more, a list's claims an order or a list one —
/// with room to spare.
const NESTING: usize = 8;

/// The major type of an unsigned integer.
const UNSIGNED: u8 = 0;

/// The major type of a negative integer.
const NEGATIVE: u8 = 1;

/// The major type of a byte string.
const BYTES: u8 = 2;

/// The major type of a text string.
const TEXT: u8 = 3;

/// The major type of an array.
pub(crate) const ARRAY: u8 = 4;

/// The major type of a map.
const MAP: u8 = 5;

/// The major type of a tag.
const TAG: u8 = 6;

/// The major type of floating points and simple values, none of which a link holds.
const OTHER: u8 = 7;

/// One item, read.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Value<'a> {
    /// An unsigned integer.
    Unsigned(u64),
    /// The negative integer −1 − n, holding n.
    Negative(u64),
    /// A byte string, in the bytes read.
    Bytes(&'a [u8]),
    /// A text string, in the bytes read.
    Text(&'a str),
    /// An array's items.
    Array(Vec<Value<'a>>),
    /// A map's entries, in their order.
    Map(Vec<(Value<'a>, Value<'a>)>),
    /// A tag and the item it tags.
    Tag(u64, Box<Value<'a>>),
}

/// Why bytes are not the CBOR cygnus reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fault {
    /// The bytes end inside an item, or a length is more than the bytes left.
    Ended,
    /// A head longer than its value needs.
    Long,
    /// An indefinite length.
    Indefinite,
    /// A head CBOR reserves.
    Reserved,
    /// A floating point or a simple value.
    Other,
    /// A text that is not UTF-8.
    Utf8,
    /// A map's keys out of their order, or one key twice.
    Order,
    /// Items nested deeper than cygnus reads.
    Nested,
    /// Bytes after the item.
    Trailing,
    /// An item other than the array expected.
    NotArray,
}

impl Fault {
    /// What the fault is, said in the words of an error's message.
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Fault::Ended => "it ends inside an item",
            Fault::Long => "a head is longer than its value needs",
            Fault::Indefinite => "a length is indefinite",
            Fault::Reserved => "a head is one CBOR reserves",
            Fault::Other => "it holds a floating point or a simple value",
            Fault::Utf8 => "a text is not UTF-8",
            Fault::Order => "a map's keys are out of order or repeated",
            Fault::Nested => "items nest deeper than 8",
            Fault::Trailing => "bytes follow the item",
            Fault::NotArray => "it is not an array",
        }
    }
}

/// The bytes being read, and where the reading stands.
struct Reader<'a> {
    /// The bytes.
    bytes: &'a [u8],
    /// The place of the next byte to read.
    at: usize,
}

impl<'a> Reader<'a> {
    /// The next `count` bytes, refusing to read past the end.
    fn take(&mut self, count: usize) -> Result<&'a [u8], Fault> {
        let end = self.at.checked_add(count).filter(|end| *end <= self.bytes.len()).ok_or(Fault::Ended)?;
        let taken = &self.bytes[self.at..end];
        self.at = end;
        Ok(taken)
    }

    /// The next `N` bytes, as an array.
    fn array_of<const N: usize>(&mut self) -> Result<[u8; N], Fault> {
        self.take(N)?.try_into().map_err(|_| Fault::Ended)
    }

    /// The next item's head: its major type and its argument — which must be in the shortest head that
    /// holds it, never an indefinite length, never of the major type a link never uses.
    fn head(&mut self) -> Result<(u8, u64), Fault> {
        let [initial] = self.array_of::<1>()?;
        let (major, info) = (initial >> 5, initial & 0x1f);
        if major == OTHER {
            return Err(Fault::Other);
        }
        let (argument, floor) = match info {
            0..=23 => return Ok((major, u64::from(info))),
            24 => (u64::from(self.array_of::<1>()?[0]), 24),
            25 => (u64::from(u16::from_be_bytes(self.array_of()?)), 0x100),
            26 => (u64::from(u32::from_be_bytes(self.array_of()?)), 0x1_0000),
            27 => (u64::from_be_bytes(self.array_of()?), 0x1_0000_0000),
            31 => return Err(Fault::Indefinite),
            _ => return Err(Fault::Reserved),
        };
        if argument < floor {
            return Err(Fault::Long);
        }
        Ok((major, argument))
    }

    /// A length of `argument` items, refused unless `each` bytes per item are still there to hold them —
    /// so no length larger than the input is ever believed.
    fn length(&self, argument: u64, each: usize) -> Result<usize, Fault> {
        let length = usize::try_from(argument).map_err(|_| Fault::Ended)?;
        match length.checked_mul(each) {
            Some(needed) if needed <= self.bytes.len() - self.at => Ok(length),
            _ => Err(Fault::Ended),
        }
    }

    /// One whole item, its nested items at most `room` deep. A map's keys are compared as they are
    /// written: each must be greater, bytewise, than the one before it, which refuses both disorder and
    /// a key written twice.
    fn value(&mut self, room: usize) -> Result<Value<'a>, Fault> {
        let (major, argument) = self.head()?;
        if major >= ARRAY && room == 0 {
            return Err(Fault::Nested);
        }
        let value = match major {
            UNSIGNED => Value::Unsigned(argument),
            NEGATIVE => Value::Negative(argument),
            BYTES => Value::Bytes(self.take(self.length(argument, 1)?)?),
            TEXT => Value::Text(core::str::from_utf8(self.take(self.length(argument, 1)?)?).map_err(|_| Fault::Utf8)?),
            ARRAY => {
                let mut items = Vec::new();
                for _ in 0..self.length(argument, 1)? {
                    items.push(self.value(room - 1)?);
                }
                Value::Array(items)
            }
            MAP => {
                let mut entries = Vec::new();
                let mut last: Option<&'a [u8]> = None;
                for _ in 0..self.length(argument, 2)? {
                    let start = self.at;
                    let key = self.value(room - 1)?;
                    let written = &self.bytes[start..self.at];
                    if last.is_some_and(|last| last >= written) {
                        return Err(Fault::Order);
                    }
                    last = Some(written);
                    entries.push((key, self.value(room - 1)?));
                }
                Value::Map(entries)
            }
            TAG => Value::Tag(argument, Box::new(self.value(room - 1)?)),
            _ => return Err(Fault::Other),
        };
        Ok(value)
    }
}

/// The one item `bytes` hold, whole: nothing missing, nothing after it.
pub(crate) fn read(bytes: &[u8]) -> Result<Value<'_>, Fault> {
    let mut reader = Reader { bytes, at: 0 };
    let value = reader.value(NESTING)?;
    if reader.at != bytes.len() {
        return Err(Fault::Trailing);
    }
    Ok(value)
}

/// The head of the array `bytes` begin with: its count, and the place its first item starts.
pub(crate) fn array_head(bytes: &[u8]) -> Result<(usize, usize), Fault> {
    let mut reader = Reader { bytes, at: 0 };
    let (major, argument) = reader.head()?;
    if major != ARRAY {
        return Err(Fault::NotArray);
    }
    Ok((reader.length(argument, 1)?, reader.at))
}

/// The end of the whole item that starts at `start` in `bytes`, read as strictly as [`read`] reads — so
/// an array's items can be cut out, each as its own bytes.
pub(crate) fn item_end(bytes: &[u8], start: usize) -> Result<usize, Fault> {
    let mut reader = Reader { bytes, at: start };
    reader.value(NESTING - 1)?;
    Ok(reader.at)
}

/// The head of an item of type `major` and argument `argument`, the shortest that holds it, written
/// onto `out` — the one writer of heads, which [`write_head`] offers the chain.
fn head_onto(out: &mut Vec<u8>, major: u8, argument: u64) {
    let major = major << 5;
    if let Ok(small) = u8::try_from(argument) {
        if small < 24 {
            out.push(major | small);
        } else {
            out.extend_from_slice(&[major | 24, small]);
        }
    } else if let Ok(short) = u16::try_from(argument) {
        out.push(major | 25);
        out.extend_from_slice(&short.to_be_bytes());
    } else if let Ok(word) = u32::try_from(argument) {
        out.push(major | 26);
        out.extend_from_slice(&word.to_be_bytes());
    } else {
        out.push(major | 27);
        out.extend_from_slice(&argument.to_be_bytes());
    }
}

/// The head of an item of type `major` and argument `argument`, the shortest that holds it, written
/// onto `out`: how a chain writes the head of its array of links, and the tests their messages.
pub(crate) fn write_head(out: &mut Vec<u8>, major: u8, argument: u64) {
    head_onto(out, major, argument);
}

/// `bytes` as a byte string, written onto `out`.
fn write_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    head_onto(out, BYTES, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

/// The item of `major` and `argument` alone: a head with nothing after it.
fn item(major: u8, argument: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(9);
    head_onto(&mut out, major, argument);
    out
}

/// The unsigned integer `value`, written.
pub(crate) fn unsigned(value: u64) -> Vec<u8> {
    item(UNSIGNED, value)
}

/// The negative integer −1 − `value`, written.
pub(crate) fn negative(value: u64) -> Vec<u8> {
    item(NEGATIVE, value)
}

/// `bytes` as a byte string, written.
pub(crate) fn bytes(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() + 9);
    write_bytes(&mut out, bytes);
    out
}

/// `text` as a text string, written.
pub(crate) fn text(text: &str) -> Vec<u8> {
    let mut out = item(TEXT, text.len() as u64);
    out.extend_from_slice(text.as_bytes());
    out
}

/// `items`, each already written, as an array.
pub(crate) fn array(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = item(ARRAY, items.len() as u64);
    items.iter().for_each(|written| out.extend_from_slice(written));
    out
}

/// The `entries`, each key and value already written, as a map, its keys in the bytewise order of their
/// encodings, as the deterministic encoding wants (RFC 8949, §4.2.1): the order [`read`] asks for.
pub(crate) fn map(mut entries: Vec<(Vec<u8>, Vec<u8>)>) -> Vec<u8> {
    entries.sort_unstable_by(|(one, _), (other, _)| one.cmp(other));
    let mut out = item(MAP, entries.len() as u64);
    for (key, value) in entries {
        out.extend_from_slice(&key);
        out.extend_from_slice(&value);
    }
    out
}

/// `written` under the tag `tag`.
pub(crate) fn tag(tag: u64, written: &[u8]) -> Vec<u8> {
    let mut out = item(TAG, tag);
    out.extend_from_slice(written);
    out
}

/// The signature structure a COSE_Sign1 message's signature covers (RFC 9052, §4.4): the array of the text
/// `Signature1`, the protected header's bytes, an empty byte string for the external data, and the
/// payload's bytes — the header and the payload exactly as read, so what is verified is what was
/// signed.
pub(crate) fn signature_structure(protected: &[u8], payload: &[u8]) -> Vec<u8> {
    const CONTEXT: &[u8] = b"Signature1";
    let mut out = Vec::with_capacity(protected.len() + payload.len() + 24);
    head_onto(&mut out, ARRAY, 4);
    head_onto(&mut out, TEXT, CONTEXT.len() as u64);
    out.extend_from_slice(CONTEXT);
    write_bytes(&mut out, protected);
    write_bytes(&mut out, &[]);
    write_bytes(&mut out, payload);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The value of the hexadecimal text `text`.
    fn hex(text: &str) -> Vec<u8> {
        (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap()).collect()
    }

    /// FR-011: the items a link uses are read, each in its one form.
    #[test]
    fn the_subset_is_read() {
        assert_eq!(read(&hex("07")), Ok(Value::Unsigned(7)));
        assert_eq!(read(&hex("1818")), Ok(Value::Unsigned(24)));
        assert_eq!(read(&hex("190100")), Ok(Value::Unsigned(256)));
        assert_eq!(read(&hex("27")), Ok(Value::Negative(7)));
        assert_eq!(read(&hex("420102")), Ok(Value::Bytes(&[1, 2])));
        assert_eq!(read(&hex("626379")), Ok(Value::Text("cy")));
        assert_eq!(read(&hex("820102")), Ok(Value::Array(vec![Value::Unsigned(1), Value::Unsigned(2)])));
        assert_eq!(read(&hex("a201022003")), Ok(Value::Map(vec![(Value::Unsigned(1), Value::Unsigned(2)), (Value::Negative(0), Value::Unsigned(3))])));
        assert_eq!(read(&hex("d280")), Ok(Value::Tag(18, Box::new(Value::Array(vec![])))));
    }

    /// FR-011: every other form of a value is refused — a longer head, an indefinite length, a reserved
    /// head, a floating point, a simple value.
    #[test]
    fn other_forms_are_refused() {
        assert_eq!(read(&hex("1807")), Err(Fault::Long));
        assert_eq!(read(&hex("190018")), Err(Fault::Long));
        assert_eq!(read(&hex("1a0000ffff")), Err(Fault::Long));
        assert_eq!(read(&hex("1b00000000ffffffff")), Err(Fault::Long));
        assert_eq!(read(&hex("9f01ff")), Err(Fault::Indefinite));
        assert_eq!(read(&hex("5f4101ff")), Err(Fault::Indefinite));
        assert_eq!(read(&hex("1c")), Err(Fault::Reserved));
        assert_eq!(read(&hex("f90000")), Err(Fault::Other));
        assert_eq!(read(&hex("f5")), Err(Fault::Other));
        assert_eq!(read(&hex("62ff00")), Err(Fault::Utf8));
    }

    /// FR-011: a map's keys stand in the bytewise order of their encodings, each once: an integer before
    /// a text, a shorter text before a longer.
    #[test]
    fn map_keys_are_ordered_and_once() {
        assert!(read(&hex("a20700616100")).is_ok());
        assert_eq!(read(&hex("a26161000700")), Err(Fault::Order));
        assert_eq!(read(&hex("a207000700")), Err(Fault::Order));
        assert!(read(&hex("a26162006261610a")).is_ok());
        assert_eq!(read(&hex("a26261610a616200")), Err(Fault::Order));
    }

    /// A length is believed only when the bytes are there; a cut item, a trailing byte and nesting past
    /// the limit are refused.
    #[test]
    fn bounds_hold() {
        assert_eq!(read(&hex("5bffffffffffffffff")), Err(Fault::Ended));
        assert_eq!(read(&hex("9bffffffffffffffff")), Err(Fault::Ended));
        assert_eq!(read(&hex("bbffffffffffffffff")), Err(Fault::Ended));
        assert_eq!(read(&hex("4301")), Err(Fault::Ended));
        assert_eq!(read(&hex("0101")), Err(Fault::Trailing));
        assert_eq!(read(&hex("")), Err(Fault::Ended));
        assert!(read(&hex(&format!("{}01", "81".repeat(NESTING)))).is_ok());
        assert_eq!(read(&hex(&format!("{}01", "81".repeat(NESTING + 1)))), Err(Fault::Nested));
        assert_eq!(read(&hex(&format!("{}01", "d2".repeat(NESTING + 1)))), Err(Fault::Nested));
    }

    /// An array's head and its items' ends cut a chain into its links.
    #[test]
    fn items_are_cut_out() {
        let bytes = hex("824201028101");
        assert_eq!(array_head(&bytes), Ok((2, 1)));
        assert_eq!(item_end(&bytes, 1), Ok(4));
        assert_eq!(item_end(&bytes, 4), Ok(6));
        assert_eq!(array_head(&hex("a0")), Err(Fault::NotArray));
        assert_eq!(array_head(&hex("85")), Err(Fault::Ended));
    }

    /// Heads are written in their shortest form, and the signature structure is RFC 9052's.
    #[test]
    fn heads_and_the_signature_structure_are_written() {
        for (argument, written) in [(23, "17"), (24, "1818"), (255, "18ff"), (256, "190100"), (65_536, "1a00010000"), (1 << 32, "1b0000000100000000")] {
            let mut out = Vec::new();
            write_head(&mut out, UNSIGNED, argument);
            assert_eq!(out, hex(written));
            assert_eq!(read(&out), Ok(Value::Unsigned(argument)));
        }
        assert_eq!(signature_structure(&[0xa0], &[0x01]), hex("846a5369676e61747572653141a0404101"));
    }
}
