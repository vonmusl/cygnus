//! # A filter of the subnets reachable through a link (spec 007, FR-005; AD-01).
//!
//! 8 192 bits, as ironwood's ([LIT-IRONWOOD]). A subnet sets 8 of them: 8 indices of 13 bits each,
//! taken from the first 13 bytes of `BLAKE3(cygnus-lookup-filter-v1\0 ‖ subnet)`. A filter can say that a
//! subnet is surely not there, never that it surely is: a lookup sent down a link whose filter holds
//! the subnet by chance only costs that link one message. With 200 subnets one test in a million holds
//! by chance; with 1 000, about two in a hundred.
//!
//! On the wire a filter is 16 bytes marking the words that are all zero, 16 marking those all one, then
//! every other word, in order — at most 1 056 bytes. A word marked twice, or a word sent that should
//! have been marked, is refused, so each filter has one form.

use super::Garbled;
use crate::identity::Subnet;

/// The filter's words of 64 bits.
const WORDS: usize = 128;

/// The bits a subnet sets.
const POSITIONS: usize = 8;

/// The bytes that mark one kind of word, one bit per word.
const FLAGS: usize = WORDS / 8;

/// The context a subnet is hashed under.
const CONTEXT: &[u8] = b"cygnus-lookup-filter-v1\0";

/// The 8 positions, from 0 to 8 191, that `subnet` sets.
fn positions(subnet: &Subnet) -> [usize; POSITIONS] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(CONTEXT);
    hasher.update(&subnet.to_bytes());
    let hash = hasher.finalize();
    let mut first = [0u8; 16];
    first.copy_from_slice(&hash.as_bytes()[..16]);
    let bits = u128::from_be_bytes(first);
    let mut positions = [0usize; POSITIONS];
    for (place, position) in positions.iter_mut().enumerate() {
        *position = ((bits >> (128 - 13 * (place + 1))) & 0x1fff) as usize;
    }
    positions
}

/// The word and the bit within it of `position`, the most significant bit first.
fn bit(position: usize) -> (usize, u64) {
    (position / 64, 1u64 << (63 - position % 64))
}

/// Whether the flag of word `word` is set in `flags`.
fn flagged(flags: &[u8], word: usize) -> bool {
    flags[word / 8] & (0x80 >> (word % 8)) != 0
}

/// The subnets reachable through a link, as 8 192 bits.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Filter([u64; WORDS]);

impl std::fmt::Debug for Filter {
    /// How many bits are set.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Filter({} bits set)", self.0.iter().map(|word| word.count_ones()).sum::<u32>())
    }
}

impl Filter {
    /// The filter that holds nothing.
    pub(crate) fn empty() -> Filter {
        Filter([0; WORDS])
    }

    /// Puts `subnet` in.
    pub(crate) fn insert(&mut self, subnet: &Subnet) {
        for position in positions(subnet) {
            let (word, mask) = bit(position);
            self.0[word] |= mask;
        }
    }

    /// Whether `subnet` may be in: every one of its positions set.
    pub(crate) fn holds(&self, subnet: &Subnet) -> bool {
        positions(subnet).into_iter().all(|position| {
            let (word, mask) = bit(position);
            self.0[word] & mask != 0
        })
    }

    /// Puts in everything `other` holds.
    pub(crate) fn merge(&mut self, other: &Filter) {
        for (word, theirs) in self.0.iter_mut().zip(other.0.iter()) {
            *word |= theirs;
        }
    }

    /// The filter's wire form.
    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        let mut zero = [0u8; FLAGS];
        let mut one = [0u8; FLAGS];
        for (place, word) in self.0.iter().enumerate() {
            if *word == 0 {
                zero[place / 8] |= 0x80 >> (place % 8);
            } else if *word == u64::MAX {
                one[place / 8] |= 0x80 >> (place % 8);
            }
        }
        out.extend_from_slice(&zero);
        out.extend_from_slice(&one);
        for word in self.0.iter().filter(|word| **word != 0 && **word != u64::MAX) {
            out.extend_from_slice(&word.to_be_bytes());
        }
    }

    /// The filter of its wire form, `bytes` whole.
    pub(crate) fn decode(bytes: &[u8]) -> Result<Filter, Garbled> {
        if bytes.len() < 2 * FLAGS {
            return Err(Garbled::Cut);
        }
        let (zero, rest) = bytes.split_at(FLAGS);
        let (one, mut words) = rest.split_at(FLAGS);
        let mut filter = Filter::empty();
        for (place, word) in filter.0.iter_mut().enumerate() {
            match (flagged(zero, place), flagged(one, place)) {
                (true, true) => return Err(Garbled::Range { field: "filter's word" }),
                (true, false) => *word = 0,
                (false, true) => *word = u64::MAX,
                (false, false) => {
                    let Some((first, rest)) = words.split_first_chunk::<8>() else {
                        return Err(Garbled::Cut);
                    };
                    *word = u64::from_be_bytes(*first);
                    if *word == 0 || *word == u64::MAX {
                        return Err(Garbled::Range { field: "filter's word" });
                    }
                    words = rest;
                }
            }
        }
        if !words.is_empty() {
            return Err(Garbled::Long);
        }
        Ok(filter)
    }
}
