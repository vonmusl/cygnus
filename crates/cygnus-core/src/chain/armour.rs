//! # A chain's text armour (spec 002, FR-011; spec 005, FR-004).
//!
//! The chain's bytes in base64 (RFC 4648, §4), padded, between the lines
//! `-----BEGIN CYGNUS CHAIN-----` and `-----END CYGNUS CHAIN-----`, as PEM's text is (RFC 7468). It is
//! written in lines of 64 characters, and read with lines of any length — RFC 7468 asks a reader to be
//! lax there —, the spaces, tabs and carriage returns around each line and the blank lines ignored. It
//! is strict about everything else: a character outside the alphabet, a missing or misplaced padding,
//! or bits left over after the last byte are refused, so a text holds one chain and a chain has one
//! text.

/// The line the armour begins with.
const BEGIN: &str = "-----BEGIN CYGNUS CHAIN-----";

/// The line the armour ends with.
const END: &str = "-----END CYGNUS CHAIN-----";

/// The most text an armour may be: twice what a chain of the largest size needs.
pub(super) const MAX_TEXT: usize = 8 * 1024;

/// The characters a line of base64 holds, as it is written.
const LINE: usize = 64;

/// The base64 alphabet.
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// `bytes` in base64, padded.
fn encode(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for group in bytes.chunks(3) {
        let word = group.iter().enumerate().fold(0u32, |word, (place, byte)| word | u32::from(*byte) << (16 - 8 * place));
        for place in 0..4 {
            if place <= group.len() {
                text.push(char::from(ALPHABET[((word >> (18 - 6 * place)) & 0x3f) as usize]));
            } else {
                text.push('=');
            }
        }
    }
    text
}

/// The six bits a base64 character stands for, or nothing for a character outside the alphabet.
fn sextet(character: u8) -> Option<u32> {
    let value = match character {
        b'A'..=b'Z' => character - b'A',
        b'a'..=b'z' => character - b'a' + 26,
        b'0'..=b'9' => character - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    };
    Some(u32::from(value))
}

/// The bytes the base64 `text` holds: a whole number of groups of four characters, padding only at the
/// end and only as much as the last group needs, and no bit set after the last byte.
fn decode(text: &[u8]) -> Result<Vec<u8>, &'static str> {
    if !text.len().is_multiple_of(4) {
        return Err("its base64 is not a whole number of groups of four characters");
    }
    let padding = text.iter().rev().take_while(|character| **character == b'=').count();
    if padding > 2 {
        return Err("its base64 ends in more than two padding characters");
    }
    let mut bytes = Vec::with_capacity(text.len() / 4 * 3);
    for (index, group) in text.chunks_exact(4).enumerate() {
        let last = index + 1 == text.len() / 4;
        let pads = if last { padding } else { 0 };
        let mut word = 0u32;
        for (place, character) in group.iter().enumerate() {
            let value = if place >= 4 - pads { 0 } else { sextet(*character).ok_or("it holds a character outside base64's alphabet")? };
            word |= value << (18 - 6 * place);
        }
        let kept = 3 - pads;
        if word & ((1u32 << (8 * (3 - kept))) - 1) != 0 {
            return Err("its base64 sets bits after the last byte");
        }
        bytes.extend(word.to_be_bytes()[1..=kept].iter().copied());
    }
    Ok(bytes)
}

/// The armour of a chain's `bytes`, in lines of 64 characters, ending in a line break.
pub(super) fn wrap(bytes: &[u8]) -> String {
    let encoded = encode(bytes);
    let mut text = String::with_capacity(encoded.len() + encoded.len() / LINE + BEGIN.len() + END.len() + 3);
    text.push_str(BEGIN);
    text.push('\n');
    for line in encoded.as_bytes().chunks(LINE) {
        text.push_str(core::str::from_utf8(line).unwrap_or_default());
        text.push('\n');
    }
    text.push_str(END);
    text.push('\n');
    text
}

/// The chain's bytes the armour `text` holds: its first line `BEGIN`, its last `END`, and between them
/// base64 in lines of any length, at most [`MAX_TEXT`] characters in all.
pub(super) fn unwrap(text: &str) -> Result<Vec<u8>, &'static str> {
    if text.len() > MAX_TEXT {
        return Err("it is longer than 8192 characters");
    }
    let mut lines = text.lines().map(|line| line.trim_matches([' ', '\t', '\r'])).filter(|line| !line.is_empty());
    if lines.next() != Some(BEGIN) {
        return Err("its first line is not -----BEGIN CYGNUS CHAIN-----");
    }
    let mut body = Vec::with_capacity(text.len());
    let mut ended = false;
    for line in lines {
        if ended {
            return Err("text follows -----END CYGNUS CHAIN-----");
        }
        if line == END {
            ended = true;
        } else {
            body.extend_from_slice(line.as_bytes());
        }
    }
    if !ended {
        return Err("its last line is not -----END CYGNUS CHAIN-----");
    }
    decode(&body)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 4648's vectors, §10, both ways.
    #[test]
    fn base64_is_rfc_4648s() {
        for (bytes, text) in [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foob", "Zm9vYg=="), ("fooba", "Zm9vYmE="), ("foobar", "Zm9vYmFy")] {
            assert_eq!(encode(bytes.as_bytes()), text);
            assert_eq!(decode(text.as_bytes()).as_deref(), Ok(bytes.as_bytes()));
        }
    }

    /// One text per value: no missing padding, no padding inside, no bit after the last byte, no
    /// character outside the alphabet.
    #[test]
    fn base64_is_strict() {
        assert!(decode(b"Zg").is_err());
        assert!(decode(b"Zg=").is_err());
        assert!(decode(b"Zh==").is_err());
        assert!(decode(b"Zm9=").is_err());
        assert!(decode(b"Zg==Zg==").is_err());
        assert!(decode(b"Z===").is_err());
        assert!(decode(b"Zm9-").is_err());
        assert!(decode(b"Zm 9").is_err());
    }

    /// The armour is written in lines of 64 and read with any line length and the blanks around lines.
    #[test]
    fn the_armour_round_trips() {
        let bytes: Vec<u8> = (0..=255).collect();
        let text = wrap(&bytes);
        assert!(text.starts_with("-----BEGIN CYGNUS CHAIN-----\n"));
        assert!(text.ends_with("\n-----END CYGNUS CHAIN-----\n"));
        assert!(text.lines().all(|line| line.len() <= 64 || line.starts_with("-----")));
        assert_eq!(unwrap(&text), Ok(bytes.clone()));
        let joined = format!("  {BEGIN}\r\n{}\r\n\n {END} \n", encode(&bytes));
        assert_eq!(unwrap(&joined), Ok(bytes));
    }

    /// A wrong first or last line, text after the end, and a text over the bound are refused.
    #[test]
    fn a_garbled_armour_is_refused() {
        assert!(unwrap("-----BEGIN CYGNUS CHAINS-----\nZg==\n-----END CYGNUS CHAIN-----\n").is_err());
        assert!(unwrap("-----BEGIN CYGNUS CHAIN-----\nZg==\n").is_err());
        assert!(unwrap("-----BEGIN CYGNUS CHAIN-----\nZg==\n-----END CYGNUS CHAIN-----\nZg==\n").is_err());
        assert!(unwrap(&format!("{BEGIN}\n{}\n{END}\n", "A".repeat(MAX_TEXT))).is_err());
    }
}
