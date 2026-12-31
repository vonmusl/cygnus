//! The cipher suites (spec 004, FR-045; AD-10): TLS 1.3's ChaCha20-Poly1305, AES-256-GCM and
//! AES-128-GCM, each with its AEAD, QUIC's header protection and the key schedule of its hash, RFC 9001
//! §6.6's limits among them. Every key is wiped when it is dropped.
//!
//! - The AEADs seal and open in place, the tag apart, as `cygnus-core`'s interface asks.
//! - QUIC's header protection (RFC 9001 §5.4.3, §5.4.4): AES's block cipher over the sample, its first
//!   five bytes the mask; or ChaCha20 under the header key, its block counter the sample's first four
//!   bytes, little-endian, its nonce the other twelve, the mask its first five bytes of key stream.
//! - The key schedules: SHA-256 or SHA-384, the HMAC over it, HKDF's extract and expand (RFC 5869).

use alloc::boxed::Box;
use alloc::format;
use core::fmt;

use aes_gcm::aes::cipher::{BlockCipherEncrypt, KeyInit as BlockKeyInit};
use aes_gcm::aes::{Aes128, Aes256};
use aes_gcm::{AeadInOut, Aes128Gcm, Aes256Gcm, KeyInit};
use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use chacha20::ChaCha20;
use chacha20poly1305::ChaCha20Poly1305;
use cygnus_core::backend::{Aead, CipherSuite, CryptoError, Hash, HashState, HeaderProtection, KeySchedule, NONCE_LEN, SAMPLE_LEN, TAG_LEN};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha384};
use zeroize::{Zeroize, Zeroizing};

/// The key schedule of one hash.
pub(crate) struct Schedule(Hash);

impl fmt::Debug for Schedule {
    /// Its hash, and whose it is.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} (RustCrypto)", self.0)
    }
}

/// SHA-256's key schedule.
pub(crate) static SHA256: Schedule = Schedule(Hash::Sha256);

/// SHA-384's key schedule.
pub(crate) static SHA384: Schedule = Schedule(Hash::Sha384);

/// A hash running over a transcript.
#[derive(Clone)]
enum Running {
    /// SHA-256.
    Sha256(Sha256),
    /// SHA-384.
    Sha384(Sha384),
}

impl HashState for Running {
    /// Feeds `data`.
    fn update(&mut self, data: &[u8]) {
        match self {
            Running::Sha256(hash) => hash.update(data),
            Running::Sha384(hash) => hash.update(data),
        }
    }

    /// A copy, which runs on apart.
    fn fork(&self) -> Box<dyn HashState> {
        Box::new(self.clone())
    }

    /// The hash, into `out`.
    fn finish(self: Box<Self>, out: &mut [u8]) {
        match *self {
            Running::Sha256(hash) => out.copy_from_slice(&hash.finalize()),
            Running::Sha384(hash) => out.copy_from_slice(&hash.finalize()),
        }
    }
}

/// The HMAC of `parts` under `key`, into `tag`, with the hash `D`.
fn hmac_of<D>(key: &[u8], parts: &[&[u8]], tag: &mut [u8])
where
    Hmac<D>: KeyInit + Mac,
    D: hmac::EagerHash,
{
    let mut mac = <Hmac<D> as KeyInit>::new_from_slice(key).unwrap_or_else(|_| unreachable!("HMAC takes a key of any length"));
    for part in parts {
        mac.update(part);
    }
    let mut out = mac.finalize().into_bytes();
    tag.copy_from_slice(&out);
    out.as_mut_slice().zeroize();
}

/// HKDF-Extract of `ikm` under `salt`, into `prk`, with the hash `D`; an empty salt is the hash's
/// length of zeros, as an HMAC key pads it (RFC 5869 §2.2).
fn extract_of<D>(salt: &[u8], ikm: &[u8], prk: &mut [u8])
where
    Hmac<D>: KeyInit + Mac + Clone,
    D: hmac::EagerHash,
{
    let (mut out, _) = Hkdf::<D>::extract(Some(salt), ikm);
    prk.copy_from_slice(&out);
    out.as_mut_slice().zeroize();
}

/// HKDF-Expand of `prk` over `info`'s parts, into `okm`, with the hash `D`.
fn expand_of<D>(prk: &[u8], info: &[&[u8]], okm: &mut [u8])
where
    Hmac<D>: KeyInit + Mac + Clone,
    D: hmac::EagerHash,
{
    let hkdf = Hkdf::<D>::from_prk(prk).unwrap_or_else(|_| unreachable!("the key schedule hands a pseudorandom key of the hash's length"));
    hkdf.expand_multi_info(info, okm).unwrap_or_else(|_| unreachable!("the key schedule asks at most 255 times the hash's length"));
}

impl KeySchedule for Schedule {
    /// Its hash.
    fn hash(&self) -> Hash {
        self.0
    }

    /// A running hash, empty.
    fn start(&self) -> Box<dyn HashState> {
        match self.0 {
            Hash::Sha256 => Box::new(Running::Sha256(Sha256::new())),
            Hash::Sha384 => Box::new(Running::Sha384(Sha384::new())),
        }
    }

    /// The HMAC of `parts` under `key`.
    fn hmac(&self, key: &[u8], parts: &[&[u8]], tag: &mut [u8]) {
        match self.0 {
            Hash::Sha256 => hmac_of::<Sha256>(key, parts, tag),
            Hash::Sha384 => hmac_of::<Sha384>(key, parts, tag),
        }
    }

    /// HKDF-Extract.
    fn extract(&self, salt: &[u8], ikm: &[u8], prk: &mut [u8]) {
        match self.0 {
            Hash::Sha256 => extract_of::<Sha256>(salt, ikm, prk),
            Hash::Sha384 => extract_of::<Sha384>(salt, ikm, prk),
        }
    }

    /// HKDF-Expand.
    fn expand(&self, prk: &[u8], info: &[&[u8]], okm: &mut [u8]) {
        match self.0 {
            Hash::Sha256 => expand_of::<Sha256>(prk, info, okm),
            Hash::Sha384 => expand_of::<Sha384>(prk, info, okm),
        }
    }
}

/// An AEAD under one key, wiped when dropped.
enum Sealing {
    /// ChaCha20-Poly1305.
    ChaCha20Poly1305(ChaCha20Poly1305),
    /// AES-128-GCM.
    Aes128Gcm(Aes128Gcm),
    /// AES-256-GCM.
    Aes256Gcm(Aes256Gcm),
}

/// The refusal of a packet or record that does not open.
fn unopened() -> CryptoError {
    CryptoError::new("the packet did not open: its tag does not check")
}

impl Aead for Sealing {
    /// Seals `in_out` in place, and gives the tag.
    fn seal(&self, nonce: &[u8; NONCE_LEN], aad: &[u8], in_out: &mut [u8]) -> Result<[u8; TAG_LEN], CryptoError> {
        let nonce = (*nonce).into();
        let sealed = match self {
            Sealing::ChaCha20Poly1305(aead) => aead.encrypt_inout_detached(&nonce, aad, in_out.into()),
            Sealing::Aes128Gcm(aead) => aead.encrypt_inout_detached(&nonce, aad, in_out.into()),
            Sealing::Aes256Gcm(aead) => aead.encrypt_inout_detached(&nonce, aad, in_out.into()),
        };
        sealed.map(Into::into).map_err(|_| CryptoError::new("the packet is too long to seal"))
    }

    /// Opens `in_out` in place, its tag checked.
    fn open(&self, nonce: &[u8; NONCE_LEN], aad: &[u8], in_out: &mut [u8], tag: &[u8; TAG_LEN]) -> Result<(), CryptoError> {
        let (nonce, tag) = ((*nonce).into(), (*tag).into());
        let opened = match self {
            Sealing::ChaCha20Poly1305(aead) => aead.decrypt_inout_detached(&nonce, aad, in_out.into(), &tag),
            Sealing::Aes128Gcm(aead) => aead.decrypt_inout_detached(&nonce, aad, in_out.into(), &tag),
            Sealing::Aes256Gcm(aead) => aead.decrypt_inout_detached(&nonce, aad, in_out.into(), &tag),
        };
        opened.map_err(|_| unopened())
    }
}

/// QUIC's header protection under one key, wiped when dropped.
enum Masking {
    /// ChaCha20's key stream under the header key.
    ChaCha20(Zeroizing<[u8; 32]>),
    /// AES-128's block.
    Aes128(Aes128),
    /// AES-256's block.
    Aes256(Aes256),
}

impl HeaderProtection for Masking {
    /// The 5-byte mask of `sample` (RFC 9001 §5.4.3, §5.4.4).
    fn mask(&self, sample: &[u8; SAMPLE_LEN]) -> Result<[u8; 5], CryptoError> {
        let mut mask = [0u8; 5];
        match self {
            Masking::ChaCha20(key) => {
                let (counter, nonce) = sample.split_at(4);
                let counter = u32::from_le_bytes([counter[0], counter[1], counter[2], counter[3]]);
                let nonce: [u8; 12] = nonce.try_into().map_err(|_| CryptoError::new("the sample is not 16 bytes"))?;
                let mut stream = ChaCha20::new(&(**key).into(), &nonce.into());
                stream.try_seek(u64::from(counter) * 64).map_err(|_| CryptoError::new("ChaCha20 refused the sample's block counter"))?;
                stream.apply_keystream(&mut mask);
            }
            Masking::Aes128(cipher) => {
                let mut block = (*sample).into();
                cipher.encrypt_block(&mut block);
                mask.copy_from_slice(&block[..5]);
            }
            Masking::Aes256(cipher) => {
                let mut block = (*sample).into();
                cipher.encrypt_block(&mut block);
                mask.copy_from_slice(&block[..5]);
            }
        }
        Ok(mask)
    }
}

/// Which AEAD, and which header protection, a suite runs.
#[derive(Clone, Copy)]
enum Cipher {
    /// ChaCha20-Poly1305, and ChaCha20.
    ChaCha20Poly1305,
    /// AES-128-GCM, and AES-128.
    Aes128Gcm,
    /// AES-256-GCM, and AES-256.
    Aes256Gcm,
}

/// One TLS 1.3 suite of the crate.
pub(crate) struct Sealer {
    /// Its number.
    number: u16,
    /// Its TLS name.
    name: &'static str,
    /// Its cipher.
    cipher: Cipher,
    /// Its key length.
    key_len: usize,
    /// Its key schedule.
    schedule: &'static Schedule,
    /// RFC 9001 §6.6's limits: packets sealed under one key, packets failed to open.
    limits: (u64, u64),
}

impl fmt::Debug for Sealer {
    /// Its TLS name and number, and whose it is.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (0x{:04x}, RustCrypto)", self.name, self.number)
    }
}

/// The refusal of a key of the wrong length.
fn wrong_key(what: &str, length: usize) -> CryptoError {
    CryptoError::new(format!("{what} takes no key of {length} bytes"))
}

impl CipherSuite for Sealer {
    /// Its number.
    fn suite(&self) -> u16 {
        self.number
    }

    /// Its key length.
    fn key_len(&self) -> usize {
        self.key_len
    }

    /// Its key schedule.
    fn key_schedule(&self) -> &'static dyn KeySchedule {
        self.schedule
    }

    /// Its AEAD under `key`.
    fn aead(&self, key: &[u8]) -> Result<Box<dyn Aead>, CryptoError> {
        let refused = |_| wrong_key(self.name, key.len());
        Ok(Box::new(match self.cipher {
            Cipher::ChaCha20Poly1305 => Sealing::ChaCha20Poly1305(ChaCha20Poly1305::new_from_slice(key).map_err(refused)?),
            Cipher::Aes128Gcm => Sealing::Aes128Gcm(Aes128Gcm::new_from_slice(key).map_err(refused)?),
            Cipher::Aes256Gcm => Sealing::Aes256Gcm(Aes256Gcm::new_from_slice(key).map_err(refused)?),
        }))
    }

    /// Its header protection under `key`.
    fn header_protection(&self, key: &[u8]) -> Result<Box<dyn HeaderProtection>, CryptoError> {
        let refused = || wrong_key(self.name, key.len());
        Ok(Box::new(match self.cipher {
            Cipher::ChaCha20Poly1305 => Masking::ChaCha20(Zeroizing::new(key.try_into().map_err(|_| refused())?)),
            Cipher::Aes128Gcm => Masking::Aes128(<Aes128 as BlockKeyInit>::new_from_slice(key).map_err(|_| refused())?),
            Cipher::Aes256Gcm => Masking::Aes256(<Aes256 as BlockKeyInit>::new_from_slice(key).map_err(|_| refused())?),
        }))
    }

    /// RFC 9001 §6.6's.
    fn confidentiality_limit(&self) -> u64 {
        self.limits.0
    }

    /// RFC 9001 §6.6's.
    fn integrity_limit(&self) -> u64 {
        self.limits.1
    }
}

/// `TLS_CHACHA20_POLY1305_SHA256`: no key seals the 2^62 packets QUIC can number, so its only limit is
/// the 2^36 packets that may fail to open (RFC 9001 §6.6).
pub(crate) static CHACHA20_POLY1305: Sealer = Sealer { number: 0x1303, name: "TLS_CHACHA20_POLY1305_SHA256", cipher: Cipher::ChaCha20Poly1305, key_len: 32, schedule: &SHA256, limits: (u64::MAX, 1 << 36) };

/// `TLS_AES_256_GCM_SHA384`: 2^23 packets sealed, 2^52 failed to open (RFC 9001 §6.6).
pub(crate) static AES_256_GCM: Sealer = Sealer { number: 0x1302, name: "TLS_AES_256_GCM_SHA384", cipher: Cipher::Aes256Gcm, key_len: 32, schedule: &SHA384, limits: (1 << 23, 1 << 52) };

/// `TLS_AES_128_GCM_SHA256`: QUIC's Initial packets', and the same limits as AES-256-GCM's.
pub(crate) static AES_128_GCM: Sealer = Sealer { number: 0x1301, name: "TLS_AES_128_GCM_SHA256", cipher: Cipher::Aes128Gcm, key_len: 16, schedule: &SHA256, limits: (1 << 23, 1 << 52) };
