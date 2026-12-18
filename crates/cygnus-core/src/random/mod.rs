//! # Where every random byte comes from (spec 001, FR-001, FR-002).
//!
//! cygnus draws no random byte on its own. The application hands it a [`Random`] — the generator it
//! trusts — and every module draws from it alone: the TLS handshake's randoms, the key exchange's
//! ephemeral keys, QUIC's connection IDs, reset and token keys, the keep-alive's jitter. cygnus ships
//! one implementation, [`OsRandom`], over the operating system's generator (feature `os-random`).
//!
//! A draw that fails is an error of the operation that needed it: cygnus never falls back to another
//! source and never invents bytes.

/// A generator cygnus draws random bytes from. An implementation fills the whole buffer with
/// unpredictable bytes, or fails; it never fills part of it and succeeds.
pub trait Random: Send + Sync {
    /// Fills `dest` with random bytes, or says why it could not.
    fn fill(&self, dest: &mut [u8]) -> Result<(), RandomError>;
}

/// A generator that could not give the bytes asked for.
#[derive(Debug, thiserror::Error)]
pub enum RandomError {
    /// The generator failed; `length` bytes were asked for.
    #[error("drawing {length} random bytes failed: {reason}")]
    Failed {
        /// How many bytes were asked for.
        length: usize,
        /// Why the generator failed, in its own words.
        reason: String,
    },
}

/// The operating system's generator, through `getrandom`: the kernel's entropy, with no algorithm of
/// cygnus's own on top.
#[cfg(feature = "os-random")]
#[derive(Clone, Copy, Default)]
pub struct OsRandom;

#[cfg(feature = "os-random")]
impl std::fmt::Debug for OsRandom {
    /// A fixed text: the generator holds no state to show.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OsRandom")
    }
}

#[cfg(feature = "os-random")]
impl Random for OsRandom {
    /// Fills `dest` from the operating system; a failure of the kernel's generator is the error.
    fn fill(&self, dest: &mut [u8]) -> Result<(), RandomError> {
        getrandom::fill(dest).map_err(|error| RandomError::Failed { length: dest.len(), reason: error.to_string() })
    }
}

/// A shared handle on the application's generator, as the modules of cygnus hold it.
pub type SharedRandom = alloc::sync::Arc<dyn Random>;

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    /// A generator that counts the bytes drawn from it, and fills them with a fixed byte.
    struct Counting(AtomicUsize);

    impl Random for Counting {
        /// Counts the bytes and fills them with 0x5a.
        fn fill(&self, dest: &mut [u8]) -> Result<(), RandomError> {
            self.0.fetch_add(dest.len(), Ordering::SeqCst);
            dest.fill(0x5a);
            Ok(())
        }
    }

    /// A generator that always fails.
    struct Failing;

    impl Random for Failing {
        /// Always fails.
        fn fill(&self, dest: &mut [u8]) -> Result<(), RandomError> {
            Err(RandomError::Failed { length: dest.len(), reason: "the test's generator always fails".into() })
        }
    }

    /// FR-001: the bytes come from the generator the application gave, all of them.
    #[test]
    fn a_draw_comes_from_the_generator_given() {
        let counting = Counting(AtomicUsize::new(0));
        let mut bytes = [0u8; 48];
        counting.fill(&mut bytes).unwrap();
        assert_eq!(counting.0.load(Ordering::SeqCst), 48);
        assert!(bytes.iter().all(|byte| *byte == 0x5a));
    }

    /// FR-002: a failing generator fails the draw, saying how much was asked for.
    #[test]
    fn a_failing_generator_fails_the_draw_and_says_how_much_was_asked() {
        let error = Failing.fill(&mut [0u8; 32]).unwrap_err();
        assert!(error.to_string().contains("32 random bytes"));
    }

    /// FR-001: the shipped generator fills the buffer, differently each time.
    #[cfg(feature = "os-random")]
    #[test]
    fn the_operating_system_generator_fills_the_buffer() {
        let (mut first, mut second) = ([0u8; 32], [0u8; 32]);
        OsRandom.fill(&mut first).unwrap();
        OsRandom.fill(&mut second).unwrap();
        assert_ne!(first, second);
    }
}
