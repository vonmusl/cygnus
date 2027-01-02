//! # Where every random byte comes from (spec 001, FR-001, FR-002).
//!
//! cygnus draws no random byte on its own, and ships no generator. The application's cryptographic
//! backend is a [`Random`] — the generator it trusts — and every module draws from it alone: the TLS
//! handshake's randoms (spec 004, FR-018), and every secret of a key exchange, the endpoint handing the
//! backend's generator to each exchange it starts and each share it answers (FR-032).
//!
//! The transport's own values — QUIC's connection IDs, reset and token keys, and the seeds of its
//! random-number library's generators — go through `getrandom`, whose custom backend a program sets
//! when it is built (`--cfg getrandom_backend="custom"`) to send them to a function it defines: over
//! the same generator, every one of them is the application's too (FR-046; `cygnus-rustcrypto`'s page
//! shows the function). What stays the operating system's is written in spec 004, AD-06.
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
///
/// A later release may add a kind.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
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
}
