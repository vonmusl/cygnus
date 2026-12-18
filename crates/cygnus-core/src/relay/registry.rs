//! # One key, one connection per relay (spec 013, FR-012).
//!
//! A relay holds one connection per endpoint key: a second endpoint with the same key at the same relay
//! would take the first one's place. The registry holds, for the whole process, which relays each live
//! endpoint's key uses. A relay another endpoint of the same key already uses is refused.
//!
//! Endpoints in other processes are out of its reach.

use alloc::collections::BTreeSet;
use std::sync::{Mutex, PoisonError};

use super::{Error, RelayUrl};
use crate::identity::PublicKey;

/// Every (key, relay) pair a live endpoint holds.
static HELD: Mutex<BTreeSet<(PublicKey, RelayUrl)>> = Mutex::new(BTreeSet::new());

/// The relays one endpoint holds in the registry, given back when it is dropped.
#[derive(Debug)]
pub(crate) struct Registration {
    /// The endpoint's key.
    key: PublicKey,
    /// The relays it holds.
    held: BTreeSet<RelayUrl>,
}

impl Registration {
    /// The relays `urls` held for `key`, or the first one another endpoint of `key` holds.
    pub(crate) fn new(key: PublicKey, urls: &[RelayUrl]) -> Result<Registration, Error> {
        let mut registration = Registration { key, held: BTreeSet::new() };
        for url in urls {
            registration.hold(url)?;
        }
        Ok(registration)
    }

    /// `url` held as well, or refused when another endpoint of the same key holds it.
    pub(crate) fn hold(&mut self, url: &RelayUrl) -> Result<(), Error> {
        if self.held.contains(url) {
            return Ok(());
        }
        let mut held = HELD.lock().unwrap_or_else(PoisonError::into_inner);
        if !held.insert((self.key, url.clone())) {
            return Err(Error::Shared { url: url.clone(), key: self.key });
        }
        self.held.insert(url.clone());
        Ok(())
    }

    /// `url` given back.
    pub(crate) fn release(&mut self, url: &RelayUrl) {
        if self.held.remove(url) {
            HELD.lock().unwrap_or_else(PoisonError::into_inner).remove(&(self.key, url.clone()));
        }
    }
}

impl Drop for Registration {
    /// Every relay given back.
    fn drop(&mut self) {
        let mut held = HELD.lock().unwrap_or_else(PoisonError::into_inner);
        for url in core::mem::take(&mut self.held) {
            held.remove(&(self.key, url));
        }
    }
}
