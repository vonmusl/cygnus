//! # How the transport fails (spec 004, FR-024).
//!
//! Every failure is a variant of [`Error`]: what was being done — binding, dialing, accepting, the
//! handshake, admission, a stream, a datagram —, on which connection ([`At`]: the peer and where it
//! speaks from, as far as they are known), the limit or value involved, and the cause. A cause the
//! transport gave is carried as its text, so no type of the transport appears in cygnus's API.

use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use crate::admission::Refused;
use crate::identity::PublicKey;
use crate::tls::Side;

/// Which connection an error is about: the peer, the IP address and port it speaks from, as far as each
/// is known, and the end this side is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct At {
    /// The peer's key: the one dialed, or the one the handshake proved.
    pub peer: Option<PublicKey>,
    /// The IP address and port the other end speaks from.
    pub remote: Option<SocketAddr>,
    /// The end this side is.
    pub side: Side,
}

impl fmt::Display for At {
    /// The connection in words.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let peer = self.peer.map(|id| format!("node {id}")).unwrap_or_else(|| "an unproven peer".to_owned());
        let remote = self.remote.map(|remote| format!(" at {remote}")).unwrap_or_default();
        match self.side {
            Side::Dialing => write!(f, "the connection to {peer}{remote}"),
            Side::Accepting => write!(f, "the connection from {peer}{remote}"),
        }
    }
}

/// Why an admission message is not one: the byte of an admission, the chain's length in two bytes,
/// big-endian, then the chain's bytes (spec 002, the bytes of a link; spec 004, FR-004).
///
/// A later release may add a kind.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Garbled {
    /// The message does not begin with the byte of an admission.
    #[error("it begins with the byte {byte:#04x}, which is not an admission's")]
    Kind {
        /// The byte read.
        byte: u8,
    },
    /// The message announces a chain longer than a chain may be.
    #[error("it announces a chain of {length} bytes, over the limit of {limit}")]
    TooLong {
        /// The length announced.
        length: usize,
        /// The most a chain may be.
        limit: usize,
    },
    /// The message ended before it was whole, or went on after it.
    #[error("it is not one whole admission message")]
    Cut,
    /// Its chain cannot be read (spec 002, FR-011).
    #[error("its chain cannot be read: {why}")]
    Chain {
        /// Why: boxed, for a chain's error names whole keys, and the error of every send stays small.
        why: Box<crate::chain::Error>,
    },
    /// A link of its chain does not verify under the issuer it names (spec 002, FR-010).
    #[error("its link {place} does not verify under the issuer it names")]
    Unsound {
        /// Its place in the chain, the leaf being 0.
        place: usize,
    },
    /// The network it asks for is named by a key cygnus refuses (spec 004, FR-004).
    #[error("the network it asks for is refused: {reason}")]
    Network {
        /// Why.
        reason: &'static str,
    },
}

/// Why this end refused the other, or the other refused this one: what an application counts refusals
/// by. Each refusal of admission closes the connection with its own code (data-model of feature 008).
/// A later release may add a kind of refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refusal {
    /// The admission policy refused the peer, with this code (spec 004, FR-028).
    Policy(u16),
    /// The leaf of the peer's chain carries another key than the one its handshake proved.
    LeafNotProven,
    /// The admission message was not one, or a link of its chain does not verify.
    Garbled,
    /// The admission did not come within the opening deadline.
    Late,
    /// The admission policy no longer admits a connected peer.
    Revoked,
    /// The two ends speak no version of the application protocol in common.
    Protocol,
    /// The dialing end asked for another key than the one that answered.
    WrongPeer,
    /// A member that takes introductions refused a key it was not introduced to, come through a relay
    /// or from outside its network (spec 013, FR-023).
    NotIntroduced,
}

/// The base of the codes the endpoint closes a connection with: above every code an application gives
/// ([`super::Connection::close`] takes a `u32`), so the two never meet.
const OWN: u64 = 1 << 32;

/// Where a policy's codes begin above the base: past the endpoint's own refusals and the ceiling's code.
const POLICY: u64 = 0x1_0000;

impl Refusal {
    /// The code a connection is closed with when admission refuses its peer, or the policy revokes it;
    /// none for a refusal the handshake's alert carries (a version, the peer's key).
    #[must_use]
    pub fn code(self) -> Option<u64> {
        let number = match self {
            Refusal::Policy(code) => POLICY + u64::from(code),
            Refusal::LeafNotProven => 3,
            Refusal::Garbled => 5,
            Refusal::Late => 6,
            Refusal::Revoked => 7,
            Refusal::NotIntroduced => 8,
            Refusal::Protocol | Refusal::WrongPeer => return None,
        };
        Some(OWN + number)
    }

    /// The refusal a connection's close `code` names, when it is one of the endpoint's this release
    /// knows; none for the application's codes and for one a later release adds (FR-053).
    #[must_use]
    pub fn of_code(code: u64) -> Option<Refusal> {
        let number = code.checked_sub(OWN)?;
        if let Some(policy) = number.checked_sub(POLICY).and_then(|policy| u16::try_from(policy).ok()) {
            return Some(Refusal::Policy(policy));
        }
        [Refusal::LeafNotProven, Refusal::Garbled, Refusal::Late, Refusal::Revoked, Refusal::NotIntroduced].into_iter().find(|refusal| refusal.code() == Some(code))
    }
}

/// What a stream was doing when it failed.
///
/// A later release may add a kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Op {
    /// Opening it.
    Open,
    /// Accepting it.
    Accept,
    /// Sending on it.
    Send,
    /// Receiving on it.
    Receive,
    /// Finishing it.
    Finish,
}

impl fmt::Display for Op {
    /// The operation in words.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Op::Open => "opening a stream",
            Op::Accept => "accepting a stream",
            Op::Send => "sending on a stream",
            Op::Receive => "receiving on a stream",
            Op::Finish => "finishing a stream",
        })
    }
}

/// What went wrong in the transport. A later release may add a kind of error.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The options cannot be used.
    #[error("binding the endpoint failed: {0}")]
    Options(#[from] crate::config::Error),
    /// The endpoint could not be bound.
    #[error("binding the endpoint to {address} failed: {reason}")]
    Bind {
        /// The address asked for.
        address: SocketAddr,
        /// Why.
        reason: String,
    },
    /// The application's backend lacks a piece an endpoint needs, or names one twice (spec 004,
    /// FR-037).
    #[error("the cryptographic backend is refused: {0}")]
    Backend(#[from] crate::backend::Refused),
    /// A relay is declared under the Web PKI, and the backend gives no Web PKI check to check it with
    /// (spec 004, FR-040).
    #[error("the relay {url} is declared under the Web PKI, and the cryptographic backend gives no Web PKI check")]
    Unverifiable {
        /// The relay.
        url: crate::relay::RelayUrl,
    },
    /// The endpoint is closed.
    #[error("the endpoint is closed")]
    Closed,
    /// A dial named a key and no locator, and neither the members' table nor the configuration holds
    /// one for it (spec 004, FR-025).
    #[error("dialing {key} failed at once: no locator given for it, none in the members' table or the configuration, and no relay")]
    NoLocator {
        /// The key dialed.
        key: crate::identity::PublicKey,
    },
    /// A relay could not be used: declared, held, or chosen (spec 013, FR-014).
    #[error(transparent)]
    Relay(#[from] crate::relay::Error),
    /// The members' protocol was asked for, and the endpoint does not serve it (spec 007, FR-001).
    #[error("the members' protocol is not served: the configuration leaves it off")]
    Unserved,
    /// The introduction protocol was asked for, and the endpoint does not speak it (spec 013, FR-020).
    #[error("the introduction protocol is not spoken: the configuration leaves it off")]
    Unspoken,
    /// An introduction was asked at a relay the endpoint does not declare (spec 013, FR-024).
    #[error("an introduction at {url} is not asked: the endpoint declares no such relay")]
    NotDeclared {
        /// The relay.
        url: crate::relay::RelayUrl,
    },
    /// The members' table handed to the bind is of another network than the one the endpoint asks to
    /// be admitted to (spec 007, FR-022).
    #[error("binding the endpoint with the members' table of network {table} failed: the endpoint asks to be admitted to network {asked}")]
    OtherNetwork {
        /// The table's network.
        table: PublicKey,
        /// The network the endpoint asks for.
        asked: PublicKey,
    },
    /// The members' table handed to the bind is used by another endpoint, which has not closed (spec
    /// 007, FR-022).
    #[error("binding the endpoint with the members' table of network {network} failed: another endpoint uses it")]
    TableInUse {
        /// The table's network.
        network: PublicKey,
    },
    /// The dial could not start: the transport refused it.
    #[error("dialing {at} failed: {reason}")]
    Dial {
        /// The connection.
        at: At,
        /// Why.
        reason: String,
    },
    /// The endpoint holds as many connections as it may.
    #[error("{at} is refused: the endpoint holds its {limit} connections already")]
    Full {
        /// The connection.
        at: At,
        /// The ceiling.
        limit: usize,
    },
    /// The handshake and admission did not end in time.
    #[error("opening {at} did not end within {limit:?}")]
    Timeout {
        /// The connection.
        at: At,
        /// The deadline.
        limit: Duration,
    },
    /// The handshake failed: with a TLS alert, sent by the peer or by this end, or with none.
    #[error("the handshake of {at} failed{}: {reason}", match (.alert, .by_peer) { (Some(alert), true) => format!(" (the peer sent TLS alert {alert})"), (Some(alert), false) => format!(" (this end sent TLS alert {alert})"), (None, _) => String::new() })]
    Handshake {
        /// The connection.
        at: At,
        /// The TLS alert that ended it, when one did: its number (RFC 8446 §6; QUIC carries it as the
        /// code 0x100 + the alert, RFC 9001 §4.8).
        alert: Option<u8>,
        /// Whether the peer sent the alert.
        by_peer: bool,
        /// The reason.
        reason: String,
    },
    /// The node at the address proved another key than the one dialed (FR-007).
    #[error("{at} is refused: the node there is not node {asked}, the one dialed")]
    WrongPeer {
        /// The connection.
        at: At,
        /// The node dialed.
        asked: PublicKey,
    },
    /// The two ends speak no version in common (FR-005).
    #[error("{at} has no version in common: this end speaks {ours:?}")]
    Versions {
        /// The connection.
        at: At,
        /// This end's versions.
        ours: Vec<u16>,
    },
    /// The admission message of the peer was not one.
    #[error("the admission of {at} failed: {why}")]
    Garbled {
        /// The connection.
        at: At,
        /// Why.
        why: Garbled,
    },
    /// The leaf of the peer's chain carries another key than the one its handshake proved.
    #[error("{at} is refused: its chain's leaf is node {leaf}, not the key its handshake proved")]
    LeafNotProven {
        /// The connection, its peer the key the handshake proved.
        at: At,
        /// The leaf's key.
        leaf: PublicKey,
    },
    /// The admission policy does not admit the proven peer.
    #[error("{at} is refused: {refused}")]
    Barred {
        /// The connection.
        at: At,
        /// Why.
        refused: Refused,
    },
    /// A member that takes introductions refused the peer: it was not introduced to its key, and it
    /// comes through a relay or from outside the member's network (spec 013, FR-023).
    #[error("{at} is refused: its key is not introduced, and it comes through a relay or from outside the network")]
    NotIntroduced {
        /// The connection.
        at: At,
    },
    /// A request of the introduction protocol was refused, by the other end or by this one, or its
    /// answer was not one (spec 013, FR-020 to FR-024).
    #[error("the introduction over {at} is refused: {why}")]
    Introduction {
        /// The connection.
        at: At,
        /// Why.
        why: crate::introduce::Why,
    },
    /// The peer refused this end while the connection opened: it closed it with `code`, whole, which
    /// names `refusal` when it is one this release knows (FR-053).
    #[error("{at} was refused by the peer with code {code}{}", .refusal.map(|refusal| format!(" ({refusal:?})")).unwrap_or_default())]
    RefusedBy {
        /// The connection.
        at: At,
        /// The code the peer closed the connection with, as it was sent.
        code: u64,
        /// The refusal the code names, when this release knows it.
        refusal: Option<Refusal>,
        /// The cause.
        reason: String,
    },
    /// The peer refused a new connection before its handshake, as it does when it holds all the
    /// connections it takes (QUIC's CONNECTION_REFUSED, RFC 9000 §20.1).
    #[error("{at} is not accepted: the peer refused a new connection before its handshake")]
    NotAccepted {
        /// The connection.
        at: At,
    },
    /// The connection was lost while it opened — to silence, a reset, or QUIC's own close —, with no
    /// refusal by the peer.
    #[error("{at} was lost while it opened: {reason}")]
    Lost {
        /// The connection.
        at: At,
        /// The cause.
        reason: String,
    },
    /// A stream failed.
    #[error("{op} of {at} failed: {reason}")]
    Stream {
        /// The connection.
        at: At,
        /// What the stream was doing.
        op: Op,
        /// Why.
        reason: String,
    },
    /// A message is longer than the ceiling.
    #[error("a message of {len} bytes on {at} is over the ceiling of {limit}")]
    TooLong {
        /// The connection.
        at: At,
        /// The message's length.
        len: usize,
        /// The ceiling.
        limit: usize,
    },
    /// A stream ended in the middle of a message.
    #[error("a stream of {at} ended in the middle of a message")]
    Cut {
        /// The connection.
        at: At,
    },
    /// A datagram is larger than the connection carries now.
    #[error("a datagram of {len} bytes on {at} is larger than the {max} bytes the path carries now")]
    DatagramTooLarge {
        /// The connection.
        at: At,
        /// The datagram's length.
        len: usize,
        /// The largest the connection carries now.
        max: usize,
    },
    /// A datagram could not be sent or received.
    #[error("a datagram on {at} failed: {reason}")]
    Datagram {
        /// The connection.
        at: At,
        /// Why.
        reason: String,
    },
}

impl Error {
    /// What refused the connection, when a refusal ended it.
    pub fn refusal(&self) -> Option<Refusal> {
        match self {
            Error::RefusedBy { refusal, .. } => *refusal,
            Error::WrongPeer { .. } => Some(Refusal::WrongPeer),
            Error::Versions { .. } => Some(Refusal::Protocol),
            Error::Garbled { .. } => Some(Refusal::Garbled),
            Error::LeafNotProven { .. } => Some(Refusal::LeafNotProven),
            Error::Barred { refused, .. } => Some(Refusal::Policy(refused.code())),
            Error::Timeout { .. } => Some(Refusal::Late),
            Error::NotIntroduced { .. } => Some(Refusal::NotIntroduced),
            _ => None,
        }
    }

    /// The code the connection was closed with when a refusal closed it: the peer's, whole (FR-053),
    /// or the one this end closed it with for a refusal of its own. None when no code is known to have
    /// been sent — a refusal the handshake's alert carries, or a deadline that may have passed before
    /// the handshake ended.
    #[must_use]
    pub fn close_code(&self) -> Option<u64> {
        match self {
            Error::RefusedBy { code, .. } => Some(*code),
            Error::Garbled { .. } | Error::LeafNotProven { .. } | Error::Barred { .. } | Error::NotIntroduced { .. } => self.refusal().and_then(Refusal::code),
            _ => None,
        }
    }

    /// Whether the peer refused this end, rather than this end the peer.
    pub(crate) fn by_peer(&self) -> bool {
        match self {
            Error::RefusedBy { .. } | Error::NotAccepted { .. } => true,
            Error::Handshake { by_peer, .. } => *by_peer,
            _ => false,
        }
    }
}
