//! # Opening a connection — proven, then admitted, only then the data (spec 004, FR-004, FR-005,
//! FR-007).
//!
//! **Proven.** The transport's handshake is TLS 1.3 with raw public keys: each end proves its Ed25519
//! key, the dialing end gets exactly the key it dialed or no connection, and the two agree a version of
//! the application protocol in the ALPN — `name/version`, the dialing end's newest first — or fail.
//!
//! **Admitted.** Right after the handshake, before any application data, each end sends its chain and
//! the network it asks to be admitted to on the connection's first stream, which the dialing end opens:
//! one admission message — the byte `0x01`, the network's root key in 32 bytes, the chain's length in
//! two bytes and the chain (`crate::chain`) —, inside the encryption and never in the ALPN. Each end
//! reads the other's, bounded by a chain's ceiling, checks that every link of the chain verifies and
//! that its leaf carries the key the handshake proved, and hands the proven key, the chain, the network,
//! the use, its own side and the path to the **admission policy** the application gave
//! (`crate::admission`), which admits the peer, into a group or none, or refuses it; then it sends its
//! **verdict** — the byte `0x02`, admitted — and ends its half, and waits for the peer's. A refusing end sends no verdict: it closes the
//! connection with the refusal's code. So neither application learns of a connection until both ends
//! have admitted each other.
//!
//! **Asked for, and introduced.** A dial may ask for another network than the endpoint's own, one the
//! policy declares (spec 003 FR-019, spec 004 FR-052): its admission message names that network's root,
//! and a peer that presents any other is refused before the policy reads it. On a member that takes
//! introductions (spec 013, FR-023), a connection that comes through a relay, or from outside the
//! member's network, must be introduced: it is refused before the policy reads it, closed with the code
//! *not introduced*, when it is not, and its introducer is told to the policy when it is.
//!
//! **Then the data**: only now does the dial or the accept give the connection.

use std::sync::{Arc, Mutex, PoisonError};

use iroh::endpoint::{ConnectingError, Connection as Quic, ConnectionError, ReadError, ReadExactError, RecvStream, SendStream, TransportErrorCode, VarInt, WriteError};

use super::introductions::{self, Taking};
use super::{path_of, At, Closer, Error, Garbled, Judged, Op, Peer, Refusal, Side};
use crate::access::NO_RULE;
use crate::admission::{Admission as Policy, Candidate, Hold, OnVerdict, Purpose, Refused};
use crate::chain::{Chain, MAX_CHAIN_BYTES};
use crate::identity::PublicKey;

/// The first byte of an admission message.
const ADMISSION: u8 = 0x01;

/// The verdict an end sends once it has admitted the other.
pub(super) const ADMITTED: u8 = 0x02;


/// The TLS alert a dialing end ends the handshake with when the accepting end proves another key than
/// the one dialed: the transport's verifier calls it an unknown issuer.
const UNKNOWN_CA_ALERT: u8 = 48;

/// The TLS alert that says no application protocol was in common (RFC 7301 §3.2).
const PROTOCOL_ALERT: u8 = 120;


/// The protocol a connection is admitted for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Protocol {
    /// The application's.
    Application,
    /// The members' (spec 007, FR-001).
    Members,
    /// The introduction protocol (spec 013, FR-020).
    Introduce,
}

/// What one end admits a peer by, and what it presents.
#[derive(Clone)]
pub(crate) struct Admission {
    /// The admission policy the application gave (FR-028).
    pub(crate) policy: Arc<dyn Policy>,
    /// The protocol's name.
    pub(crate) alpn: Vec<u8>,
    /// The versions this end speaks, newest first.
    pub(crate) versions: Vec<u16>,
    /// This end's admission message.
    pub(crate) own: Arc<[u8]>,
    /// The protocol it admits peers to.
    pub(crate) protocol: Protocol,
    /// The network a dial asks for, when it is not the endpoint's own (spec 003, FR-019).
    pub(crate) asked: Option<PublicKey>,
    /// The introductions of a member that takes them (spec 013, FR-023).
    pub(super) taking: Option<Arc<Taking>>,
}

impl Admission {
    /// The admission of a dial that asks for the network of root `network`: its message names that
    /// root in place of the endpoint's own, and only a peer that presents it is admitted.
    pub(crate) fn asking(&self, network: PublicKey) -> Admission {
        let mut own = self.own.to_vec();
        if let Some(root) = own.get_mut(1..=NETWORK) {
            root.copy_from_slice(&network.to_bytes());
        }
        Admission { own: own.into(), asked: Some(network), ..self.clone() }
    }
}

/// A connection that has opened: the transport's connection, the peer it proved, the version agreed,
/// and its standing under the admission policy.
pub(super) struct Opened {
    /// The transport's connection.
    pub(super) quic: Quic,
    /// The proven, admitted peer.
    pub(super) peer: Peer,
    /// The version agreed.
    pub(super) version: u16,
    /// What the policy keeps while it follows the connection.
    pub(super) hold: Hold,
    /// What the policy said of it since it opened.
    pub(super) judged: Arc<Judged>,
    /// Who closed it on this end, from its admission on.
    pub(super) closing: Closer,
}

/// The ALPN of `version` of the application protocol `name`: `name/version`.
pub(super) fn alpn(name: &[u8], version: u16) -> Vec<u8> {
    let mut alpn = name.to_vec();
    alpn.push(b'/');
    alpn.extend_from_slice(version.to_string().as_bytes());
    alpn
}

/// The version an ALPN names, when it is `name/version` with a version of `ours`.
pub(super) fn version_of(name: &[u8], alpn: &[u8], ours: &[u16]) -> Option<u16> {
    let rest = alpn.strip_prefix(name)?.strip_prefix(b"/")?;
    let version = std::str::from_utf8(rest).ok()?.parse::<u16>().ok()?;
    ours.contains(&version).then_some(version)
}

/// Whether `alpn`, as a handshake agreed it, names a version `admission`'s protocol speaks.
pub(super) fn speaks(admission: &Admission, alpn: &[u8]) -> bool {
    version_of(&admission.alpn, alpn, &admission.versions).is_some()
}

/// The length of a network's root key in an admission message.
const NETWORK: usize = 32;

/// The length of an admission message's head: its kind, the network's root key, and its chain's length
/// in two bytes.
const HEAD: usize = 1 + NETWORK + 2;

/// The admission message asking for the network of root `network` with `chain`: the byte of an
/// admission, the root's 32 bytes, the chain's length in two bytes, big-endian, and the chain's bytes —
/// a chain is never more than 4 096 bytes, so two bytes hold its length.
pub(crate) fn message(network: &PublicKey, chain: &Chain) -> Vec<u8> {
    let bytes = chain.to_bytes();
    let length = u16::try_from(bytes.len()).unwrap_or(u16::MAX).to_be_bytes();
    let mut message = Vec::with_capacity(HEAD + bytes.len());
    message.push(ADMISSION);
    message.extend_from_slice(&network.to_bytes());
    message.extend_from_slice(&length);
    message.extend_from_slice(&bytes);
    message
}

/// The length of the chain an admission message's head announces, refused when the head is not an
/// admission's or the length is over a chain's bound.
fn announced(head: &[u8]) -> Result<usize, Garbled> {
    let Some((kind, rest)) = head.split_first() else {
        return Err(Garbled::Cut);
    };
    if *kind != ADMISSION {
        return Err(Garbled::Kind { byte: *kind });
    }
    let Some([high, low]) = rest.get(NETWORK..NETWORK + 2) else {
        return Err(Garbled::Cut);
    };
    let length = usize::from(u16::from_be_bytes([*high, *low]));
    if length > MAX_CHAIN_BYTES {
        return Err(Garbled::TooLong { length, limit: MAX_CHAIN_BYTES });
    }
    Ok(length)
}

/// What a peer's admission message presents: the network it asks for, by its root's key, and its chain.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Presented {
    /// The network's root key.
    pub(super) network: PublicKey,
    /// The chain.
    pub(super) chain: Chain,
}

/// What an admission message presents, read whole and bounded: its head, the root's key one cygnus
/// accepts (spec 001, FR-013), then exactly the length it announces, read strictly (spec 002, FR-011).
pub(super) fn presented(bytes: &[u8]) -> Result<Presented, Garbled> {
    let length = announced(bytes)?;
    if bytes.len() != HEAD + length {
        return Err(Garbled::Cut);
    }
    let mut root = [0u8; NETWORK];
    root.copy_from_slice(&bytes[1..=NETWORK]);
    let network = PublicKey::from_bytes(root);
    if let Some(reason) = network.refusal() {
        return Err(Garbled::Network { reason });
    }
    let chain = Chain::from_bytes(&bytes[HEAD..]).map_err(|why| Garbled::Chain { why: Box::new(why) })?;
    Ok(Presented { network, chain })
}

/// The connection an opening holds once its handshake ended, so that an opening given up at its
/// deadline closes it with the code *late*, not the transport's implicit close (FR-013, FR-050).
#[derive(Default)]
pub(super) struct Deadline(Mutex<Option<Quic>>);

impl Deadline {
    /// Holds `quic`, whose handshake ended.
    pub(super) fn hold(&self, quic: &Quic) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(quic.clone());
    }

    /// The deadline passed: the connection held, if any, closed with the code *late*.
    pub(super) fn passed(&self) {
        if let Some(quic) = self.0.lock().unwrap_or_else(PoisonError::into_inner).take() {
            close(&quic, Refusal::Late);
        }
    }
}

/// Closes `quic` with the code of `refusal`.
fn close(quic: &Quic, refusal: Refusal) {
    if let Some(code) = refusal.code() {
        quic.close(VarInt::from_u64(code).unwrap_or(VarInt::MAX), &[]);
    }
}

/// The TLS alert a connection error carries, and whether the peer sent it.
fn alert(error: &ConnectionError) -> (Option<u8>, bool) {
    let crypto = |code: u64| code.checked_sub(0x100).and_then(|alert| u8::try_from(alert).ok());
    match error {
        ConnectionError::TransportError(error) => (crypto(u64::from(error.code)), false),
        ConnectionError::ConnectionClosed(close) => (crypto(u64::from(close.error_code)), true),
        _ => (None, false),
    }
}

/// The error of a connection of `at` that `error` ended while it opened: the peer's refusal when the
/// peer closed it with a code — the code whole (FR-053) —, the peer's refusal of a new connection, and
/// otherwise a loss, never called a refusal.
fn lost(at: &At, error: ConnectionError) -> Error {
    let reason = error.to_string();
    match error {
        ConnectionError::ApplicationClosed(close) => {
            let code = close.error_code.into_inner();
            Error::RefusedBy { at: *at, code, refusal: Refusal::of_code(code), reason }
        }
        ConnectionError::ConnectionClosed(close) if close.error_code == TransportErrorCode::CONNECTION_REFUSED => Error::NotAccepted { at: *at },
        _ => Error::Lost { at: *at, reason },
    }
}

/// The error of the handshake of `at` the transport ended with `error`: the dialed key not proven, no
/// version in common, a TLS alert with its number, or what [`lost`] says.
pub(super) fn handshake_failed(at: &At, error: ConnectingError, ours: &[u16]) -> Error {
    let ConnectingError::ConnectionError { source, .. } = &error else {
        return Error::Handshake { at: *at, alert: None, by_peer: false, reason: error.to_string() };
    };
    match (alert(source), at.side, at.peer) {
        ((Some(PROTOCOL_ALERT), _), _, _) => Error::Versions { at: *at, ours: ours.to_vec() },
        ((Some(UNKNOWN_CA_ALERT), false), Side::Dialing, Some(asked)) => Error::WrongPeer { at: *at, asked },
        ((Some(alert), by_peer), _, _) => Error::Handshake { at: *at, alert: Some(alert), by_peer, reason: source.to_string() },
        ((None, _), _, _) => lost(at, source.clone()),
    }
}


/// The error of a read of the admission stream at `at` that came short: the stream ended, the
/// connection ended ([`lost`]), or the stream failed — reset by the peer, say.
fn short(at: &At, quic: &Quic, error: ReadExactError) -> Error {
    match error {
        ReadExactError::ReadError(ReadError::ConnectionLost(error)) => lost(at, error),
        ReadExactError::FinishedEarly(_) => {
            close(quic, Refusal::Garbled);
            Error::Garbled { at: *at, why: Garbled::Cut }
        }
        other => Error::Stream { at: *at, op: Op::Receive, reason: other.to_string() },
    }
}

/// The error of a write of the admission stream at `at`: the connection ended ([`lost`]), or the
/// stream failed — stopped by the peer, say.
fn written(at: &At, error: WriteError) -> Error {
    match error {
        WriteError::ConnectionLost(error) => lost(at, error),
        other => Error::Stream { at: *at, op: Op::Send, reason: other.to_string() },
    }
}

/// The admission messages exchanged on the first stream: this end's sent, the peer's read whole — its
/// head, then as many bytes as it announces, never more than a chain's bound.
async fn exchange(at: &At, admission: &Admission, quic: &Quic) -> Result<(SendStream, RecvStream, Vec<u8>), Error> {
    let streams = match at.side {
        Side::Dialing => quic.open_bi().await,
        Side::Accepting => quic.accept_bi().await,
    };
    let (mut send, mut recv) = streams.map_err(|error| lost(at, error))?;
    send.write_all(&admission.own).await.map_err(|error| written(at, error))?;
    let mut bytes = vec![0u8; HEAD];
    recv.read_exact(&mut bytes).await.map_err(|error| short(at, quic, error))?;
    let Ok(length) = announced(&bytes) else {
        return Ok((send, recv, bytes));
    };
    bytes.resize(HEAD + length, 0);
    recv.read_exact(&mut bytes[HEAD..]).await.map_err(|error| short(at, quic, error))?;
    Ok((send, recv, bytes))
}

/// This end's verdict sent, then the peer's read: the byte of an admission and the end of its half; the
/// peer's refusal when it closed the connection instead.
async fn verdicts(at: &At, quic: &Quic, send: &mut SendStream, recv: &mut RecvStream) -> Result<(), Error> {
    send.write_all(&[ADMITTED]).await.map_err(|error| written(at, error))?;
    let _ = send.finish();
    let mut verdict = [0u8; 1];
    recv.read_exact(&mut verdict).await.map_err(|error| short(at, quic, error))?;
    if verdict[0] != ADMITTED {
        close(quic, Refusal::Garbled);
        return Err(Error::Garbled { at: *at, why: Garbled::Kind { byte: verdict[0] } });
    }
    Ok(())
}

/// The place of the first link of `chain` that does not verify under the issuer it names, when one does
/// not (spec 002, FR-010).
fn unsound(chain: &Chain) -> Option<usize> {
    match chain.check() {
        Ok(()) => None,
        Err(crate::chain::Error::Signature { place, .. }) => Some(place),
        Err(_) => Some(0),
    }
}

/// The refusal of a peer that presents `network` to a dial that asks for `asked`, the connection
/// closed with the policy's code of *no rule*, as a policy refuses a network not its own.
fn other_network(at: &At, quic: &Quic, network: &PublicKey, asked: &PublicKey) -> Error {
    close(quic, Refusal::Policy(NO_RULE));
    Error::Barred { at: *at, refused: Refused::new(NO_RULE, format!("the peer presents network {network}, not network {asked}, the one the dial asks for")) }
}

/// The peer that `presented` its chain and network, on `quic` whose handshake proved `proven` and agreed
/// `version`, admitted (FR-004): every link of its chain verified, its leaf, when it has one, the proven
/// key, the network the dial asks for when it names one, its introduction on a member that takes them
/// (spec 013, FR-023), and `admission`'s policy admitting it as a candidate for what the connection is
/// for, from this end's side, on the path the connection takes, with its introducer — the policy then
/// following it, every later verdict going to `on`; with the number of the introduction it came under,
/// when it did. A refused peer has its connection closed with the refusal's code.
fn admitted(at: &At, admission: &Admission, quic: &Quic, presented: Presented, proven: PublicKey, version: u16, on: OnVerdict) -> Result<(Peer, Hold, Option<u64>), Error> {
    let Presented { network, chain } = presented;
    if let Some(place) = unsound(&chain) {
        close(quic, Refusal::Garbled);
        return Err(Error::Garbled { at: *at, why: Garbled::Unsound { place } });
    }
    if let Some(leaf) = chain.leaf()
        && leaf != proven
    {
        close(quic, Refusal::LeafNotProven);
        return Err(Error::LeafNotProven { at: *at, leaf });
    }
    if let Some(asked) = &admission.asked
        && network != *asked
    {
        return Err(other_network(at, quic, &network, asked));
    }
    let path = path_of(quic);
    let introduced = match &admission.taking {
        Some(taking) => introductions::introduced(at, taking, quic, &path, &chain, &proven)?,
        None => None,
    };
    let purpose = match admission.protocol {
        Protocol::Application => Purpose::Application { version },
        Protocol::Members => Purpose::Members,
        Protocol::Introduce => Purpose::Introduce,
    };
    let candidate = Candidate::new(proven, chain, network, purpose, at.side, path).introduced_by(introduced.map(|(_, introducer)| introducer));
    let (group, hold) = admission.policy.admit(&candidate, on).map_err(|refused| {
        close(quic, Refusal::Policy(refused.code()));
        Error::Barred { at: *at, refused }
    })?;
    Ok((Peer::new(proven, candidate.chain().clone(), network, group), hold, introduced.map(|(id, _)| id)))
}

/// The peer that `presented` its chain and network on `quic`, admitted ([`admitted`]) and followed by
/// the policy from now on, with what the policy says of it since; counted with the introduction it came
/// under, if any, with who closes it on this end (`closing`), or refused when that introduction no
/// longer holds.
fn watched(at: &At, admission: &Admission, quic: &Quic, closing: &Closer, presented: Presented, proven: PublicKey, version: u16) -> Result<(Peer, Hold, Arc<Judged>), Error> {
    let slot: Arc<Mutex<Option<Arc<Judged>>>> = Arc::new(Mutex::new(None));
    let heard = Arc::clone(&slot);
    // A verdict cannot be lost before the judged state is in place: a verdict that comes while admission
    // is still under way waits for the lock held here until the state is put in.
    let on: OnVerdict = Box::new(move |verdict| {
        if let Some(judged) = heard.lock().unwrap_or_else(PoisonError::into_inner).as_ref() {
            judged.hear(verdict);
        }
    });
    let mut placed = slot.lock().unwrap_or_else(PoisonError::into_inner);
    let (peer, hold, introduction) = admitted(at, admission, quic, presented, proven, version, on)?;
    if let (Some(taking), Some(id)) = (&admission.taking, introduction)
        && !taking.came(id, quic, closing)
    {
        close(quic, Refusal::NotIntroduced);
        return Err(Error::NotIntroduced { at: *at });
    }
    let judged = Arc::new(Judged::new(peer.group().cloned(), quic.clone()));
    *placed = Some(Arc::clone(&judged));
    Ok((peer, hold, judged))
}

/// Opens the connection `quic`, whose handshake has ended: the version its ALPN names, the admission
/// messages exchanged, the peer admitted and followed by the policy.
pub(super) async fn open(at: &mut At, admission: &Admission, quic: Quic) -> Result<Opened, Error> {
    let proven = PublicKey::from_bytes(*quic.remote_id().as_bytes());
    at.peer = Some(proven);
    let Some(version) = version_of(&admission.alpn, quic.alpn(), &admission.versions) else {
        quic.close(VarInt::from_u32(0), &[]);
        return Err(Error::Versions { at: *at, ours: admission.versions.clone() });
    };
    let (mut send, mut recv, bytes) = exchange(at, admission, &quic).await?;
    let presented = presented(&bytes).map_err(|why| {
        close(&quic, Refusal::Garbled);
        Error::Garbled { at: *at, why }
    })?;
    let closing = Closer::default();
    let (peer, hold, judged) = watched(at, admission, &quic, &closing, presented, proven, version)?;
    verdicts(at, &quic, &mut send, &mut recv).await?;
    Ok(Opened { quic, peer, version, hold, judged, closing })
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use iroh::endpoint::{ApplicationClose, ConnectionError, VarInt};

    use super::{alpn, lost, message, presented, version_of, At, Error, Garbled, Presented, Refusal, Side, ADMISSION, HEAD};
    use crate::chain::tests::{chain, key};
    use crate::chain::{Chain, MAX_CHAIN_BYTES};
    use crate::identity::PublicKey;

    /// An admission message's bytes: the kind `kind`, the root `root`, then `rest`.
    fn bytes(kind: u8, root: &PublicKey, rest: &[u8]) -> Vec<u8> {
        let mut bytes = vec![kind];
        bytes.extend_from_slice(&root.to_bytes());
        bytes.extend_from_slice(rest);
        bytes
    }

    /// An ALPN names its version, and only one this end speaks counts.
    #[test]
    fn versions_from_the_alpn() {
        assert_eq!(alpn(b"cygnus", 12), b"cygnus/12".to_vec());
        assert_eq!(version_of(b"cygnus", b"cygnus/2", &[2, 1]), Some(2));
        assert_eq!(version_of(b"cygnus", b"cygnus/3", &[2, 1]), None);
        assert_eq!(version_of(b"cygnus", b"other/2", &[2, 1]), None);
        assert_eq!(version_of(b"cygnus", b"cygnus2", &[2, 1]), None);
    }

    /// FR-053: a connection that ends while it opens is the peer's refusal only when the peer closed it
    /// with a code — kept whole, whatever its range, with the refusal it names when this release knows
    /// it —, and a loss otherwise, never called a refusal.
    #[test]
    fn an_opening_ended_is_refused_only_by_a_code() {
        let at = At { peer: None, remote: None, side: Side::Dialing };
        let closed = |code: u64| ConnectionError::ApplicationClosed(ApplicationClose { error_code: VarInt::from_u64(code).unwrap(), reason: Bytes::new() });
        let own = 1 << 32;
        let codes = [(0, None), (77, None), (own + 7, Some(Refusal::Revoked)), (own + 8, Some(Refusal::NotIntroduced)), (own + 0x1_0000 + 42, Some(Refusal::Policy(42))), (own + 0x99, None), ((1 << 62) - 1, None)];
        for (code, refusal) in codes {
            let error = lost(&at, closed(code));
            assert!(matches!(error, Error::RefusedBy { code: got, refusal: named, .. } if got == code && named == refusal), "{code}: {error:?}");
            assert_eq!((error.close_code(), error.refusal()), (Some(code), refusal));
        }
        for error in [ConnectionError::TimedOut, ConnectionError::Reset, ConnectionError::LocallyClosed, ConnectionError::VersionMismatch] {
            let error = lost(&at, error);
            assert!(matches!(error, Error::Lost { .. }), "{error:?}");
            assert_eq!((error.close_code(), error.refusal()), (None, None));
        }
    }

    /// A message that is not one admission is refused, saying why.
    #[test]
    fn garbled_admissions() {
        let root = key("root");
        assert_eq!(presented(&[]).err(), Some(Garbled::Cut));
        assert_eq!(presented(&[ADMISSION, 0]).err(), Some(Garbled::Cut));
        assert_eq!(presented(&bytes(0x02, &root, &[0, 1, 0x80])).err(), Some(Garbled::Kind { byte: 0x02 }));
        assert_eq!(presented(&bytes(ADMISSION, &root, &[0, 1, 0x80])), Ok(Presented { network: root, chain: Chain::empty() }));
        assert_eq!(presented(&bytes(ADMISSION, &root, &[0x10, 0x01])).err(), Some(Garbled::TooLong { length: MAX_CHAIN_BYTES + 1, limit: MAX_CHAIN_BYTES }));
        assert_eq!(presented(&bytes(ADMISSION, &root, &[0, 2, 0x80])).err(), Some(Garbled::Cut));
        assert_eq!(presented(&bytes(ADMISSION, &root, &[0, 1, 0x80, 0])).err(), Some(Garbled::Cut));
        assert!(matches!(presented(&bytes(ADMISSION, &root, &[0, 1, 0x81])), Err(Garbled::Chain { .. })));
        let nobody = PublicKey::from_bytes([0; 32]);
        assert!(matches!(presented(&bytes(ADMISSION, &nobody, &[0, 1, 0x80])), Err(Garbled::Network { .. })));
    }

    /// The admission message names the network and carries the chain, both read back (spec 004,
    /// FR-004).
    #[test]
    fn an_admission_carries_its_network_and_chain() {
        let (root, node) = (key("root"), chain("node-a"));
        assert_eq!(presented(&message(&root, &node)), Ok(Presented { network: root, chain: node }));
        let empty = message(&root, &Chain::empty());
        assert_eq!((empty.len(), empty[0], &empty[1..33], &empty[33..]), (HEAD + 1, ADMISSION, &root.to_bytes()[..], &[0, 1, 0x80][..]));
    }
}
