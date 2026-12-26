//! # How a relay's certificate is checked (spec 013, FR-001, FR-011; spec 004, FR-034).
//!
//! The transport's servers — relays and their address discovery — speak TLS with X.509 certificates,
//! and iroh asks one rustls verifier for all of them. cygnus's verifier asks the relays the node knows
//! ([`Pins`]) what a certificate from a host must be:
//! - **one of the keys pinned there**: the certificate's public key is exactly that Ed25519 key, and the
//!   handshake's signature verifies under it. Nothing else the certificate says is read — its names, its
//!   issuer, its dates —, since cygnus reads no clock and a key is the name (constitution, Principle
//!   III). The operator's certificate is self-signed, and any tool may make it.
//! - **or valid under the Web PKI**, when a relay there is declared so: the transport's Web PKI
//!   verifier decides, as for any stock relay, its roots embedded in the transport and its signatures
//!   checked by the backend's own algorithms (spec 004, FR-040). A backend that gives none checks no
//!   relay so: such a relay is refused.
//!
//! A certificate from a host no relay is known at is refused: a node goes through no relay it was not
//! told of, whatever a peer's address names (FR-001).

use std::fmt;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::{CertificateError, DigitallySignedStruct, Error, SignatureScheme};

use crate::identity::PublicKey;
use crate::relay::known::Pinned;
use crate::relay::Host;

/// The DER of an Ed25519 key's SubjectPublicKeyInfo before the key's 32 bytes (RFC 8410 §4): a
/// sequence of the algorithm `1.3.101.112` and a bit string of 33 bytes, the first of them 0.
const ED25519_SPKI: [u8; 12] = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];

/// What the relays a node knows say a host's certificate must be, and who is told of a refusal.
pub(crate) trait Pins: Send + Sync {
    /// The keys pinned at `host`, and whether a relay there is checked under the Web PKI.
    fn pinned(&self, host: &Host) -> Pinned;

    /// The certificate of the relay at `host` was refused, for `why` (FR-014).
    fn refused(&self, host: &Host, why: &'static str);
}

/// The host a TLS server name is: a DNS name in lowercase without its final dot, or an IP address.
fn host_of(name: &ServerName<'_>) -> Option<Host> {
    match name {
        ServerName::DnsName(name) => {
            let name = name.as_ref();
            Some(Host::Name(name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase()))
        }
        ServerName::IpAddress(ip) => Some(Host::Ip(std::net::IpAddr::from(*ip))),
        _ => None,
    }
}

/// Whether `der`, a SubjectPublicKeyInfo, is exactly the Ed25519 key `key`.
fn is_key(der: &[u8], key: &PublicKey) -> bool {
    der.len() == ED25519_SPKI.len() + 32 && der[..ED25519_SPKI.len()] == ED25519_SPKI && der[ED25519_SPKI.len()..] == key.to_bytes()
}

/// cygnus's verifier of the transport's servers.
pub(crate) struct Relays {
    /// What the relays a node knows say.
    pins: Arc<dyn Pins>,
    /// The transport's Web PKI verifier, for the relays declared under it; none when the backend gives
    /// no Web PKI check.
    web_pki: Option<Arc<dyn ServerCertVerifier>>,
    /// What verifies a handshake's signature: the identity's Ed25519, and the backend's algorithms for
    /// every other scheme.
    signatures: WebPkiSupportedAlgorithms,
}

impl fmt::Debug for Relays {
    /// Its name alone.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Relays").finish_non_exhaustive()
    }
}

/// The verifier of the transport's servers over `pins`, delegating the Web PKI to `web_pki` when
/// there is one, and verifying handshake signatures with `signatures`.
pub(crate) fn verifier(pins: Arc<dyn Pins>, web_pki: Option<Arc<dyn ServerCertVerifier>>, signatures: WebPkiSupportedAlgorithms) -> Arc<dyn ServerCertVerifier> {
    Arc::new(Relays { pins, web_pki, signatures })
}

impl ServerCertVerifier for Relays {
    /// The certificate passes when its key is one pinned for the host, or when the Web PKI verifier
    /// passes it for a host where a relay is declared under the Web PKI; it is refused otherwise, and
    /// the refusal told, with why.
    fn verify_server_cert(&self, end_entity: &CertificateDer<'_>, intermediates: &[CertificateDer<'_>], server_name: &ServerName<'_>, ocsp: &[u8], now: UnixTime) -> Result<ServerCertVerified, Error> {
        let Some(host) = host_of(server_name) else {
            return Err(Error::InvalidCertificate(CertificateError::NotValidForName));
        };
        let pinned = self.pins.pinned(&host);
        if !pinned.keys.is_empty() {
            let parsed = ParsedCertificate::try_from(end_entity);
            if parsed.as_ref().is_ok_and(|parsed| pinned.keys.iter().any(|key| is_key(parsed.subject_public_key_info().as_ref(), key))) {
                return Ok(ServerCertVerified::assertion());
            }
        }
        let refused = |why| {
            self.pins.refused(&host, why);
            Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
        };
        if pinned.web_pki {
            let Some(web_pki) = &self.web_pki else {
                return Err(refused(if pinned.keys.is_empty() { "the backend gives no Web PKI check" } else { "its key is none of those declared there, and the backend gives no Web PKI check" }));
            };
            return web_pki.verify_server_cert(end_entity, intermediates, server_name, ocsp, now).inspect_err(|_| {
                self.pins.refused(&host, if pinned.keys.is_empty() { "it is not valid under the Web PKI" } else { "its key is none of those declared there, and it is not valid under the Web PKI" });
            });
        }
        if pinned.keys.is_empty() {
            return Err(refused("no relay is declared or announced there"));
        }
        Err(refused("its key is none of those declared there"))
    }

    /// A TLS 1.2 signature, under the certificate's own key.
    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, cert, dss, &self.signatures)
    }

    /// A TLS 1.3 signature, under the certificate's own key — the pinned key, once the certificate
    /// passed.
    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &self.signatures)
    }

    /// Every scheme verified: Ed25519 first, then the backend's.
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.signatures.supported_schemes()
    }
}
