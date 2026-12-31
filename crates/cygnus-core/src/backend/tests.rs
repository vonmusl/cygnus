//! The check every backend passes before an endpoint is built (spec 004, FR-037): a complete backend
//! passes, and each lack is refused, named.

use std::sync::LazyLock;

use super::*;
use crate::random::RandomError;

/// A key exchange that only names its group: the check never runs one.
#[derive(Debug)]
struct Named(u16);

impl KeyExchange for Named {
    /// Its number.
    fn group(&self) -> u16 {
        self.0
    }

    /// Never started by the check.
    fn start(&self, _: &dyn Random) -> Result<Box<dyn PendingExchange>, CryptoError> {
        Err(CryptoError::new("the check's key exchange never starts"))
    }
}

/// A key schedule that only names its hash.
#[derive(Debug)]
struct Schedule(Hash);

/// The two schedules the check's suites name.
static SHA256: Schedule = Schedule(Hash::Sha256);
static SHA384: Schedule = Schedule(Hash::Sha384);

impl KeySchedule for Schedule {
    /// Its hash.
    fn hash(&self) -> Hash {
        self.0
    }

    /// Never run by the check.
    fn start(&self) -> Box<dyn HashState> {
        unreachable!("the check runs no hash")
    }

    /// Never run by the check.
    fn hmac(&self, _: &[u8], _: &[&[u8]], _: &mut [u8]) {
        unreachable!("the check runs no HMAC")
    }

    /// Never run by the check.
    fn extract(&self, _: &[u8], _: &[u8], _: &mut [u8]) {
        unreachable!("the check runs no HKDF")
    }

    /// Never run by the check.
    fn expand(&self, _: &[u8], _: &[&[u8]], _: &mut [u8]) {
        unreachable!("the check runs no HKDF")
    }
}

/// A suite that only names its number, its key length and its hash.
#[derive(Debug)]
struct Suite(u16, usize, &'static Schedule);

impl CipherSuite for Suite {
    /// Its number.
    fn suite(&self) -> u16 {
        self.0
    }

    /// Its key length.
    fn key_len(&self) -> usize {
        self.1
    }

    /// Its schedule.
    fn key_schedule(&self) -> &'static dyn KeySchedule {
        self.2
    }

    /// Never keyed by the check.
    fn aead(&self, _: &[u8]) -> Result<Box<dyn Aead>, CryptoError> {
        Err(CryptoError::new("the check's suite seals nothing"))
    }

    /// Never keyed by the check.
    fn header_protection(&self, _: &[u8]) -> Result<Box<dyn HeaderProtection>, CryptoError> {
        Err(CryptoError::new("the check's suite masks nothing"))
    }
}

/// A backend of the lists given, drawing nothing.
#[derive(Debug)]
struct Lists {
    /// Its key exchanges.
    exchanges: Vec<&'static dyn KeyExchange>,
    /// Its suites.
    suites: Vec<&'static dyn CipherSuite>,
}

impl Random for Lists {
    /// Never drawn from by the check.
    fn fill(&self, dest: &mut [u8]) -> Result<(), RandomError> {
        Err(RandomError::Failed { length: dest.len(), reason: "the check draws nothing".into() })
    }
}

impl Backend for Lists {
    /// Its key exchanges.
    fn key_exchanges(&self) -> &[&'static dyn KeyExchange] {
        &self.exchanges
    }

    /// Its suites.
    fn cipher_suites(&self) -> &[&'static dyn CipherSuite] {
        &self.suites
    }
}

/// `value`, for the life of the test process.
fn kept<T>(value: T) -> &'static T {
    Box::leak(Box::new(value))
}

/// The suites RFC 8446 names, as a backend should give them.
static STANDARD_SUITES: LazyLock<[&'static dyn CipherSuite; 3]> =
    LazyLock::new(|| [kept(Suite(0x1303, 32, &SHA256)), kept(Suite(0x1302, 32, &SHA384)), kept(Suite(0x1301, 16, &SHA256))]);

/// A backend of `exchanges` group numbers and `suites`.
fn backend(exchanges: &[u16], suites: Vec<&'static dyn CipherSuite>) -> Lists {
    Lists { exchanges: exchanges.iter().map(|group| kept(Named(*group)) as &'static dyn KeyExchange).collect(), suites }
}

/// A complete backend passes.
#[test]
fn a_complete_backend_passes() {
    assert_eq!(check(&backend(&[0x11ec, 0x001d], STANDARD_SUITES.to_vec())), Ok(()));
}

/// Each lack is refused, named.
#[test]
fn each_lack_is_refused_and_named() {
    let cases: [(Lists, Refused); 4] = [
        (backend(&[], STANDARD_SUITES.to_vec()), Refused::NoKeyExchange),
        (backend(&[0x001d], vec![]), Refused::NoCipherSuite),
        (backend(&[0x001d], STANDARD_SUITES[..2].to_vec()), Refused::NoInitial),
        (backend(&[0x001d, 0x11ec, 0x001d], STANDARD_SUITES.to_vec()), Refused::Twice { what: "key exchanges", number: 0x001d }),
    ];
    for (backend, refused) in cases {
        assert_eq!(check(&backend), Err(refused));
    }
    let twice = [STANDARD_SUITES.to_vec(), vec![STANDARD_SUITES[0]]].concat();
    assert_eq!(check(&backend(&[0x001d], twice)), Err(Refused::Twice { what: "cipher suites", number: 0x1303 }));
    assert!(check(&backend(&[0x001d], STANDARD_SUITES.to_vec())).is_ok());
}

/// More than the bound of either list is refused, saying how many.
#[test]
fn a_list_past_its_bound_is_refused() {
    let many: Vec<u16> = (0..=MAX_KEY_EXCHANGES as u16).collect();
    let refused = check(&backend(&many, STANDARD_SUITES.to_vec())).unwrap_err();
    assert_eq!(refused, Refused::TooMany { what: "key exchanges", count: 17, limit: 16 });
    assert!(refused.to_string().contains("17 key exchanges"));
}

/// A suite the protocol cannot carry is refused: a standard suite of the wrong hash or key length,
/// CCM_8, a key of no bytes or of more than 32.
#[test]
fn a_suite_the_protocol_cannot_carry_is_refused() {
    let wrong: [(&'static dyn CipherSuite, &str); 5] = [
        (kept(Suite(0x1301, 16, &SHA384)), "hash"),
        (kept(Suite(0x1302, 16, &SHA384)), "hash or its key length"),
        (kept(Suite(0x1305, 16, &SHA256)), "8 bytes"),
        (kept(Suite(0xff01, 0, &SHA256)), "1 to 32 bytes"),
        (kept(Suite(0xff02, 33, &SHA256)), "1 to 32 bytes"),
    ];
    for (suite, why) in wrong {
        let suites = if suite.suite() == INITIAL_SUITE { vec![suite] } else { vec![suite, STANDARD_SUITES[2]] };
        let refused = check(&backend(&[0x001d], suites)).unwrap_err();
        assert!(matches!(refused, Refused::Suite { number, .. } if number == suite.suite()), "{refused}");
        assert!(refused.to_string().contains(why), "{refused}");
    }
    let private = kept(Suite(0xff03, 24, &SHA384));
    assert_eq!(check(&backend(&[0x001d], vec![private, STANDARD_SUITES[2]])), Ok(()));
}
