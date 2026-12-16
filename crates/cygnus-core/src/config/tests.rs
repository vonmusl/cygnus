//! The tests of the configuration: the defaults, validation, and the TOML form (spec 005).

use std::sync::Arc;
use std::time::Duration;

use super::*;
use crate::chain::tests::{key, text};
use crate::tls::KeyExchange;

/// The chain of the throwaway node `name` as a TOML array of its links' texts.
fn chain_array(name: &str) -> String {
    let links: Vec<String> = text(&format!("{name}.chain")).lines().map(|line| format!("\"{}\"", line.trim())).collect();
    format!("[{}]", links.join(", "))
}

/// A TOML configuration with `endpoint` as its `[endpoint]` section and `extra` appended.
fn toml_with(endpoint: &str, extra: &str) -> String {
    format!(
        "{endpoint}\n[identity]\nkey = '''\n{}'''\nchain = {}\n\n[[whitelist]]\nname = 0\ndepth = 2\nauthority = \"{}\"\n{extra}",
        text("node-a.key.pem"),
        chain_array("node-a"),
        key("root")
    )
}

/// FR-003: every option has its recommended default.
#[test]
fn the_defaults_are_the_recommended_ones() {
    let options = Options::default();
    assert_eq!(options.listen.port(), 7523);
    assert!(options.listen.ip().is_unspecified());
    assert_eq!(options.alpn, b"cygnus");
    assert_eq!(options.versions, vec![1]);
    assert_eq!(options.peers, Profile { key_exchanges: vec![KeyExchange::X25519MlKem768, KeyExchange::X25519], cipher_suites: vec![CipherSuite::ChaCha20Poly1305, CipherSuite::Aes256Gcm] });
    assert_eq!(options.servers.key_exchanges, vec![KeyExchange::X25519MlKem768, KeyExchange::X25519, KeyExchange::Secp256r1, KeyExchange::Secp384r1]);
    assert_eq!(options.servers.cipher_suites, vec![CipherSuite::ChaCha20Poly1305, CipherSuite::Aes256Gcm]);
    assert_eq!(options.group, 0xFE31);
    assert_eq!(options.message, 4 * 1024 * 1024);
    assert_eq!((options.connections, options.streams), (64, 16));
    assert_eq!((options.opening, options.idle), (Duration::from_secs(10), Duration::from_secs(30)));
    assert_eq!(options.table, Table { enabled: true, bootstrap: Vec::new() });
    assert!(options.port_mapping);
    assert_eq!(options.prefix, Prefix::DEFAULT);
    assert_eq!(options.lookup, Lookup { enabled: true, peers: Vec::new(), links: 32, deadline: Duration::from_secs(5) });
    assert!(options.validate().is_ok());
}

/// FR-002, FR-006: an option out of its bounds is refused, naming its path.
#[test]
fn options_out_of_bounds_are_refused_with_their_path() {
    let cases: [(Options, &str); 6] = [
        (Options { versions: Vec::new(), ..Options::default() }, "endpoint.versions"),
        (Options { versions: vec![1, 1], ..Options::default() }, "endpoint.versions"),
        (Options { streams: 0, ..Options::default() }, "endpoint.limits.streams"),
        (Options { connections: 0, ..Options::default() }, "endpoint.limits.connections"),
        (Options { idle: Duration::from_secs(5), ..Options::default() }, "endpoint.timing.idle"),
        (Options { table: Table { enabled: true, bootstrap: vec!["no-port".to_string()] }, ..Options::default() }, "endpoint.table.bootstrap"),
    ];
    for (options, expected) in cases {
        match options.validate() {
            Err(Error::Invalid { path, .. }) => assert_eq!(path, expected),
            other => panic!("{expected}: {other:?}"),
        }
    }
}

/// FR-002 (spec 007): the lookup's options out of their bounds, and an application protocol that is
/// the lookup's own, are refused, naming their path.
#[test]
fn lookup_options_out_of_bounds_are_refused() {
    let peer = |name: &str| LookupPeer { key: key(name), locators: Vec::new() };
    let lookup = |links, deadline, peers| Options { lookup: Lookup { enabled: true, peers, links, deadline }, ..Options::default() };
    let five = Duration::from_secs(5);
    let cases: [(Options, &str); 6] = [
        (lookup(0, five, Vec::new()), "endpoint.lookup.links"),
        (lookup(32, Duration::from_millis(50), Vec::new()), "endpoint.lookup.deadline"),
        (lookup(32, Duration::from_secs(11), Vec::new()), "endpoint.lookup.deadline"),
        (lookup(1, five, vec![peer("node-a"), peer("node-b")]), "endpoint.lookup.peers"),
        (lookup(32, five, vec![peer("node-a"), peer("node-a")]), "endpoint.lookup.peers"),
        (Options { alpn: b"cygnus-lookup".to_vec(), ..Options::default() }, "endpoint.alpn"),
    ];
    for (options, expected) in cases {
        match options.validate() {
            Err(Error::Invalid { path, .. }) => assert_eq!(path, expected),
            other => panic!("{expected}: {other:?}"),
        }
    }
}

/// FR-004, SC-001: a TOML text with every option parses to the same configuration as one built in code.
#[cfg(feature = "toml")]
#[test]
fn the_toml_form_gives_the_same_configuration() {
    let endpoint = "[endpoint]\nlisten = \"127.0.0.1:4000\"\nalpn = \"mine\"\nversions = [2, 1]\ngroup = 0xFE42\nport-mapping = false\nprefix = 0x02\n\n[endpoint.crypto]\nkey-exchanges = [\"sntrup761-x25519\", \"mlkem1024\"]\ncipher-suites = [\"aes-256-gcm\"]\n\n[endpoint.crypto.servers]\nkey-exchanges = [\"x25519\"]\ncipher-suites = [\"aes-128-gcm\", \"chacha20-poly1305\"]\n\n[endpoint.table]\nenabled = false\nbootstrap = [\"127.0.0.1:6881\"]\n\n[endpoint.limits]\nmessage = 1024\nconnections = 8\nstreams = 4\ndatagrams = 4096\n\n[endpoint.windows]\nconnection = 65536\nstream = 8192\n\n[endpoint.timing]\nopening = \"5s\"\nidle = \"20s\"\n\n[endpoint.lookup]\nenabled = false\nlinks = 4\ndeadline = \"2s\"\n\n[[endpoint.lookup.peers]]\nkey = \"{}\"\nlocators = [\"127.0.0.1:4001\"]\n";
    let endpoint = endpoint.replace("{}", &key("node-b").to_string());
    let config = Config::from_toml(&toml_with(&endpoint, &format!("\n[blacklist]\nkeys = [\"{}\"]\n", key("node-b")))).unwrap();
    let expected = Options {
        listen: "127.0.0.1:4000".parse().unwrap(),
        alpn: b"mine".to_vec(),
        versions: vec![2, 1],
        peers: Profile { key_exchanges: vec![KeyExchange::Sntrup761X25519, KeyExchange::MlKem1024], cipher_suites: vec![CipherSuite::Aes256Gcm] },
        servers: Profile { key_exchanges: vec![KeyExchange::X25519], cipher_suites: vec![CipherSuite::Aes128Gcm, CipherSuite::ChaCha20Poly1305] },
        group: 0xFE42,
        message: 1024,
        connections: 8,
        streams: 4,
        datagrams: 4096,
        window: Window { connection: 65536, stream: 8192 },
        opening: Duration::from_secs(5),
        idle: Duration::from_secs(20),
        table: Table { enabled: false, bootstrap: vec!["127.0.0.1:6881".to_string()] },
        port_mapping: false,
        prefix: Prefix::new(0x02).unwrap(),
        lookup: Lookup { enabled: false, peers: vec![LookupPeer { key: key("node-b"), locators: vec!["127.0.0.1:4001".parse().unwrap()] }], links: 4, deadline: Duration::from_secs(2) },
    };
    assert_eq!(config.options, expected);
    assert_eq!(config.credentials.id(), crate::tls::tests::credentials("node-a").id());
    assert_eq!(config.lists.whitelist().groups().len(), 1);
    assert!(config.lists.blacklist().contains(&key("node-b")));
}

/// FR-003, FR-004: a TOML text with only what has no default takes every recommended default.
#[cfg(feature = "toml")]
#[test]
fn a_minimal_toml_takes_the_defaults() {
    let config = Config::from_toml(&toml_with("", "")).unwrap();
    assert_eq!(config.options, Options::default());
}

/// FR-002, FR-004 (spec 001, FR-012): a prefix whose range has a meaning is refused at its path,
/// naming the range.
#[cfg(feature = "toml")]
#[test]
fn a_prefix_with_a_meaning_is_refused() {
    match Config::from_toml(&toml_with("[endpoint]\nprefix = 0xFF\n", "")) {
        Err(Error::Invalid { path, value, reason }) => {
            assert_eq!((path, value.as_str()), ("endpoint.prefix", "0xff"));
            assert!(reason.contains("multicast"), "{reason}");
        }
        other => panic!("{other:?}"),
    }
}

/// FR-004 (spec 007): a lookup peer whose key or locator does not read is refused at its path.
#[cfg(feature = "toml")]
#[test]
fn a_lookup_peer_that_does_not_read_is_refused() {
    let bad_key = toml_with("[[endpoint.lookup.peers]]\nkey = \"zz\"\n", "");
    assert!(matches!(Config::from_toml(&bad_key), Err(Error::Invalid { path: "endpoint.lookup.peers.key", .. })));
    let bad_locator = toml_with(&format!("[[endpoint.lookup.peers]]\nkey = \"{}\"\nlocators = [\"nowhere\"]\n", key("node-b")), "");
    assert!(matches!(Config::from_toml(&bad_locator), Err(Error::Invalid { path: "endpoint.lookup.peers.locators", .. })));
}

/// FR-002 (spec 004, FR-002, FR-032, FR-033): a profile with nothing of a kind, a number named twice,
/// or an application's suite with a key TLS cannot hold is refused at its path; and a word cygnus does not
/// offer is refused where the TOML names it.
#[test]
fn a_profile_out_of_bounds_is_refused() {
    let suite = |key_len| CipherSuite::Custom(Arc::new(Keyed(key_len)));
    let cases = [
        (Options { peers: Profile { key_exchanges: Vec::new(), ..Profile::peers() }, ..Options::default() }, "endpoint.crypto.key-exchanges"),
        (Options { peers: Profile { cipher_suites: Vec::new(), ..Profile::peers() }, ..Options::default() }, "endpoint.crypto.cipher-suites"),
        (Options { servers: Profile { cipher_suites: Vec::new(), ..Profile::servers() }, ..Options::default() }, "endpoint.crypto.servers.cipher-suites"),
        (Options { peers: Profile { key_exchanges: vec![KeyExchange::X25519, KeyExchange::X25519], ..Profile::peers() }, ..Options::default() }, "endpoint.crypto.key-exchanges"),
        (Options { group: 0x11EC, peers: Profile { key_exchanges: vec![KeyExchange::X25519MlKem768, KeyExchange::Sntrup761X25519], ..Profile::peers() }, ..Options::default() }, "endpoint.crypto.key-exchanges"),
        (Options { peers: Profile { cipher_suites: vec![CipherSuite::ChaCha20Poly1305, suite(32)], ..Profile::peers() }, ..Options::default() }, "endpoint.crypto.cipher-suites"),
        (Options { servers: Profile { cipher_suites: vec![suite(33)], ..Profile::servers() }, ..Options::default() }, "endpoint.crypto.servers.cipher-suites"),
    ];
    for (options, expected) in cases {
        match options.validate() {
            Err(Error::Invalid { path, .. }) => assert_eq!(path, expected),
            other => panic!("{expected}: {other:?}"),
        }
    }
    #[cfg(feature = "toml")]
    {
        let unknown = toml_with("[endpoint.crypto]\nkey-exchanges = [\"x448\"]\n", "");
        assert!(matches!(Config::from_toml(&unknown), Err(Error::Invalid { path: "endpoint.crypto.key-exchanges", .. })));
        let unknown = toml_with("[endpoint.crypto.servers]\ncipher-suites = [\"aes-128-cbc\"]\n", "");
        assert!(matches!(Config::from_toml(&unknown), Err(Error::Invalid { path: "endpoint.crypto.servers.cipher-suites", .. })));
    }
}

/// A suite that only says its number, 0x1303, and the length of its key: enough for validation.
#[derive(Debug)]
struct Keyed(usize);

impl crate::tls::CustomCipherSuite for Keyed {
    /// ChaCha20-Poly1305's number, so that a list naming both names it twice.
    fn suite(&self) -> u16 {
        0x1303
    }

    /// SHA-256.
    fn hash(&self) -> crate::tls::Hash {
        crate::tls::Hash::Sha256
    }

    /// The length given.
    fn key_len(&self) -> usize {
        self.0
    }

    /// Never used.
    fn seal(&self, _: &[u8], _: &[u8; 12], _: &[u8], _: &mut [u8]) -> Result<[u8; 16], crate::tls::CryptoError> {
        Err(crate::tls::CryptoError::new("not a suite"))
    }

    /// Never used.
    fn open(&self, _: &[u8], _: &[u8; 12], _: &[u8], _: &mut [u8], _: &[u8; 16]) -> Result<(), crate::tls::CryptoError> {
        Err(crate::tls::CryptoError::new("not a suite"))
    }

    /// Never used.
    fn header_mask(&self, _: &[u8], _: &[u8; 16]) -> Result<[u8; 5], crate::tls::CryptoError> {
        Err(crate::tls::CryptoError::new("not a suite"))
    }
}

/// FR-004: an unknown key is refused, naming where it is.
#[cfg(feature = "toml")]
#[test]
fn an_unknown_key_is_refused() {
    let error = Config::from_toml(&toml_with("[endpoint]\nlisen = \"[::]:1\"\n", "")).unwrap_err();
    match error {
        Error::Toml { line, reason, .. } => {
            assert_eq!(line, 2, "{reason}");
            assert!(reason.contains("lisen"), "{reason}");
        }
        other => panic!("{other:?}"),
    }
}

/// FR-002: a configuration without an identity, a key that is not the chain's, or a bad blacklist key is
/// refused whole.
#[cfg(feature = "toml")]
#[test]
fn an_incomplete_or_mismatched_configuration_is_refused() {
    assert!(matches!(Config::from_toml("[endpoint]\n"), Err(Error::Toml { .. })));
    let mismatched = toml_with("", "").replace(&text("node-a.key.pem"), &text("node-b.key.pem"));
    assert!(matches!(Config::from_toml(&mismatched), Err(Error::Invalid { path: "identity", .. })));
    let bad_key = toml_with("", "\n[blacklist]\nkeys = [\"zz\"]\n");
    assert!(matches!(Config::from_toml(&bad_key), Err(Error::Invalid { path: "blacklist.keys", .. })));
    let bad_duration = toml_with("[endpoint.timing]\nidle = \"soon\"\n", "");
    assert!(matches!(Config::from_toml(&bad_duration), Err(Error::Invalid { path: "endpoint.timing.idle", .. })));
}

/// FR-005: the configuration's debug form never shows the key.
#[cfg(feature = "toml")]
#[test]
fn the_configuration_never_shows_its_key() {
    let config = Config::from_toml(&toml_with("", "")).unwrap();
    let shown = format!("{config:?}");
    assert!(!shown.contains("PRIVATE KEY"));
    let key = text("node-a.key.pem");
    let body: String = key.lines().nth(1).unwrap().chars().take(16).collect();
    assert!(!shown.contains(&body));
}
