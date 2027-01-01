//! The tests of the configuration: the defaults, validation, and the TOML form (spec 005).

use std::time::Duration;

use super::*;
use crate::chain::tests::{key, text};
use crate::relay::{Check, Relay};

/// The chain of the throwaway node `name` as a TOML literal string of its armour.
fn chain_armour(name: &str) -> String {
    format!("'''\n{}'''", text(&format!("{name}.chain")))
}

/// A TOML configuration with `endpoint` as its `[endpoint]` section and `extra` appended.
fn toml_with(endpoint: &str, extra: &str) -> String {
    format!(
        "{endpoint}\n[identity]\nkey = '''\n{}'''\nchain = {}\n\n[[whitelist]]\nname = \"staff\"\ndepth = 2\nauthority = \"{}\"\n{extra}",
        text("node-a.key.pem"),
        chain_armour("node-a"),
        key("root")
    )
}

/// FR-003 (spec 004, FR-027, FR-035): every option has its recommended default, and none contacts
/// another host — the port mapping off.
#[test]
fn the_defaults_are_the_recommended_ones() {
    let options = Options::default();
    assert_eq!(options.listen.port(), 7523);
    assert!(options.listen.ip().is_unspecified());
    assert_eq!(options.alpn, b"cygnus");
    assert_eq!(options.versions, vec![1]);
    assert_eq!(options.message, 4 * 1024 * 1024);
    assert_eq!((options.connections, options.streams), (64, 16));
    assert_eq!((options.opening, options.idle), (Duration::from_secs(10), Duration::from_secs(30)));
    assert!(!options.port_mapping);
    assert!(!options.members, "the members' protocol is off unless turned on");
    assert_eq!(options.members_alpn, b"cygnus-members");
    assert_eq!(options.found, Found { records: true, peers: Vec::new() });
    assert_eq!((options.relays.clone(), options.serves.clone()), (Relays::default(), None), "no relay unless named (spec 013, FR-001)");
    let introductions = &options.introductions;
    assert!(!introductions.speaks && introductions.relays.is_empty() && !introductions.takes(), "introductions off unless turned on (FR-007)");
    assert_eq!((introductions.alpn.as_slice(), introductions.wait, introductions.held), (&b"cygnus-introduce"[..], Duration::from_secs(30), 16));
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
        (Options { datagrams_out: 65_535, ..Options::default() }, "endpoint.limits.datagrams-out"),
        (Options { idle: Duration::from_secs(5), ..Options::default() }, "endpoint.timing.idle"),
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
    let endpoint = "[endpoint]\nlisten = \"127.0.0.1:4000\"\nalpn = \"mine\"\nversions = [2, 1]\nport-mapping = true\nmembers = true\nmembers-alpn = \"mine-members\"\nserves = \"https://Serve.example:443/\"\n\n[endpoint.limits]\nmessage = 1024\nconnections = 8\nstreams = 4\none-way = 0\ndatagrams = 4096\ndatagrams-out = 65536\n\n[endpoint.windows]\nconnection = 65536\nstream = 8192\n\n[endpoint.timing]\nopening = \"5s\"\nidle = \"20s\"\n";
    let found = format!("\n[found]\nrecords = false\n\n[[found.peers]]\nkey = \"{}\"\nlocators = [\"192.0.2.7:7523\", \"[2001:db8::7]:7523\"]\n", key("node-c"));
    let relays = format!("\n[relays]\nmeasure = true\n\n[[relays.home]]\nurl = \"https://home.example\"\nkey = \"{}\"\n\n[[relays.home]]\nurl = \"https://stock.example:8443\"\nwebpki = true\n\n[[relays.dial]]\nurl = \"https://[2001:db8::9]\"\nwebpki = true\n", key("node-b"));
    let introductions = "\n[introductions]\nspeaks = true\nalpn = \"mine-introduce\"\nwait = \"45s\"\nheld = 8\n";
    let found = format!("{found}{relays}{introductions}");
    let config = Config::from_toml(&toml_with(endpoint, &format!("\n[blacklist]\nkeys = [\"{}\"]\n{found}", key("node-b")))).unwrap();
    let expected = Options {
        listen: "127.0.0.1:4000".parse().unwrap(),
        alpn: b"mine".to_vec(),
        versions: vec![2, 1],
        message: 1024,
        connections: 8,
        streams: 4,
        one_way: 0,
        datagrams: 4096,
        datagrams_out: 65536,
        window: Window { connection: 65536, stream: 8192 },
        opening: Duration::from_secs(5),
        idle: Duration::from_secs(20),
        port_mapping: true,
        network: None,
        members: true,
        members_alpn: b"mine-members".to_vec(),
        found: Found { records: false, peers: vec![Named { key: key("node-c"), locators: vec!["192.0.2.7:7523".parse().unwrap(), "[2001:db8::7]:7523".parse().unwrap()] }] },
        relays: Relays {
            home: vec![Relay { url: url("https://home.example"), check: Check::Key(key("node-b")) }, Relay { url: url("https://stock.example:8443"), check: Check::WebPki }],
            dial: Some(vec![Relay { url: url("https://[2001:db8::9]"), check: Check::WebPki }]),
            measure: true,
        },
        serves: Some(url("https://serve.example")),
        introductions: Introductions { speaks: true, alpn: b"mine-introduce".to_vec(), relays: Vec::new(), wait: Duration::from_secs(45), held: 8 },
    };
    assert_eq!(config.options, expected);
    assert_eq!(config.credentials.public_key(), crate::tls::tests::credentials("node-a").public_key());
    assert_eq!(config.whitelist.groups().len(), 1);
    assert_eq!(config.whitelist.groups()[0].name().as_str(), "staff");
    assert!(config.access.blacklist().contains(&key("node-b")));
}

/// A relay URL that must read.
fn url(text: &str) -> RelayUrl {
    RelayUrl::parse(text).expect("a relay URL")
}

/// FR-001, FR-002, FR-006 (spec 013, FR-002, FR-014): relays out of their bounds, twice in a list, with
/// two checks, or with a URL that does not read are refused, naming the list and the relay; in TOML, a
/// relay names exactly one of its key and the Web PKI.
#[test]
fn relays_out_of_bounds_are_refused() {
    let relay = |text: &str| Relay { url: url(text), check: Check::WebPki };
    let five = (1..=5).map(|n| relay(&format!("https://r{n}.example"))).collect();
    match (Options { relays: Relays { home: five, dial: None, measure: false }, ..Options::default() }).validate() {
        Err(Error::Relay { source: crate::relay::Error::Declare { list: "relays.home", url, .. } }) => assert_eq!(url, "https://r5.example"),
        other => panic!("{other:?}"),
    }
    #[cfg(feature = "toml")]
    for (relays, said) in [
        ("[[relays.home]]\nurl = \"https://a.example\"\n", "a relay names exactly one of key and webpki = true"),
        (&format!("[[relays.dial]]\nurl = \"https://a.example\"\nwebpki = true\nkey = \"{}\"\n", key("node-b")) as &str, "a relay names exactly one of key and webpki = true"),
        ("[[relays.home]]\nurl = \"http://a.example\"\nwebpki = true\n", "it is not an https URL"),
        ("[relays]\nmeasure = \"yes\"\n", "invalid type"),
        ("[[relays.home]]\nurl = \"https://a.example\"\nwebpki = true\n[[relays.home]]\nurl = \"https://A.example/\"\nwebpki = true\n", "it is in the list twice"),
    ] {
        match Config::from_toml(&toml_with("", relays)) {
            Err(error) => assert!(error.to_string().contains(said), "{error}"),
            Ok(_) => panic!("{relays}"),
        }
    }
    #[cfg(feature = "toml")]
    assert!(matches!(Config::from_toml(&toml_with("[endpoint]\nserves = \"https://a.example/path\"\n", "")), Err(Error::Relay { .. })));
}

/// FR-007 (spec 013, FR-020, FR-022): introductions out of their bounds — a name empty, too long or
/// another protocol's, more than 4 relays, one twice or declared with another check, relays on an
/// endpoint that does not speak the protocol, declares home relays of its own or only measures, a wait
/// or a ceiling out of range — are refused, naming their path; in TOML, the relays listed are read.
#[test]
fn introductions_out_of_bounds_are_refused() {
    let relay = |text: &str| Relay { url: url(text), check: Check::WebPki };
    let taking = |relays: Vec<Relay>| Introductions { speaks: true, relays, ..Introductions::default() };
    let five = (1..=5).map(|n| relay(&format!("https://r{n}.example"))).collect();
    let home = Relays { home: vec![relay("https://home.example")], dial: None, measure: false };
    let pinned = Relays { home: Vec::new(), dial: Some(vec![Relay { url: url("https://a.example"), check: Check::Key(key("relay")) }]), measure: false };
    let cases: Vec<(Options, &str)> = vec![
        (Options { introductions: Introductions { alpn: Vec::new(), ..Introductions::default() }, ..Options::default() }, "1 to 255 bytes"),
        (Options { introductions: Introductions { alpn: vec![b'a'; 256], ..Introductions::default() }, ..Options::default() }, "1 to 255 bytes"),
        (Options { introductions: Introductions { alpn: b"cygnus".to_vec(), ..Introductions::default() }, ..Options::default() }, "apart from"),
        (Options { introductions: Introductions { alpn: b"cygnus-members".to_vec(), ..Introductions::default() }, ..Options::default() }, "apart from"),
        (Options { introductions: taking(five), ..Options::default() }, "at most 4"),
        (Options { introductions: taking(vec![relay("https://a.example"), relay("https://A.example")]), ..Options::default() }, "twice"),
        (Options { introductions: taking(vec![relay("https://a.example")]), relays: pinned, ..Options::default() }, "two checks"),
        (Options { introductions: Introductions { speaks: false, ..taking(vec![relay("https://a.example")]) }, ..Options::default() }, "does not speak"),
        (Options { introductions: taking(vec![relay("https://a.example")]), relays: home, ..Options::default() }, "home relays of its own"),
        (Options { introductions: taking(vec![relay("https://a.example")]), relays: Relays { measure: true, ..Relays::default() }, ..Options::default() }, "only measures"),
        (Options { introductions: Introductions { wait: Duration::from_millis(999), ..Introductions::default() }, ..Options::default() }, "from 1 s to 5 min"),
        (Options { introductions: Introductions { wait: Duration::from_secs(301), ..Introductions::default() }, ..Options::default() }, "from 1 s to 5 min"),
        (Options { introductions: Introductions { held: 0, ..Introductions::default() }, ..Options::default() }, "1 to 64"),
        (Options { introductions: Introductions { held: 65, ..Introductions::default() }, ..Options::default() }, "1 to 64"),
    ];
    for (options, said) in cases {
        match options.validate() {
            Err(Error::Invalid { path, reason, .. }) => {
                assert!(path.starts_with("introductions."), "{said}: {path}");
                assert!(reason.contains(said), "{said}: {reason}");
            }
            other => panic!("{said}: {other:?}"),
        }
    }
    let listed = taking(vec![relay("https://a.example"), Relay { url: url("https://b.example"), check: Check::Key(key("relay")) }]);
    assert!(listed.takes());
    assert!((Options { introductions: listed.clone(), ..Options::default() }).validate().is_ok());
    #[cfg(feature = "toml")]
    {
        let text = format!("[introductions]\nspeaks = true\n\n[[introductions.relays]]\nurl = \"https://a.example\"\nwebpki = true\n\n[[introductions.relays]]\nurl = \"https://b.example\"\nkey = \"{}\"\n", key("relay"));
        assert_eq!(Config::from_toml(&toml_with("", &text)).expect("read").options.introductions, listed);
        let bad = Config::from_toml(&toml_with("", "[[introductions.relays]]\nurl = \"https://a.example\"\n")).expect_err("a relay with no check");
        assert!(bad.to_string().contains("a relay names exactly one of key and webpki = true"), "{bad}");
    }
}

/// FR-003, FR-004: a TOML text with only what has no default takes every recommended default.
#[cfg(feature = "toml")]
#[test]
fn a_minimal_toml_takes_the_defaults() {
    let config = Config::from_toml(&toml_with("", "")).unwrap();
    assert_eq!(config.options, Options::default());
}

/// FR-001, FR-004 (spec 001, FR-014): the options hold no prefix of addresses — `cygnus-core` maps no
/// key to an address —, so a `prefix` under `[endpoint]` is refused, as every key the text does not know
/// is.
#[cfg(feature = "toml")]
#[test]
fn a_prefix_is_no_option() {
    match Config::from_toml(&toml_with("[endpoint]\nprefix = 0xFD\n", "")) {
        Err(error) => assert!(error.to_string().contains("prefix"), "{error}"),
        Ok(_) => panic!("a prefix was read"),
    }
}

/// FR-001, FR-003 (spec 004, FR-037): the configuration names no cryptography — the
/// application's backend gives it all —, so a text that still names a key exchange, a suite or a
/// group number is refused, naming where.
#[cfg(feature = "toml")]
#[test]
fn the_configuration_names_no_cryptography() {
    for text in ["[endpoint.crypto]\nkey-exchanges = [\"x25519\"]\n", "[endpoint]\ngroup = 0xFE31\n"] {
        match Config::from_toml(&toml_with(text, "")) {
            Err(error) => assert!(error.to_string().contains("crypto") || error.to_string().contains("group"), "{error}"),
            Ok(_) => panic!("{text} was read"),
        }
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

/// FR-004 (spec 004, FR-025): the sections of the public table and of the lookup among linked nodes,
/// both gone, are unknown keys, refused where they stand.
#[cfg(feature = "toml")]
#[test]
fn removed_sections_are_unknown() {
    for (section, name) in [("[endpoint.table]\nenabled = true\n", "table"), ("[endpoint.lookup]\nenabled = true\n", "lookup")] {
        match Config::from_toml(&toml_with(section, "")) {
            Err(Error::Toml { line, reason, .. }) => {
                assert_eq!(line, 1, "{reason}");
                assert!(reason.contains(name), "{reason}");
            }
            other => panic!("{name}: {other:?}"),
        }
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

/// Spec 005, FR-004: the chain is its text armour, read as spec 002 reads it; left out, the node's own
/// key is an authority; garbled, it is refused with the chain's reason.
#[cfg(feature = "toml")]
#[test]
fn the_chain_is_its_armour() {
    let config = Config::from_toml(&toml_with("", "")).unwrap();
    assert_eq!(config.credentials.chain(), &crate::chain::tests::chain("node-a"));
    let garbled = toml_with("", "").replacen("-----END CYGNUS CHAIN-----", "-----END CYGNUS CHAINS-----", 1);
    assert!(matches!(Config::from_toml(&garbled), Err(Error::Chain { why: crate::chain::Error::Armour { .. } })));
    let authority = toml_with("", "").replace(&chain_armour("node-a"), "\"\"").replace("chain = \"\"\n", "").replace(&text("node-a.key.pem"), &text("root.key.pem"));
    let config = Config::from_toml(&authority).unwrap();
    assert!(config.credentials.chain().links().is_empty());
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

/// FR-001, FR-003 (spec 003, FR-007, FR-009, FR-011): `[access]` and `[blacklist]` read into the default
/// policy — the network the root the chain ends at unless named, the rules in the words of spec 003's
/// tables, revoked links by their identifiers.
#[cfg(feature = "toml")]
#[test]
fn the_access_section_is_read() {
    use crate::access::{Direction, Rule, Selector, Via};
    let anchors = crate::chain::tests::chain("node-a").links()[1].id();
    let access = format!(
        "\n[access]\nroots = [\"{other}\"]\n\n[[access.rules]]\ndirection = \"in\"\npeers = [\"root:{root}\", \"group:staff\"]\nvia = \"direct\"\nunderlay = [\"192.0.2.0/24\", \"2001:db8::/32\"]\n\n[[access.rules]]\ndirection = \"control\"\npeers = [\"anyone\"]\n\n[blacklist]\nlinks = [\"{anchors}\"]\n",
        other = key("other-root"),
        root = key("root"),
    );
    let config = Config::from_toml(&toml_with("", &access)).unwrap();
    assert_eq!(config.access.network(), key("root"));
    assert_eq!(config.access.roots(), vec![key("other-root")]);
    let group = crate::admission::GroupName::new("staff").unwrap();
    let underlay = vec!["192.0.2.0/24".parse().unwrap(), "2001:db8::/32".parse().unwrap()];
    let rules = vec![
        Rule::new(Direction::In, vec![Selector::Root(key("root")), Selector::Group(group)], Some(Via::Direct), underlay).unwrap(),
        Rule::new(Direction::Control, vec![Selector::Anyone], None, Vec::new()).unwrap(),
    ];
    assert_eq!(config.access.rules(), rules);
    assert!(config.access.blacklist().contains_link(&anchors));
    let named = Config::from_toml(&toml_with(&format!("[endpoint]\nnetwork = \"{}\"\n", key("other-root")), "")).unwrap();
    assert_eq!((named.options.network, named.access.network()), (Some(key("other-root")), key("other-root")));
}

/// FR-003: only the key and the chain are required; with no rule, the default policy admits no one,
/// and no whitelist is needed.
#[cfg(feature = "toml")]
#[test]
fn only_key_and_chain_are_required_and_admit_no_one() {
    use crate::admission::{tests::candidate, Admission, Purpose};
    let minimal = toml_with("", "").replace("\n[[whitelist]]\nname = \"staff\"\ndepth = 2\n", "\n").replace(&format!("authority = \"{}\"\n", key("root")), "");
    let config = Config::from_toml(&minimal).unwrap();
    assert!(config.whitelist.groups().is_empty() && config.access.rules().is_empty());
    let refused = config.access.admit(&candidate("node-b", Purpose::Application { version: 1 }), Box::new(|_| {})).map(|(group, _)| group).unwrap_err();
    assert_eq!(refused.code(), crate::access::NO_RULE);
}

/// FR-002 (spec 003): a rule, a selector, a network or a revoked link that does not read is refused at
/// its path, with the reason underneath.
#[cfg(feature = "toml")]
#[test]
fn a_bad_rule_is_refused_where_it_stands() {
    for (rule, path) in [
        ("direction = \"sideways\"\npeers = [\"anyone\"]", "access.rules.direction"),
        ("direction = \"in\"\npeers = [\"root:00\"]", "access.rules.peers"),
        ("direction = \"in\"\npeers = [\"anyone\"]\nvia = \"tunnel\"", "access.rules.via"),
        ("direction = \"in\"\npeers = [\"anyone\"]\nunderlay = [\"192.0.2.1/24\"]", "access.rules.underlay"),
        ("direction = \"in\"\npeers = []", "access.rules"),
        ("direction = \"relay\"\npeers = [\"anyone\"]\nvia = \"direct\"", "access.rules"),
    ] {
        match Config::from_toml(&toml_with("", &format!("\n[[access.rules]]\n{rule}\n"))) {
            Err(Error::Access { path: found, .. }) => assert_eq!(found, path, "{rule}"),
            other => panic!("{rule}: {other:?}"),
        }
    }
    let bad_link = toml_with("", "\n[blacklist]\nlinks = [\"abc\"]\n");
    assert!(matches!(Config::from_toml(&bad_link), Err(Error::Invalid { path: "blacklist.links", .. })));
    let bad_network = toml_with("[endpoint]\nnetwork = \"zz\"\n", "");
    assert!(matches!(Config::from_toml(&bad_network), Err(Error::Invalid { path: "endpoint.network", .. })));
}

/// Spec 007, FR-002; spec 004, FR-025: the members' protocol's name is 1 to 255 bytes, apart from the
/// application's; a peer named is a key cygnus accepts, named once, with 1 to 16 locators, and no more
/// than 4 096 are named — each refused at its path.
#[test]
fn the_members_and_the_peers_named_are_bounded() {
    let named = |locators: usize| Named { key: key("node-b"), locators: (0..locators).map(|n| SocketAddr::new([192, 0, 2, 7].into(), 7000 + n as u16)).collect() };
    let many = vec![named(1); MAX_NAMED + 1];
    let cases: [(Options, &str); 7] = [
        (Options { members_alpn: Vec::new(), ..Options::default() }, "endpoint.members-alpn"),
        (Options { members_alpn: vec![b'm'; 256], ..Options::default() }, "endpoint.members-alpn"),
        (Options { members_alpn: b"cygnus".to_vec(), ..Options::default() }, "endpoint.members-alpn"),
        (Options { found: Found { records: true, peers: vec![named(0)] }, ..Options::default() }, "found.peers"),
        (Options { found: Found { records: true, peers: vec![named(MAX_LOCATORS + 1)] }, ..Options::default() }, "found.peers"),
        (Options { found: Found { records: true, peers: vec![named(1), named(2)] }, ..Options::default() }, "found.peers"),
        (Options { found: Found { records: true, peers: many }, ..Options::default() }, "found.peers"),
    ];
    for (at, (options, expected)) in cases.into_iter().enumerate() {
        match options.validate() {
            Err(Error::Invalid { path, .. }) => assert_eq!(path, expected, "case {at}"),
            other => panic!("case {at}, {expected}: {other:?}"),
        }
    }
    let fine = Options { found: Found { records: false, peers: vec![named(MAX_LOCATORS)] }, ..Options::default() };
    assert!(fine.validate().is_ok());
}

/// Spec 004, FR-025: a peer named in TOML whose key or locator does not read is refused where it
/// stands.
#[cfg(feature = "toml")]
#[test]
fn a_bad_peer_named_is_refused_where_it_stands() {
    for (peer, path) in [
        ("key = \"zz\"\nlocators = [\"192.0.2.7:7523\"]".to_string(), "found.peers.key"),
        (format!("key = \"{}\"\nlocators = [\"192.0.2.7\"]", key("node-b")), "found.peers.locators"),
        (format!("key = \"{}\"\nlocators = []", key("node-b")), "found.peers"),
    ] {
        match Config::from_toml(&toml_with("", &format!("\n[[found.peers]]\n{peer}\n"))) {
            Err(Error::Invalid { path: found, .. }) => assert_eq!(found, path, "{peer}"),
            other => panic!("{peer}: {other:?}"),
        }
    }
    let unknown = toml_with("", "\n[found]\nrecord = true\n");
    assert!(matches!(Config::from_toml(&unknown), Err(Error::Toml { .. })));
}
