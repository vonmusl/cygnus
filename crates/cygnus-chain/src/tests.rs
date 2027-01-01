//! The tests of the maker (research R6), over the throwaway keys, chains and lists `scripts/chain.sh
//! testset` makes with openssl into the folder `CYGNUS_TEST_CHAINS` names (`tests/native.sh` makes them
//! before every run): every link and list `cygnus-core` reads made again byte for byte, every key read
//! and written back; the maker refusing exactly what `cygnus-core` refuses; and each refusal of the
//! tables, before anything is signed.

use std::collections::BTreeMap;
use std::format;
use std::string::{String, ToString};
use std::vec;
use std::vec::Vec;
use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use cygnus_core::access::{Access, RevocationList};
use cygnus_core::chain::{Chain, Link, LinkId, Role, MAX_CHAIN};
use cygnus_core::identity::{IdentityKey, PublicKey};
use cygnus_core::lists::Blacklist;
use cygnus_core::order::Order;
use cygnus_core::random::{Random, RandomError};

use super::*;

/// The folder of the throwaway keys and chains; the tests refuse to run without it.
fn chains_dir() -> PathBuf {
    PathBuf::from(std::env::var_os("CYGNUS_TEST_CHAINS").expect("CYGNUS_TEST_CHAINS names the throwaway chains: run the tests through tests/native.sh"))
}

/// The text of the file `name` of the throwaway folder.
fn text(name: &str) -> String {
    std::fs::read_to_string(chains_dir().join(name)).unwrap_or_else(|error| panic!("reading {name}: {error}"))
}

/// The names, without the extension, of the files of the throwaway folder ending in `extension`.
fn named(extension: &str) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(chains_dir())
        .expect("the throwaway folder")
        .map(|entry| entry.expect("a file of the throwaway folder").file_name().into_string().expect("a name in UTF-8"))
        .filter_map(|name| name.strip_suffix(extension).map(str::to_string))
        .collect();
    names.sort();
    names
}

/// The bytes of the hexadecimal text `text`.
fn unhex(text: &str) -> Vec<u8> {
    let text = text.trim();
    (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hexadecimal")).collect()
}

/// Every key pair of the test set, by its public key, with its name.
fn key_pairs() -> BTreeMap<PublicKey, (String, KeyPair)> {
    named(".key.pem").into_iter().map(|name| (KeyPair::from_pkcs8_pem(&text(&format!("{name}.key.pem"))).unwrap_or_else(|error| panic!("{name}: {error}")), name)).map(|(pair, name)| (pair.public_key(), (name, pair))).collect()
}

/// A key pair of `seed`'s bytes.
fn pair(seed: u8) -> KeyPair {
    KeyPair::from_seed(&[seed; SEED]).expect("a key cygnus takes")
}

/// A generator that gives a new byte at each draw, every byte of the draw the same; or none at all.
struct Counting(AtomicU64, bool);

impl Random for Counting {
    fn fill(&self, dest: &mut [u8]) -> Result<(), RandomError> {
        if self.1 {
            return Err(RandomError::Failed { length: dest.len(), reason: "a generator that gives nothing".to_string() });
        }
        dest.fill(self.0.fetch_add(1, Ordering::Relaxed) as u8);
        Ok(())
    }
}

/// A generator whose first draw gives `first`.
fn counting(first: u8) -> Counting {
    Counting(AtomicU64::new(u64::from(first)), false)
}

/// What `link` states, as a [`Statement`] the maker takes.
fn statement_of(link: &Link) -> Statement {
    let issuing = link.depth().map(|depth| Issuing { depth, roles: link.grants().roles().iter().collect(), groups: link.grants().groups().to_vec() });
    Statement { roles: link.roles().iter().collect(), groups: link.groups().to_vec(), issuing, app: link.app_claim().map(<[u8]>::to_vec) }
}

/// The chain of the node `name`, or the empty chain of an authority, which has no `.chain`.
fn chain_of(name: &str) -> Chain {
    match std::fs::read_to_string(chains_dir().join(format!("{name}.chain"))) {
        Ok(text) => Chain::from_text(&text).unwrap_or_else(|error| panic!("{name}.chain: {error}")),
        Err(_) => Chain::empty(),
    }
}

/// Whether the error `error` is one of the input's, not a fault of the maker.
fn of_the_input(error: &Error) -> bool {
    !matches!(error, Error::Refused(_) | Error::Judged(_))
}

/// FR-014, SC-005: every private key of the test set — openssl's — reads, and writes back the same text;
/// its public key is its `.pub`.
#[test]
fn every_key_of_the_set_writes_back_the_same_text() {
    let names = named(".key.pem");
    assert!(names.len() > 40, "{names:?}");
    for name in names {
        let text = text(&format!("{name}.key.pem"));
        let pair = KeyPair::from_pkcs8_pem(&text).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(pair.to_pkcs8_pem().as_str(), text, "{name}");
        assert_eq!(pair.public_key(), PublicKey::from_text(self::text(&format!("{name}.pub")).trim()).expect("a .pub"), "{name}");
    }
}

/// FR-014, User Story 4 scenario 4: a key made here is read by `cygnus-core` and by openssl, both
/// finding its public key; drawn from the backend, two keys differ, and a generator that fails is the
/// error.
#[test]
fn a_key_made_here_is_read_elsewhere() {
    let random = counting(1);
    let pair = KeyPair::generate(&random).expect("a key");
    assert_ne!(KeyPair::generate(&random).expect("a key").public_key(), pair.public_key());
    let text = pair.to_pkcs8_pem();
    assert_eq!(IdentityKey::from_pkcs8_pem(&text).expect("cygnus-core reads it").public_key(), pair.public_key());
    let mut openssl = Command::new("openssl").args(["pkey", "-pubout", "-outform", "DER"]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().expect("openssl runs");
    openssl.stdin.take().expect("its input").write_all(text.as_bytes()).expect("the key written to openssl");
    let output = openssl.wait_with_output().expect("openssl ends");
    assert!(output.status.success(), "openssl refused the key");
    assert_eq!(output.stdout[output.stdout.len() - SEED..], pair.public_key().to_bytes());
    assert_eq!(*KeyPair::from_seed(&pair.seed()).expect("its seed").to_pkcs8_pem(), *text);
    assert!(matches!(KeyPair::generate(&Counting(AtomicU64::new(0), true)), Err(Error::Random(_))));
}

/// SC-005: every link of the test set `cygnus-core` reads is made again, byte for byte, from what it
/// states, its identifier and its issuer's key — whatever `cygnus-core` judges of the chain it heads.
#[test]
fn every_link_of_the_set_is_made_again_byte_for_byte() {
    let pairs = key_pairs();
    let mut made = 0;
    for name in named(".link") {
        let bytes = unhex(&text(&format!("{name}.link")));
        let link = Link::from_bytes(&bytes).unwrap_or_else(|error| panic!("{name}.link: {error}"));
        let (_, issuer) = &pairs[&link.issuer()];
        assert_eq!(link::signed(issuer, link.id(), &link.subject(), &statement_of(&link)), bytes, "{name}");
        made += 1;
    }
    assert!(made > 30, "{made} links");
}

/// FR-015, SC-005, User Story 4 scenarios 2 and 3: for every link of the test set, the maker, given its
/// issuer's key and chain, makes the very chain the node presents when `cygnus-core` validates that
/// chain against its top, and refuses it — as one of the input's errors, before it signs — when
/// `cygnus-core` does not.
#[test]
fn the_maker_refuses_what_cygnus_core_refuses() {
    let pairs = key_pairs();
    let (mut given, mut refused) = (0, 0);
    for name in named(".link") {
        let link = Link::from_bytes(&unhex(&text(&format!("{name}.link")))).expect("a link");
        let (issuer_name, issuer) = &pairs[&link.issuer()];
        let presented = Chain::from_text(&text(&format!("{name}.chain")));
        let valid = presented.as_ref().map_err(Clone::clone).and_then(|chain| chain.validate(&link.subject(), &chain.root().expect("a top"), MAX_CHAIN as u8).map(|_| chain));
        let made = Signer::new(KeyPair::from_seed(&issuer.seed()).expect("a key"), chain_of(issuer_name)).and_then(|signer| signer.issue_with_id(link.id(), link.subject(), &statement_of(&link)));
        match (valid, made) {
            (Ok(presented), Ok(chain)) => {
                assert_eq!(chain.to_bytes(), presented.to_bytes(), "{name}");
                assert_eq!(chain.to_text(), text(&format!("{name}.chain")), "{name}");
                given += 1;
            }
            (Err(_), Err(error)) if of_the_input(&error) => refused += 1,
            (valid, made) => panic!("{name}: cygnus-core {valid:?}, the maker {made:?}"),
        }
    }
    assert!(given > 25 && refused >= 8, "{given} given, {refused} refused");
}

/// The errors the maker gives for the test set's broken chains, each by its rule (spec 002, FR-012,
/// FR-013).
#[test]
fn each_broken_link_of_the_set_is_refused_by_its_rule() {
    let pairs = key_pairs();
    let remade = |name: &str| {
        let link = Link::from_bytes(&unhex(&text(&format!("{name}.link")))).expect("a link");
        let (issuer_name, issuer) = &pairs[&link.issuer()];
        Signer::new(KeyPair::from_seed(&issuer.seed()).expect("a key"), chain_of(issuer_name)).and_then(|signer| signer.issue_with_id(link.id(), link.subject(), &statement_of(&link))).expect_err(name)
    };
    assert!(matches!(remade("minted"), Error::NotIssuer { .. }), "{:?}", remade("minted"));
    for name in ["beyond-role", "beyond-group", "granting", "wide"] {
        assert!(matches!(remade(name), Error::Beyond { .. }), "{name}: {:?}", remade(name));
    }
    for name in ["too-deep", "beyond-grant", "beyond-depth", "five-leaf"] {
        assert!(matches!(remade(name), Error::SignerChain(_)), "{name}: {:?}", remade(name));
    }
}

/// FR-016, SC-005: every revocation list of the test set `cygnus-core` reads is made again byte for
/// byte; the maker makes it when a policy of its network takes it, and refuses it, as one of the
/// input's errors, when that policy does not.
#[test]
fn every_list_of_the_set_is_made_again_byte_for_byte() {
    let pairs = key_pairs();
    let (mut given, mut refused) = (0, 0);
    for name in named(".revocations") {
        let bytes = unhex(&text(&format!("{name}.revocations")));
        let Ok(list) = RevocationList::from_bytes(&bytes) else {
            continue;
        };
        let (_, signer) = &pairs[&list.signer()];
        let revocations = Revocations { network: list.network(), order: list.order(), keys: list.keys().to_vec(), links: list.links().to_vec() };
        assert_eq!(list::signed(signer, &list.chain().to_bytes(), &revocations), bytes, "{name}");
        let taken = Access::new(list.network(), Vec::new(), Vec::new(), Blacklist::default()).judge_list(&bytes);
        let made = Signer::new(KeyPair::from_seed(&signer.seed()).expect("a key"), list.chain().clone()).and_then(|signer| signer.revoke(&revocations));
        match (taken, made) {
            (Ok(()), Ok(made)) => {
                assert_eq!(made.to_bytes(), bytes, "{name}");
                given += 1;
            }
            (Err(_), Err(error)) if of_the_input(&error) => refused += 1,
            (taken, made) => panic!("{name}: cygnus-core {taken:?}, the maker {made:?}"),
        }
    }
    assert!(given >= 25 && refused >= 3, "{given} given, {refused} refused");
}

/// The network of the tests below: its root, an issuer that may issue members of staff and keys that
/// sign lists, a key of the role lists below it, and a member.
struct Network {
    root: Signer,
    anchor: Signer,
    lists: Signer,
    member: Signer,
}

/// A network made here: its root's key pair from the backend's first draw, whose bytes are all 1 — the
/// key pair of the seed `pair(1)` takes —, the others from fixed seeds.
fn network() -> Network {
    let root = KeyPair::generate(&counting(1)).expect("a key from the backend");
    assert_eq!(root.public_key(), pair(1).public_key());
    let root = Signer::new(root, Chain::empty()).expect("an authority");
    let issuing = Issuing { depth: 2, roles: vec![Role::Member, Role::Lists, Role::Issuer], groups: vec!["staff".to_string()] };
    let anchor = root.issue_with_id(LinkId::from_bytes([1; ID]), pair(2).public_key(), &Statement { roles: vec![Role::Issuer], issuing: Some(issuing), ..Statement::default() }).expect("the anchor");
    let anchor = Signer::new(pair(2), anchor).expect("the anchor signs");
    let lists = anchor.issue_with_id(LinkId::from_bytes([2; ID]), pair(3).public_key(), &Statement { roles: vec![Role::Lists], ..Statement::default() }).expect("a lists key");
    let lists = Signer::new(pair(3), lists).expect("the lists key signs");
    let member = anchor.issue_with_id(LinkId::from_bytes([3; ID]), pair(4).public_key(), &Statement { groups: vec!["staff".to_string()], ..Statement::member() }).expect("a member");
    let member = Signer::new(pair(4), member).expect("a member's chain");
    Network { root, anchor, lists, member }
}

/// User Story 4 scenario 1: a network made here validates in `cygnus-core` — a member's chain against
/// its root, with its roles and groups — and its text reads back.
#[test]
fn a_network_made_here_validates() {
    let network = network();
    let chain = network.member.chain();
    let path = chain.validate(&network.member.key().public_key(), &network.root.key().public_key(), MAX_CHAIN as u8).expect("valid");
    assert_eq!(path.keys(), [pair(4).public_key(), pair(2).public_key(), pair(1).public_key()]);
    assert_eq!(path.links(), [LinkId::from_bytes([3; ID]), LinkId::from_bytes([1; ID])]);
    assert!(path.roles().contains(Role::Member) && path.groups() == ["staff"]);
    assert_eq!(Chain::from_text(&chain.to_text()).expect("its text"), *chain);
    let random = counting(9);
    let first = network.anchor.issue(&random, pair(5).public_key(), &Statement::member()).expect("a member");
    let second = network.anchor.issue(&random, pair(5).public_key(), &Statement::member()).expect("a member");
    assert_ne!(first.links()[0].id(), second.links()[0].id(), "an identifier drawn at each link");
    let failing = Counting(AtomicU64::new(0), true);
    assert!(matches!(network.anchor.issue(&failing, pair(5).public_key(), &Statement::member()), Err(Error::Random(_))));
}

/// User Story 4 scenario 5 (FR-016, FR-017): the application's claims of a network made here — an
/// empty one among them — come back through `cygnus-core`, leaf first, as they were given; a chain
/// without any gives none. The bytes `scripts/chain.sh` writes for the same claim are those this crate
/// writes: `every_link_of_the_set_is_made_again_byte_for_byte` makes `grant-anchor` and `grant-node`
/// again.
#[test]
fn the_application_claims_come_back_as_given() {
    let network = network();
    let issuing = Issuing { depth: 1, roles: vec![Role::Member], groups: Vec::new() };
    let stated = Statement { roles: vec![Role::Issuer], issuing: Some(issuing), app: Some(b"a range".to_vec()), ..Statement::default() };
    let anchor = network.root.issue_with_id(LinkId::from_bytes([4; ID]), pair(6).public_key(), &stated).expect("an issuer with a claim");
    let anchor = Signer::new(pair(6), anchor).expect("it signs");
    let member = anchor.issue_with_id(LinkId::from_bytes([5; ID]), pair(7).public_key(), &Statement { app: Some(Vec::new()), ..Statement::member() }).expect("a member with an empty claim");
    assert_eq!(member.links()[0].app_claim(), Some(&[][..]));
    let path = member.validate(&pair(7).public_key(), &network.root.key().public_key(), MAX_CHAIN as u8).expect("valid");
    assert_eq!(path.app_claims().collect::<Vec<_>>(), [Some(&[][..]), Some(&b"a range"[..])]);
    let plain = network.member.chain().validate(&pair(4).public_key(), &network.root.key().public_key(), MAX_CHAIN as u8).expect("valid");
    assert_eq!(plain.app_claims().collect::<Vec<_>>(), [None, None]);
}

/// Roles are written member, relay, issuer, lists, whatever order they are given in; groups in the
/// order given.
#[test]
fn roles_go_in_their_order_and_groups_in_theirs() {
    let root = Signer::new(pair(1), Chain::empty()).expect("an authority");
    let given = Statement { roles: vec![Role::Lists, Role::Relay, Role::Member], groups: vec!["b".to_string(), "a".to_string()], issuing: None, app: None };
    let chain = root.issue_with_id(LinkId::from_bytes([1; ID]), pair(2).public_key(), &given).expect("a link");
    let sorted = Statement { roles: vec![Role::Member, Role::Relay, Role::Lists], ..given.clone() };
    assert_eq!(chain.links()[0].to_bytes(), link::signed(&pair(1), LinkId::from_bytes([1; ID]), &pair(2).public_key(), &sorted));
    assert_eq!(chain.links()[0].groups(), ["b", "a"]);
}

/// FR-015: each refusal of the tables, before anything is signed.
#[test]
fn a_link_cygnus_core_would_refuse_is_never_signed() {
    let network = network();
    let (root, anchor) = (&network.root, &network.anchor);
    let id = LinkId::from_bytes([7; ID]);
    let subject = pair(6).public_key();
    let refused = |signer: &Signer, statement: Statement| signer.issue_with_id(id, subject, &statement).expect_err("refused");
    let groups = |names: &[&str]| names.iter().map(|name| name.to_string()).collect::<Vec<String>>();
    let issuing = |depth| Some(Issuing { depth, roles: vec![Role::Member], groups: Vec::new() });
    assert!(matches!(refused(root, Statement { roles: vec![Role::Member, Role::Member], ..Statement::default() }), Error::Twice { .. }));
    assert!(matches!(refused(root, Statement { groups: groups(&["a", "a"]), ..Statement::member() }), Error::Twice { .. }));
    assert!(matches!(refused(root, Statement { groups: groups(&[""]), ..Statement::member() }), Error::Group { .. }));
    assert!(matches!(refused(root, Statement { groups: vec!["g".repeat(65)], ..Statement::member() }), Error::Group { .. }));
    let seventeen: Vec<String> = (0..17).map(|n| format!("g{n}")).collect();
    assert!(matches!(refused(root, Statement { groups: seventeen, ..Statement::member() }), Error::Groups { found: 17 }));
    for depth in [0, 4] {
        assert!(matches!(refused(root, Statement { roles: vec![Role::Issuer], issuing: issuing(depth), ..Statement::default() }), Error::Depth { .. }));
    }
    assert!(matches!(refused(root, Statement { roles: vec![Role::Issuer], ..Statement::default() }), Error::Issuing { .. }));
    assert!(matches!(refused(root, Statement { issuing: issuing(1), ..Statement::member() }), Error::Issuing { .. }));
    let grants_twice = Some(Issuing { depth: 1, roles: vec![Role::Member, Role::Member], groups: Vec::new() });
    assert!(matches!(refused(root, Statement { roles: vec![Role::Issuer], issuing: grants_twice, ..Statement::default() }), Error::Twice { .. }));
    assert!(matches!(root.issue_with_id(id, root.key().public_key(), &Statement::member()), Err(Error::IssuerItself { .. })));
    let mut small = [0u8; SEED];
    small[0] = 1;
    assert!(matches!(root.issue_with_id(id, PublicKey::from_bytes(small), &Statement::member()), Err(Error::Key { .. })));
    let large: Vec<String> = (0..16).map(|n| format!("{n:02}{}", "g".repeat(62))).collect();
    assert!(matches!(refused(root, Statement { groups: large, ..Statement::member() }), Error::LinkTooLarge { .. }));
    assert!(matches!(refused(root, Statement { app: Some(vec![0; 1000]), ..Statement::member() }), Error::LinkTooLarge { .. }));
    assert!(matches!(refused(&network.member, Statement::member()), Error::NotIssuer { .. }));
    assert!(matches!(refused(anchor, Statement { roles: vec![Role::Relay], ..Statement::default() }), Error::Beyond { .. }));
    let admins = refused(anchor, Statement { groups: groups(&["admins"]), ..Statement::member() });
    assert!(matches!(&admins, Error::Beyond { what } if what == "the group admins"), "{admins}");
    let relay = Some(Issuing { depth: 1, roles: vec![Role::Relay], groups: Vec::new() });
    assert!(matches!(refused(anchor, Statement { roles: vec![Role::Issuer], issuing: relay, ..Statement::default() }), Error::Beyond { .. }));
    let lab = Some(Issuing { depth: 1, roles: Vec::new(), groups: groups(&["lab"]) });
    assert!(matches!(refused(anchor, Statement { roles: vec![Role::Issuer], issuing: lab, ..Statement::default() }), Error::Beyond { .. }));
    assert!(matches!(refused(anchor, Statement { roles: vec![Role::Issuer], issuing: issuing(2), ..Statement::default() }), Error::Beyond { .. }));
    let nothing = anchor.issue_with_id(id, subject, &Statement { roles: vec![Role::Issuer], issuing: Some(Issuing { depth: 1, ..Issuing::default() }), ..Statement::default() });
    assert!(nothing.expect("an issuer that grants nothing").links()[0].grants().roles().is_empty());
    let other = Chain::new(vec![network.member.chain().links()[0].clone()]).expect("a chain");
    assert!(matches!(Signer::new(pair(9), other), Err(Error::SignerChain(_))));
}

/// FR-016: a list made here is taken by a policy of its network, and one of no entry is made too.
#[test]
fn a_list_made_here_is_taken() {
    let network = network();
    let root = network.root.key().public_key();
    let revocations = Revocations { network: root, order: Order { epoch: 1, count: 2 }, keys: vec![pair(4).public_key()], links: vec![LinkId::from_bytes([9; ID])] };
    let list = network.lists.revoke(&revocations).expect("a list");
    assert_eq!((list.network(), list.order(), list.keys(), list.links()), (root, revocations.order, revocations.keys.as_slice(), revocations.links.as_slice()));
    let access = Access::new(root, Vec::new(), Vec::new(), Blacklist::default());
    access.judge_list(list.to_bytes()).expect("taken");
    let none = network.lists.revoke(&Revocations { order: Order { epoch: 2, count: 0 }, keys: Vec::new(), links: Vec::new(), ..revocations }).expect("a list of no entry");
    assert!(none.keys().is_empty() && none.links().is_empty());
    access.judge_list(none.to_bytes()).expect("taken");
}

/// FR-016: each refusal of the table, before anything is signed.
#[test]
fn a_list_cygnus_core_would_refuse_is_never_signed() {
    let network = network();
    let root = network.root.key().public_key();
    let order = Order { epoch: 1, count: 0 };
    let with = |keys: Vec<PublicKey>, links: Vec<LinkId>| Revocations { network: root, order, keys, links };
    let refused = |signer: &Signer, revocations: Revocations| signer.revoke(&revocations).expect_err("refused");
    let stranger = pair(8).public_key();
    assert!(matches!(refused(&network.root, with(vec![stranger], Vec::new())), Error::Signer { .. }));
    assert!(matches!(refused(&network.member, with(vec![stranger], Vec::new())), Error::Signer { .. }));
    assert!(matches!(refused(&network.lists, Revocations { network: stranger, ..with(vec![pair(4).public_key()], Vec::new()) }), Error::Signer { .. }));
    assert!(matches!(refused(&network.lists, with(vec![stranger, stranger], Vec::new())), Error::Twice { .. }));
    let id = LinkId::from_bytes([9; ID]);
    assert!(matches!(refused(&network.lists, with(Vec::new(), vec![id, id])), Error::Twice { .. }));
    let mut small = [0u8; SEED];
    small[0] = 1;
    assert!(matches!(refused(&network.lists, with(vec![PublicKey::from_bytes(small)], Vec::new())), Error::Key { .. }));
    for own in [pair(3).public_key(), root, pair(2).public_key()] {
        assert!(matches!(refused(&network.lists, with(vec![own], Vec::new())), Error::OwnPath { .. }), "{own}");
    }
    let own_link = network.lists.chain().links()[0].id();
    assert!(matches!(refused(&network.lists, with(Vec::new(), vec![own_link])), Error::OwnPath { .. }));
    let many: Vec<LinkId> = (0..1025u32).map(|n| LinkId::from_bytes(u128::from(n).to_be_bytes())).collect();
    assert!(matches!(refused(&network.lists, with(Vec::new(), many)), Error::Entries { found: 1025 }));
}

/// The vectors of the stable profile's file `text`, by name (research R2 of feature 041): a line
/// `= name` opens a vector, the lines after it are its bytes in hexadecimal, white space ignored, and a
/// line opened by `#` is a comment.
fn vectors(text: &str) -> BTreeMap<String, Vec<u8>> {
    let mut vectors: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut open: Option<String> = None;
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty() && !line.starts_with('#')) {
        match line.strip_prefix('=') {
            Some(name) => {
                let name = name.trim().to_string();
                assert!(vectors.insert(name.clone(), Vec::new()).is_none(), "the vector {name} twice");
                open = Some(name);
            }
            None => {
                let name = open.as_ref().expect("bytes after a vector's name");
                vectors.get_mut(name).expect("a vector opened").extend(unhex(&line.split_whitespace().collect::<String>()));
            }
        }
    }
    vectors
}

/// `bytes` in hexadecimal, 32 bytes to a line, as the vectors' files write them.
fn hex(bytes: &[u8]) -> String {
    bytes.chunks(32).map(|line| line.iter().map(|byte| format!("{byte:02x}")).collect::<String>()).collect::<Vec<_>>().join("\n")
}

/// The sixteen bytes counted from `first`: the identifiers of the stable profile's links.
fn counted(first: u8) -> LinkId {
    LinkId::from_bytes(core::array::from_fn(|at| first + at as u8))
}

/// Every key, link, chain and the revocation list of the stable profile's vectors, made here from its
/// seeds, identifiers and statements (research R3 of feature 041), by the names the vectors give them.
fn stable_profile() -> Vec<(String, Vec<u8>)> {
    let names = ["root", "issuer", "member", "lists", "relay", "revoked"];
    let mut made: Vec<(String, Vec<u8>)> = Vec::new();
    for (seed, name) in (1u8..).zip(names) {
        made.push((format!("{name}-seed"), vec![seed; SEED]));
        made.push((name.to_string(), pair(seed).public_key().to_bytes().to_vec()));
    }
    let ops = || vec!["ops".to_string()];
    let root = Signer::new(pair(1), Chain::empty()).expect("the root, an authority");
    let issuing = Issuing { depth: 1, roles: vec![Role::Member, Role::Relay], groups: ops() };
    let issuer = root.issue_with_id(counted(0x00), pair(2).public_key(), &Statement { roles: vec![Role::Issuer], groups: ops(), issuing: Some(issuing), app: None }).expect("the issuer");
    let issuer = Signer::new(pair(2), issuer).expect("the issuer signs");
    let member = issuer.issue_with_id(counted(0x10), pair(3).public_key(), &Statement { roles: vec![Role::Member, Role::Relay], groups: ops(), issuing: None, app: Some(b"an application's claim".to_vec()) }).expect("the member");
    let lists = root.issue_with_id(counted(0x20), pair(4).public_key(), &Statement { roles: vec![Role::Lists], ..Statement::default() }).expect("the lists key");
    let lists = Signer::new(pair(4), lists).expect("the lists key signs");
    let list = lists.revoke(&Revocations { network: pair(1).public_key(), order: Order::new(1, 2), keys: vec![pair(6).public_key()], links: vec![counted(0x30)] }).expect("the list");
    for (name, chain) in [("issuer", issuer.chain()), ("member", &member), ("lists", lists.chain())] {
        made.push((format!("link-{name}"), chain.links()[0].to_bytes().to_vec()));
    }
    for (name, chain) in [("issuer", issuer.chain()), ("member", &member), ("lists", lists.chain())] {
        made.push((format!("chain-{name}"), chain.to_bytes()));
    }
    made.push(("list".to_string(), list.to_bytes().to_vec()));
    made
}

/// Spec 002 FR-019, SC-006; spec 003 SC-006: every key, link, chain and the revocation list of the
/// stable profile `cygnus-stable-v1`, made again here from its seeds, identifiers and statements, has
/// the bytes `cygnus-core` publishes — a second maker of the profile's signed bytes.
#[test]
fn the_stable_profile_is_made_again_byte_for_byte() {
    let mut published = vectors(include_str!("../../cygnus-core/vectors/stable-v1/keys.hex"));
    published.extend(vectors(include_str!("../../cygnus-core/vectors/stable-v1/links.hex")));
    published.extend(vectors(include_str!("../../cygnus-core/vectors/stable-v1/revocations.hex")));
    let made = stable_profile();
    let otherwise: Vec<String> = made.iter().filter(|(name, bytes)| published.get(name) != Some(bytes)).map(|(name, bytes)| format!("= {name}\n{}", hex(bytes))).collect();
    assert!(otherwise.is_empty(), "made otherwise than published:\n{}", otherwise.join("\n"));
    assert_eq!(published.len(), made.len(), "a vector of the files made by no one here");
}
