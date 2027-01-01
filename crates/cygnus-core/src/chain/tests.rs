//! The tests of chains, over the throwaway keys and chains `scripts/chain.sh testset` makes with
//! openssl into the folder `CYGNUS_TEST_CHAINS` names (`tests/native.sh` makes them before every run):
//! good chains, and one broken variant per rule of the specification, each signed as cygnus signs
//! unless its signature is what is broken.

use core::time::Duration;
use std::path::PathBuf;
use std::time::Instant;

use super::*;
use crate::identity::{hex_bytes, IdentityKey};

/// The folder of the throwaway keys and chains; the tests refuse to run without it.
pub(crate) fn chains_dir() -> PathBuf {
    PathBuf::from(std::env::var_os("CYGNUS_TEST_CHAINS").expect("CYGNUS_TEST_CHAINS names the throwaway chains: run the tests through tests/native.sh"))
}

/// The text of the file `name` of the throwaway folder.
pub(crate) fn text(name: &str) -> String {
    std::fs::read_to_string(chains_dir().join(name)).unwrap_or_else(|error| panic!("reading {name}: {error}"))
}

/// The public key of the node `name` (its `.pub`).
pub(crate) fn key(name: &str) -> PublicKey {
    PublicKey::from_text(text(&format!("{name}.pub")).trim()).unwrap_or_else(|error| panic!("{name}.pub: {error}"))
}

/// The bytes of the link of the node `name` (its `.link`, in hexadecimal).
fn link_bytes(name: &str) -> Vec<u8> {
    hex_bytes(text(&format!("{name}.link")).trim()).unwrap_or_else(|| panic!("{name}.link is not hexadecimal"))
}

/// The chain the node `name` presents (its `.chain`, the armour).
pub(crate) fn chain(name: &str) -> Chain {
    Chain::from_text(&text(&format!("{name}.chain"))).unwrap_or_else(|error| panic!("{name}.chain: {error}"))
}

/// Why the chain of the file `name.chain` is refused as it is read.
fn refused(name: &str) -> Error {
    Chain::from_text(&text(&format!("{name}.chain"))).expect_err(name)
}

/// Why the chain of `name` is refused as it is validated against `root`, within four links.
fn invalid(name: &str, root: &str) -> Error {
    chain(name).validate(&key(name), &key(root), 4).expect_err(name)
}

/// A good chain of the test set: its node, its root, the nodes of its path, the roles and the groups
/// its leaf holds.
type Good = (&'static str, &'static str, &'static [&'static str], Roles, &'static [&'static str]);

/// FR-002, FR-007: every good chain validates against its root, giving the keys from the leaf to the
/// root, the identifier of every link on the path, and what the leaf's link grants it.
#[test]
fn good_chains_give_their_path() {
    let member = |role| Roles(role_bit(role));
    let cases: [Good; 8] = [
        ("node-a", "root", &["node-a", "anchor", "root"], member(Role::Member), &["staff"]),
        ("node-b", "root", &["node-b", "anchor", "root"], member(Role::Member), &["lab"]),
        ("node-c", "root", &["node-c", "anchor2", "root"], member(Role::Member), &["staff"]),
        ("direct", "root", &["direct", "root"], member(Role::Member), &[]),
        ("admin", "admin-root", &["admin", "admin-root"], member(Role::Lists), &[]),
        ("stranger", "other-root", &["stranger", "other-anchor", "other-root"], member(Role::Member), &[]),
        ("deep-leaf", "root", &["deep-leaf", "deep-sub", "deep-anchor", "root"], member(Role::Member), &[]),
        ("long-leaf", "long-root", &["long-leaf", "long-3", "long-2", "long-1", "long-root"], member(Role::Member), &[]),
    ];
    for (name, root, path, roles, groups) in cases {
        let chain = chain(name);
        let validated = chain.validate(&key(name), &key(root), 4).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(validated.keys(), path.iter().map(|node| key(node)).collect::<Vec<_>>(), "{name}");
        assert_eq!(validated.links(), chain.links().iter().map(Link::id).collect::<Vec<_>>(), "{name}");
        assert_eq!(validated.leaf(), key(name));
        assert_eq!(validated.roles(), roles, "{name}");
        assert_eq!(validated.groups(), groups, "{name}");
        assert_eq!(chain.check(), Ok(()));
    }
}

/// FR-002, FR-003, US1: a chain is valid under its own root only, within the depth asked; the links
/// past the root's are not read; an authority fits at every depth, holding nothing; a chain is checked
/// for the key it is presented for.
#[test]
fn a_chain_answers_to_its_root_and_depth() {
    let node = chain("node-a");
    assert_eq!(node.validate(&key("node-a"), &key("other-root"), 4), Err(Error::Unreached { authority: key("other-root"), depth: 4 }));
    assert!(matches!(node.validate(&key("node-a"), &key("root"), 1), Err(Error::Unreached { depth: 1, .. })));
    assert_eq!(node.validate(&key("node-a"), &key("anchor"), 1).map(|path| path.keys().len()), Ok(2));
    assert_eq!(node.validate(&key("node-b"), &key("root"), 4), Err(Error::Leaf { leaf: key("node-a"), expected: key("node-b") }));
    let itself = node.validate(&key("root"), &key("root"), 0).unwrap();
    assert_eq!((itself.keys(), itself.links(), itself.roles(), itself.groups()), (&[key("root")][..], &[][..], Roles::default(), &[][..]));
    assert!(matches!(Chain::empty().validate(&key("node-a"), &key("root"), 4), Err(Error::Unreached { .. })));
}

/// FR-011, US2: a chain is one set of bytes and one text — the armour openssl wrote is the armour cygnus
/// writes —, a link reads back from its bytes, and its claims are those the tool wrote.
#[test]
fn a_chain_is_one_text_and_one_set_of_bytes() {
    let node = chain("node-a");
    assert_eq!(node.to_text(), text("node-a.chain"));
    assert_eq!(Chain::from_bytes(&node.to_bytes()), Ok(node.clone()));
    let link = Link::from_bytes(&link_bytes("node-a")).unwrap();
    assert_eq!(&link, &node.links()[0]);
    assert_eq!(link.to_bytes(), link_bytes("node-a"));
    assert_eq!((link.subject(), link.issuer(), link.depth()), (key("node-a"), key("anchor"), None));
    let anchor = &node.links()[1];
    assert_eq!((anchor.roles().iter().collect::<Vec<_>>(), anchor.depth()), (vec![Role::Issuer], Some(2)));
    assert_eq!((anchor.grants().roles().iter().collect::<Vec<_>>(), anchor.grants().groups()), (vec![Role::Member, Role::Issuer], &["staff".to_string(), "lab".to_string()][..]));
    assert_eq!(Chain::empty().to_bytes(), vec![0x80]);
    assert_eq!(Chain::from_bytes(&[0x80]), Ok(Chain::empty()));
    assert_eq!(Chain::empty().to_text(), "");
}

/// US2: another implementation of Ed25519 — the one the identity module wraps — signs the bytes cygnus
/// computes as a link's signature structure exactly as openssl did. Ed25519 is deterministic, so a link
/// does not depend on the tool that made it, and cygnus's signature structure is the one openssl signed.
#[test]
fn another_implementation_signs_the_same_link() {
    for (name, issuer) in [("node-a", "anchor"), ("anchor", "root"), ("long-leaf", "long-3")] {
        let link = Link::from_bytes(&link_bytes(name)).unwrap();
        let key = IdentityKey::from_pkcs8_pem(&text(&format!("{issuer}.key.pem"))).unwrap();
        assert_eq!(key.sign(&link.signed), link.signature, "{name}");
    }
}

/// FR-012, US3 and rule 1: a member signs no link below it, and an issuer no deeper than its depth —
/// judged before the grants, so a chain one level too deep names FR-012.
#[test]
fn only_an_issuer_signs_within_its_depth() {
    assert_eq!(invalid("minted", "root"), Error::NotIssuer { place: 0, issuer: key("node-a") });
    assert_eq!(invalid("too-deep", "root"), Error::TooDeep { place: 2, depth: 1, below: 2 });
    assert!(chain("deep-leaf").validate(&key("deep-leaf"), &key("deep-anchor"), 4).is_ok());
}

/// FR-013, US3 and rule 2: no link grants a role, a group, a grant or a depth beyond its issuer's.
#[test]
fn nothing_is_granted_beyond_the_issuer() {
    let beyond = |place, what: &str| Error::Beyond { place, what: what.to_string() };
    assert_eq!(invalid("beyond-role", "root"), beyond(0, "the role relay"));
    assert_eq!(invalid("beyond-group", "root"), beyond(0, "the group lab"));
    assert_eq!(invalid("beyond-grant", "root"), beyond(1, "the grant of the role relay"));
    assert_eq!(invalid("beyond-depth", "root"), beyond(1, "the depth 2, not less than its issuer's 2"));
}

/// FR-011, rules 3 and 6: headers other than cygnus's and claims it does not name are refused as the
/// link is read, naming the link and why — among them a time of validity.
#[test]
fn foreign_headers_and_claims_are_refused() {
    let header = |reason| Error::Header { place: 0, reason };
    assert_eq!(refused("other-algorithm"), header("the algorithm is not EdDSA (-8)"));
    assert_eq!(refused("other-type"), header("the type is not cygnus-link-v2"));
    assert_eq!(refused("unprotected"), header("the unprotected header is not the empty map"));
    let claim = |claim: &str, reason| Error::Claim { place: 0, claim: claim.to_string(), reason };
    let unnamed = "the specification does not name it, and every claim is critical";
    assert_eq!(refused("exp-claim"), claim("4", unnamed));
    assert_eq!(refused("unknown-claim"), claim("cy-extra", unnamed));
    assert_eq!(refused("app-not-bytes"), claim("cy-app", "it is not a byte string"));
    assert_eq!(refused("member-depth"), claim("cy-depth", "it is there without the role issuer"));
    assert_eq!(refused("issuer-without-depth"), claim("cy-depth", "it is missing, and the role issuer needs it"));
}

/// FR-016, US4 scenario 5: the application's claim of every link on a validated path is given back,
/// leaf first, the bytes the script wrote, read by none; a link without one gives none; the links past
/// the authority the chain is validated against are not given; an authority's own path has no link,
/// so no claim.
#[test]
fn the_application_claim_is_carried_and_given_back() {
    let (address, range) = (hex_bytes("a1018182440a2a000110").expect("hex"), hex_bytes("a1038182440a2a000010").expect("hex"));
    let node = chain("grant-node");
    assert_eq!(node.links()[0].app_claim(), Some(address.as_slice()));
    assert_eq!(node.links()[1].app_claim(), Some(range.as_slice()));
    let validated = node.validate(&key("grant-node"), &key("root"), 4).expect("grant-node under the root");
    assert_eq!(validated.app_claims().collect::<Vec<_>>(), [Some(address.as_slice()), Some(range.as_slice())]);
    assert_eq!(validated.groups(), &[] as &[String], "the claim grants nothing cygnus reads");
    let short = node.validate(&key("grant-node"), &key("grant-anchor"), 4).expect("grant-node under its anchor");
    assert_eq!(short.app_claims().collect::<Vec<_>>(), [Some(address.as_slice())]);
    let plain = chain("node-a").validate(&key("node-a"), &key("root"), 4).expect("node-a");
    assert_eq!(plain.app_claims().collect::<Vec<_>>(), [None, None]);
    let authority = Chain::empty().validate(&key("root"), &key("root"), 4).expect("the root");
    assert_eq!(authority.app_claims().len(), 0);
}

/// FR-011: one form of CBOR only — a longer head, keys out of order.
#[test]
fn another_encoding_is_refused() {
    let encoding = |fault: cbor::Fault| Error::Encoding { place: 0, part: "claims", reason: fault.reason() };
    assert_eq!(refused("long-head"), encoding(cbor::Fault::Long));
    assert_eq!(refused("unsorted"), encoding(cbor::Fault::Order));
    let mut indefinite = chain("node-a").to_bytes();
    indefinite[0] = 0x9f;
    indefinite.push(0xff);
    assert_eq!(Chain::from_bytes(&indefinite), Err(Error::ChainEncoding { reason: cbor::Fault::Indefinite.reason() }));
    let mut trailing = chain("node-a").to_bytes();
    trailing.push(0);
    assert_eq!(Chain::from_bytes(&trailing), Err(Error::ChainEncoding { reason: cbor::Fault::Trailing.reason() }));
}

/// FR-001, rule 4: a link whose issuer is its subject, or whose subject is of small order, is refused as
/// it is read.
#[test]
fn refused_keys_are_refused_as_read() {
    assert_eq!(refused("issuer-itself"), Error::IssuerItself { place: 0, key: key("root") });
    assert!(matches!(refused("small-order"), Error::Key { place: 0, which: "subject", .. }));
}

/// FR-001 (spec 001, FR-014): a key whose first 128 bits are zero — one an application may give no
/// address of its own — is read in a link like any other key; nothing is refused for what an application
/// might derive from a key.
#[test]
fn a_key_with_its_first_half_zero_is_read_in_a_link() {
    let zeros = crate::identity::zero_half();
    let mut bytes = link_bytes("node-a");
    let subject = *key("node-a").as_bytes();
    let at = bytes.windows(32).position(|window| window == subject).expect("the subject's bytes");
    bytes[at..at + 32].copy_from_slice(&zeros);
    let link = Link::from_bytes(&bytes).unwrap();
    assert_eq!(link.subject().as_bytes(), &zeros);
}

/// FR-002, FR-010, rules 4 and 8: a link signed by another key than the issuer it names, a signature
/// moved to a link naming another issuer, and a signature over anything but the signature structure do
/// not verify — in `check`, with no authority, and in `validate`.
#[test]
fn signatures_verify_strictly() {
    for (name, issuer) in [("forged", "anchor"), ("moved", "anchor2"), ("meant-for-else", "anchor")] {
        let read = Chain::from_text(&text(&format!("{name}.chain"))).unwrap_or_else(|error| panic!("{name}: {error}"));
        let refusal = Error::Signature { place: 0, issuer: key(issuer) };
        assert_eq!(read.check(), Err(refusal.clone()), "{name}");
        assert_eq!(read.validate(&key("node-a"), &key("root"), 4), Err(refusal), "{name}");
    }
}

/// FR-004: links that do not follow on, five links, and more bytes than a link or a chain may be are
/// refused before any signature is checked.
#[test]
fn chains_keep_their_bounds() {
    assert_eq!(refused("broken"), Error::Broken { place: 0, named: key("anchor"), next: key("anchor2") });
    assert_eq!(refused("five-leaf"), Error::TooLong { found: 5 });
    let links = |names: &[&str]| names.iter().map(|name| Link::from_bytes(&link_bytes(name)).unwrap()).collect::<Vec<_>>();
    assert!(matches!(Chain::new(links(&["node-a", "anchor2"])), Err(Error::Broken { .. })));
    assert!(Chain::new(links(&["long-leaf", "long-3", "long-2", "long-1"])).is_ok());
    assert!(matches!(Chain::new(links(&["five-leaf", "long-4", "long-3", "long-2", "long-1"])), Err(Error::TooLong { found: 5 })));
    assert_eq!(Link::from_bytes(&[0u8; MAX_LINK + 1]), Err(Error::LinkTooLarge { place: 0, found: MAX_LINK + 1 }));
    assert_eq!(Chain::from_bytes(&[0u8; MAX_CHAIN_BYTES + 1]), Err(Error::ChainTooLarge { found: MAX_CHAIN_BYTES + 1 }));
}

/// The armour: a character outside base64, and an armour of no link, are refused.
#[test]
fn a_garbled_armour_is_refused() {
    let garbled = text("node-a.chain").replacen('A', "!", 1);
    assert!(matches!(Chain::from_text(&garbled), Err(Error::Armour { .. })));
    assert_eq!(
        Chain::from_text("-----BEGIN CYGNUS CHAIN-----\ngA==\n-----END CYGNUS CHAIN-----\n"),
        Err(Error::Armour { reason: "it holds no link, and an authority presents no text" })
    );
}

/// SC-002: a chain of four links validates in under 2 ms, the fastest of ten runs.
#[test]
fn four_links_validate_in_under_two_milliseconds() {
    let (chain, leaf, root) = (chain("long-leaf"), key("long-leaf"), key("long-root"));
    let fastest = (0..10)
        .map(|_| {
            let start = Instant::now();
            assert!(chain.validate(&leaf, &root, 4).is_ok());
            start.elapsed()
        })
        .min()
        .unwrap();
    assert!(fastest < Duration::from_millis(2), "{fastest:?}");
}

/// A small seeded generator for the fuzzer: xorshift64*, so a failure names a seed that repeats it.
struct Seeded(u64);

impl Seeded {
    /// The next number.
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// A number below `bound`, which is not 0.
    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }
}

/// `input` changed once, as the seed says: a bit flipped, a byte set, a cut, bytes inserted, a range
/// repeated, two ranges swapped.
fn mutated(input: &[u8], random: &mut Seeded) -> Vec<u8> {
    let mut out = input.to_vec();
    let at = random.below(out.len().max(1));
    match random.below(6) {
        0 => out[at] ^= 1 << random.below(8),
        1 => out[at] = random.next() as u8,
        2 => out.truncate(at),
        3 => {
            let extra: Vec<u8> = (0..1 + random.below(8)).map(|_| random.next() as u8).collect();
            out.splice(at..at, extra);
        }
        4 => {
            let end = (at + 1 + random.below(16)).min(out.len());
            let range = out[at..end].to_vec();
            out.splice(at..at, range);
        }
        _ => {
            let other = random.below(out.len().max(1));
            let (low, high) = (at.min(other), at.max(other));
            let length = random.below(8).min(high - low).min(out.len() - high);
            for offset in 0..length {
                out.swap(low + offset, high + offset);
            }
        }
    }
    out
}

/// SC-004: 100 000 chains and armours, each the test set's changed once by a seeded mutation, are read,
/// checked and validated without a panic — and no changed chain is accepted: every byte of a link is
/// covered by its form or by its signature, so a chain has one set of bytes.
#[test]
fn mutated_chains_never_panic_and_never_pass() {
    let seed = 0x00c0_ffee_5eed_0002;
    let mut random = Seeded(seed);
    let sources: Vec<Chain> = ["node-a", "direct", "long-leaf", "deep-leaf"].into_iter().map(chain).collect();
    let (leaf, root) = (key("node-a"), key("root"));
    for round in 0..100_000 {
        let source = &sources[random.below(sources.len())];
        if round % 4 == 0 {
            let text = source.to_text();
            let changed = mutated(text.as_bytes(), &mut random);
            let _ = Chain::from_text(&String::from_utf8_lossy(&changed)).map(|read| read.validate(&leaf, &root, 4));
            continue;
        }
        let bytes = source.to_bytes();
        let changed = mutated(&bytes, &mut random);
        if let Ok(read) = Chain::from_bytes(&changed) {
            let _ = read.validate(&leaf, &root, 4);
            assert!(changed == bytes || read.check().is_err(), "round {round} of seed {seed:#x}: a changed chain passed");
        }
    }
}

/// The roles `roles` names, in the order a link writes them.
fn named_roles(roles: Roles) -> Vec<Role> {
    roles.iter().collect()
}

/// Spec 002 FR-018, SC-006: every link and chain of the stable profile `cygnus-stable-v1` read as it
/// was published — the issuer, the subject, the identifier, the roles, the groups, the depth, the grants
/// and the application claim the profile gives it —, every chain validated against the root with its
/// path's roles, groups and claims, and every one's bytes given back unchanged.
#[test]
fn the_stable_profile_links_and_chains_read_as_published() {
    use crate::vectors::{file, key};
    let ops = ["ops".to_string()];
    let id = |first: u8| LinkId::from_bytes(core::array::from_fn(|at| first + at as u8));
    let claim: &[u8] = b"an application's claim";
    for (name, bytes) in file("links") {
        if let Some(which) = name.strip_prefix("link-") {
            let link = Link::from_bytes(&bytes).unwrap_or_else(|error| panic!("{name}: {error}"));
            assert_eq!(link.to_bytes(), bytes.as_slice(), "{name} given back");
            let (issuer, id, roles, groups, depth, granted, app): (_, _, _, &[String], _, _, _) = match which {
                "issuer" => ("root", id(0x00), vec![Role::Issuer], &ops, Some(1), (vec![Role::Member, Role::Relay], &ops[..]), None),
                "member" => ("issuer", id(0x10), vec![Role::Member, Role::Relay], &ops, None, (Vec::new(), &[][..]), Some(claim)),
                "lists" => ("root", id(0x20), vec![Role::Lists], &[], None, (Vec::new(), &[][..]), None),
                _ => panic!("a link of the profile no test knows: {name}"),
            };
            assert_eq!((link.issuer(), link.subject(), link.id()), (key(issuer), key(which), id), "{name}: who signed whom, and its identifier");
            assert_eq!((named_roles(link.roles()), link.groups(), link.depth(), link.app_claim()), (roles, groups, depth, app), "{name}: what it states");
            assert_eq!((named_roles(link.grants().roles()), link.grants().groups()), granted, "{name}: what it grants");
        } else if let Some(which) = name.strip_prefix("chain-") {
            let chain = Chain::from_bytes(&bytes).unwrap_or_else(|error| panic!("{name}: {error}"));
            assert_eq!(chain.to_bytes(), bytes, "{name} given back");
            let path = chain.validate(&key(which), &key("root"), MAX_CHAIN as u8).unwrap_or_else(|error| panic!("{name}: {error}"));
            let (roles, groups, claims): (_, &[String], Vec<Option<&[u8]>>) = match which {
                "issuer" => (vec![Role::Issuer], &ops, vec![None]),
                "member" => (vec![Role::Member, Role::Relay], &ops, vec![Some(claim), None]),
                "lists" => (vec![Role::Lists], &[], vec![None]),
                _ => panic!("a chain of the profile no test knows: {name}"),
            };
            assert_eq!((named_roles(path.roles()), path.groups(), path.app_claims().collect::<Vec<_>>()), (roles, groups, claims), "{name}: its path");
        } else {
            panic!("a vector of links.hex no test knows: {name}");
        }
    }
}
