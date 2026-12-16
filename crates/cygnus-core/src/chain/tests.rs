//! The tests of chains, over the throwaway keys and chains `scripts/chain.sh testset` makes with
//! openssl into the folder `CYGNUS_TEST_CHAINS` names (`tests/native.sh` makes them before every run).

use std::path::PathBuf;

use super::*;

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

/// The link of the file `name` (with its extension).
pub(crate) fn link(name: &str) -> Link {
    Link::from_text(text(name).trim()).unwrap_or_else(|error| panic!("{name}: {error}"))
}

/// The chain the node `name` presents (its `.chain`).
pub(crate) fn chain(name: &str) -> Chain {
    let links = text(&format!("{name}.chain")).lines().map(|line| Link::from_text(line.trim()).unwrap()).collect();
    Chain::new(links).unwrap_or_else(|error| panic!("{name}.chain: {error}"))
}

/// FR-001: a link reads from its text and from its bytes, to the same link, both keys in place.
#[test]
fn a_link_reads_from_text_and_bytes() {
    let link = link("node-a.link");
    assert_eq!(Link::from_bytes(&link.to_bytes()).unwrap(), link);
    assert_eq!(link.key(), key("node-a"));
    assert_eq!(link.above(), key("anchor"));
    assert_eq!(Link::from_text(&link.to_string().to_uppercase()).unwrap(), link);
}

/// FR-001: text of another length, a character that is not a digit, and bytes of another length are
/// refused, saying where.
#[test]
fn garbled_links_are_refused() {
    let good = text("node-a.link").trim().to_string();
    assert!(matches!(Link::from_text(&good[..255]), Err(Error::Text { .. })));
    let mut bad = good.clone();
    bad.replace_range(10..11, "g");
    assert_eq!(Link::from_text(&bad), Err(Error::Text { reason: "the character at 10 is not a hexadecimal digit".to_string() }));
    assert_eq!(Link::from_slice(&[0u8; 96]), Err(Error::Length { found: 96 }));
}

/// FR-001: a link whose key above is its own key is refused as it is read.
#[test]
fn a_link_above_itself_is_refused() {
    assert!(matches!(Link::from_text(text("above-itself.link").trim()), Err(Error::AboveItself { .. })));
}

/// FR-001: a key that is not a point Ed25519 accepts — here, one of small order — is refused.
#[test]
fn a_key_of_small_order_is_refused() {
    let mut bytes = link("node-a.link").to_bytes();
    bytes[..32].copy_from_slice(&[0u8; 32]);
    bytes[0] = 1; // the neutral point, of order 1
    assert_eq!(Link::from_bytes(&bytes), Err(Error::Key { which: "key", reason: "it is a point of small order" }));
}

/// FR-001 (spec 001, FR-013): a key whose first 128 bits are zero names no node, and is refused as a
/// link's key and as its key above.
#[test]
fn a_key_that_names_no_node_is_refused() {
    let named_none = "its first 128 bits are zero, so it names no node";
    let mut bytes = link("node-a.link").to_bytes();
    bytes[..16].copy_from_slice(&[0u8; 16]);
    assert_eq!(Link::from_bytes(&bytes), Err(Error::Key { which: "key", reason: named_none }));
    let mut bytes = link("node-a.link").to_bytes();
    bytes[32..48].copy_from_slice(&[0u8; 16]);
    assert_eq!(Link::from_bytes(&bytes), Err(Error::Key { which: "key above", reason: named_none }));
}

/// FR-002: a leaf under an anchor under the root validates, giving the path's keys, leaf first.
#[test]
fn a_good_chain_validates_and_gives_its_path() {
    let path = chain("node-a").validate(&key("node-a"), &key("root"), 2).unwrap();
    assert_eq!(path.leaf(), key("node-a"));
    assert_eq!(path.keys(), &[key("node-a"), key("anchor"), key("root")]);
}

/// FR-002, FR-003: validated against the anchor, the same chain passes at depth 1, the link above it
/// not read.
#[test]
fn a_chain_validates_against_an_authority_inside_it() {
    let path = chain("node-a").validate(&key("node-a"), &key("anchor"), 1).unwrap();
    assert_eq!(path.keys(), &[key("node-a"), key("anchor")]);
}

/// FR-005: the same chain against another root is refused.
#[test]
fn another_root_is_refused() {
    assert!(matches!(chain("node-a").validate(&key("node-a"), &key("other-root"), 4), Err(Error::Unreached { .. })));
}

/// FR-003: a chain that reaches the authority only deeper than the depth is refused; the authority's
/// own key fits at depth 0, with no chain.
#[test]
fn depth_is_kept() {
    assert!(matches!(chain("deep-leaf").validate(&key("deep-leaf"), &key("root"), 2), Err(Error::Unreached { depth: 2, .. })));
    assert!(chain("deep-leaf").validate(&key("deep-leaf"), &key("root"), 3).is_ok());
    assert!(Chain::empty().validate(&key("root"), &key("root"), 0).is_ok());
    assert!(matches!(chain("node-a").validate(&key("node-a"), &key("anchor"), 0), Err(Error::Unreached { .. })));
}

/// FR-002: a chain validated for another key than its leaf's is refused.
#[test]
fn the_leaf_must_be_the_key() {
    assert!(matches!(chain("node-a").validate(&key("node-b"), &key("root"), 2), Err(Error::Leaf { .. })));
}

/// FR-002: a forged link, one signed over another context, and one moved under another key do not
/// verify.
#[test]
fn forged_moved_and_foreign_links_do_not_verify() {
    for name in ["forged.link", "other-context.link"] {
        let chain = Chain::new(vec![link(name), link("anchor.link")]).unwrap();
        assert!(matches!(chain.validate(&key("node-a"), &key("root"), 2), Err(Error::Signature { place: 0, .. })), "{name}");
    }
    let moved = Chain::new(vec![link("moved.link"), link("anchor2.link")]).unwrap();
    assert!(matches!(moved.validate(&key("node-a"), &key("root"), 2), Err(Error::Signature { place: 0, .. })));
}

/// FR-010: every link is checked on its own, with no authority: a sound chain passes, whoever its root;
/// a forged, moved or foreign link fails at its place.
#[test]
fn every_link_is_checked_with_no_authority() {
    for name in ["node-a", "node-c", "stranger", "deep-leaf", "direct"] {
        assert!(chain(name).check().is_ok(), "{name}");
    }
    assert!(Chain::empty().check().is_ok());
    for name in ["forged.link", "other-context.link"] {
        let chain = Chain::new(vec![link(name), link("anchor.link")]).unwrap();
        assert!(matches!(chain.check(), Err(Error::Signature { place: 0, .. })), "{name}");
    }
    let moved = Chain::new(vec![link("moved.link"), link("anchor2.link")]).unwrap();
    assert!(matches!(moved.check(), Err(Error::Signature { place: 0, .. })));
}

/// FR-002: links that do not follow on are refused before any signature is checked.
#[test]
fn links_that_do_not_follow_on_are_refused() {
    assert!(matches!(Chain::new(vec![link("node-c.link"), link("anchor.link")]), Err(Error::Broken { place: 0, .. })));
}

/// FR-004: five links are refused before any signature is checked.
#[test]
fn five_links_are_refused() {
    let links: Vec<Link> = text("long-leaf.chain").lines().map(|line| Link::from_text(line.trim()).unwrap()).collect();
    assert_eq!(links.len(), 5);
    assert_eq!(Chain::new(links), Err(Error::TooLong { found: 5 }));
}

/// SC-002: validating a chain of four links takes under two milliseconds.
#[test]
fn four_links_validate_quickly() {
    let links: Vec<Link> = text("long-leaf.chain").lines().take(4).map(|line| Link::from_text(line.trim()).unwrap()).collect();
    let chain = Chain::new(links).unwrap();
    let (leaf, authority) = (key("long-leaf"), key("long-1"));
    // The best of several short batches, so that the other tests running at once weigh least.
    let best = (0..10)
        .map(|_| {
            let start = std::time::Instant::now();
            for _ in 0..10 {
                chain.validate(&leaf, &authority, 4).unwrap();
            }
            start.elapsed() / 10
        })
        .min()
        .unwrap();
    assert!(best < std::time::Duration::from_millis(2), "{best:?} for one validation of four links");
}
