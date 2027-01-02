//! This release against the ones published before it, on the wire (spec 004, FR-050, SC-013): a node
//! of this release and a node of an earlier one admit each other both ways, carry a message each way on
//! a stream and a datagram each way, tell each other their refusals, and a revocation by the earlier
//! node reaches this one with its code whole (FR-053). The nodes are the throwaway ones
//! `scripts/chain.sh testset` makes, on loopback, each release on the backend published beside it.

use std::time::Duration;

/// How long one step may take before the test fails, naming it.
const STEP: Duration = Duration::from_secs(10);

/// The text of the file `name` of the tests' throwaway chains.
fn text(name: &str) -> String {
    let folder = std::env::var_os("CYGNUS_TEST_CHAINS").expect("CYGNUS_TEST_CHAINS names the throwaway chains: run the tests through tests/native.sh");
    std::fs::read_to_string(std::path::Path::new(&folder).join(name)).unwrap_or_else(|error| panic!("reading {name}: {error}"))
}

/// `step` within [`STEP`], or the test fails naming `what`.
async fn within<T>(what: &str, step: impl core::future::Future<Output = T>) -> T {
    tokio::time::timeout(STEP, step).await.unwrap_or_else(|_| panic!("{what} did not happen within {STEP:?}"))
}

/// The nodes of one release, named after the crates that make it: an endpoint of a throwaway node that
/// admits the members of the tests' network, with the lists it admits by, to block a key with later.
macro_rules! release {
    ($release:ident, $core:ident, $backend:ident) => {
        mod $release {
            use std::sync::Arc;

            pub(crate) use $core::lists::BLOCKED;
            pub(crate) use $core::transport::{Connection, Endpoint, Ended, Full, Packet, Refusal};

            use $core::admission::GroupName;
            use $core::chain::Chain;
            use $core::config::Options;
            use $core::identity::{IdentityKey, PublicKey};
            use $core::lists::{Blacklist, Group, Lists, Whitelist};
            use $core::order::Timeless;
            use $core::transport::Credentials;

            /// The key of the throwaway node `name`.
            pub(crate) fn key(name: &str) -> PublicKey {
                PublicKey::from_text(super::text(&format!("{name}.pub")).trim()).unwrap_or_else(|error| panic!("{name}.pub: {error}"))
            }

            /// The node `name` of this release on loopback, admitting the nodes under the root to depth
            /// 2, and the lists it admits by.
            pub(crate) async fn node(name: &str) -> (Endpoint, Lists) {
                let regular = GroupName::new("regular").expect("a group's name");
                let lists = Lists::new(Whitelist::new(vec![Group::new(key("root"), 2, regular)]), Blacklist::default());
                let chain = Chain::from_text(&super::text(&format!("{name}.chain"))).unwrap_or_else(|error| panic!("{name}.chain: {error}"));
                let identity = IdentityKey::from_pkcs8_pem(&super::text(&format!("{name}.key.pem"))).unwrap_or_else(|error| panic!("{name}.key.pem: {error}"));
                let credentials = Credentials::new(chain, identity).unwrap_or_else(|error| panic!("{name}'s credentials: {error}"));
                let options = Options { listen: "127.0.0.1:0".parse().expect("an address"), ..Options::default() };
                let endpoint = Endpoint::bind(options, credentials, Arc::new(lists.clone()), $backend::AwsLc::recommended(), Box::new(Timeless::new(0)));
                let endpoint = endpoint.await.unwrap_or_else(|error| panic!("binding {name}: {error}"));
                (endpoint, lists)
            }

            /// The lists `lists` block the node `name` from now on.
            pub(crate) fn block(lists: &Lists, name: &str) {
                lists.set_black(Blacklist::new([key(name)], []));
            }
        }
    };
}

release!(now, cygnus_core, cygnus_aws_lc);
release!(v0_5, cygnus_core_0_5, cygnus_aws_lc_0_4);
release!(v0_4, cygnus_core_0_4, cygnus_aws_lc_0_3);

/// A node of release `$dialing` dials one of release `$accepting`; each sees the other's key, and
/// they carry a message each way on a stream and a datagram each way.
macro_rules! meet {
    ($dialing:ident, $accepting:ident) => {{
        let (dialer, _) = $dialing::node("node-a").await;
        let (acceptor, _) = $accepting::node("node-b").await;
        let locators = acceptor.local();
        let (dialed, accepted) = within("the dial and the accept", async { tokio::join!(dialer.dial($dialing::key("node-b"), &locators), acceptor.accept()) }).await;
        let dialed = dialed.unwrap_or_else(|error| panic!("dialing: {error}"));
        let accepted = accepted.expect("an accepted connection");
        assert_eq!(dialed.peer().public_key().to_bytes(), $accepting::key("node-b").to_bytes());
        assert_eq!(accepted.peer().public_key().to_bytes(), $dialing::key("node-a").to_bytes());
        let mut asking = within("opening a stream", dialed.open(7)).await.expect("a stream");
        asking.send(&[b"asked", b""]).await.expect("sending the question");
        let (tag, mut answering) = within("accepting the stream", accepted.accept()).await.expect("the stream");
        assert_eq!(tag, 7);
        assert_eq!(within("the question", answering.receive()).await.expect("a message"), Some(b"asked".to_vec()));
        assert_eq!(within("the empty message", answering.receive()).await.expect("a message"), Some(Vec::new()));
        answering.send(&[b"answered"]).await.expect("sending the answer");
        answering.finish().expect("finishing the answer");
        assert_eq!(within("the answer", asking.receive()).await.expect("a message"), Some(b"answered".to_vec()));
        assert_eq!(within("the answer's end", asking.receive()).await.expect("the end"), None);
        dialed.send_datagram($dialing::Packet::copy_from(b"up"), $dialing::Full::Wait).await.expect("a datagram up");
        assert_eq!(within("the datagram up", accepted.read_datagram()).await.expect("a datagram").into_vec(), b"up");
        accepted.send_datagram($accepting::Packet::copy_from(b"down"), $accepting::Full::Wait).await.expect("a datagram down");
        assert_eq!(within("the datagram down", dialed.read_datagram()).await.expect("a datagram").into_vec(), b"down");
    }};
}

/// The node of release `$old` refuses this release's node by its policy, and this release's refuses
/// the old one: each learns the other's refusal, this release's with the code whole; then the old node
/// revokes this release's node once admitted, and this one is told the peer closed the connection with
/// the code of a revocation.
macro_rules! refuse {
    ($old:ident) => {{
        let (new, new_lists) = now::node("node-a").await;
        let (old, old_lists) = $old::node("node-b").await;
        $old::block(&old_lists, "node-a");
        let refused = within("the old node's refusal", new.dial(now::key("node-b"), &old.local())).await.expect_err("the old node refuses");
        let blocked = now::Refusal::Policy(now::BLOCKED);
        assert!(matches!(refused, cygnus_core::transport::Error::RefusedBy { code, refusal: Some(refusal), .. } if Some(code) == blocked.code() && refusal == blocked), "{refused}");
        now::block(&new_lists, "node-b");
        let refused = within("this release's refusal", old.dial($old::key("node-a"), &new.local())).await.expect_err("this release refuses");
        assert_eq!(refused.refusal(), Some($old::Refusal::Policy($old::BLOCKED)), "{refused}");
        let (new, _) = now::node("node-a").await;
        let (old, old_lists) = $old::node("node-b").await;
        let locators = old.local();
        let (dialed, accepted) = within("the dial and the accept", async { tokio::join!(new.dial(now::key("node-b"), &locators), old.accept()) }).await;
        let (dialed, accepted): (now::Connection, $old::Connection) = (dialed.unwrap_or_else(|error| panic!("dialing: {error}")), accepted.expect("an accepted connection"));
        $old::block(&old_lists, "node-a");
        assert!(matches!(within("the old node's revocation", accepted.closed()).await, $old::Ended::Revoked { .. }));
        let revoked = now::Refusal::Revoked.code().expect("a revocation closes with a code");
        assert_eq!(within("the revocation's close", dialed.closed()).await, now::Ended::Closed { code: revoked, by_peer: true, refusal: Some(now::Refusal::Revoked) });
    }};
}

/// FR-050, SC-013: this release dials 0.5.0, and 0.5.0 dials this release.
#[tokio::test(flavor = "multi_thread")]
async fn this_release_and_0_5_meet_both_ways() {
    meet!(now, v0_5);
    meet!(v0_5, now);
}

/// FR-050, SC-013: this release dials 0.4.0, and 0.4.0 dials this release.
#[tokio::test(flavor = "multi_thread")]
async fn this_release_and_0_4_meet_both_ways() {
    meet!(now, v0_4);
    meet!(v0_4, now);
}

/// FR-050, FR-053: refusals and a revocation cross between this release and 0.5.0, with their codes.
#[tokio::test(flavor = "multi_thread")]
async fn refusals_cross_to_and_from_0_5() {
    refuse!(v0_5);
}

/// FR-050, FR-053: refusals and a revocation cross between this release and 0.4.0, with their codes.
#[tokio::test(flavor = "multi_thread")]
async fn refusals_cross_to_and_from_0_4() {
    refuse!(v0_4);
}
