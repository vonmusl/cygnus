//! Nothing leaves (spec 004, FR-035, FR-036, User Story 5; spec 013, SC-004): an endpoint given only
//! its credentials and the recommended options contacts no host, publishes itself nowhere and announces
//! nothing on the local network. Its transport holds a relay map — empty, since no relay is declared and
//! none announced —, and its policy one rule, which allows announced relays: neither sends anything. The kernel counts every packet a process of the network namespace sends — to
//! loopback, to a multicast or broadcast group, or refused for want of a route —, so the test reads the
//! namespace's counters before and after 30 s of the endpoint's life, and finds them unchanged. 30 s
//! covers the endpoint's start and one turn of the transport's periodic report, which runs every 20 to
//! 26 s (research R5 of feature 017). Within them the application dials a key with no locator, which
//! must fail at once and send nothing either (User Story 4, scenario 2).
//!
//! The namespace is the test container's (`tests/native.sh`): the loopback interface alone, no route
//! out. The test first gives it a default route over loopback, both families — the container may change
//! its own namespace, and no other —, so that a packet to any host is sent, and counted as sent, where
//! without a route the attempt would count only as a failed route lookup. Asking the kernel which
//! address a host would be reached from — a UDP socket connected and never written to, as the
//! transport's interface probe does at start — then sends nothing and counts nothing.
//!
//! Last, the test checks its instrument: one datagram sent to a documentation address of each family
//! must move the counters, so a run in which they could not see a send cannot pass.
//!
//! The test is a binary of its own: cargo runs test binaries one after another, so no other test sends
//! while it counts, and none sees the route it adds. It refuses to run outside the container, where
//! other programs send too.

#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use cygnus_core::chain::Chain;
use cygnus_core::config::Options;
use cygnus_core::identity::IdentityKey;
use cygnus_core::access::{Access, Direction, Rule};
use cygnus_core::lists::Blacklist;
use cygnus_core::order::Timeless;
use cygnus_core::tls::Credentials;
use cygnus_core::transport::{Endpoint, Error};

/// The tests' backend (`tests/backend/mod.rs`): AWS-LC, the tests' alone.
#[allow(dead_code, reason = "the test uses part of the tests' backend")]
mod backend;

/// The counters of packets sent, as `file`, the heading and the name each has there.
const SENT: [(&str, &str, &str); 14] = [
    ("/proc/net/snmp", "Ip", "OutRequests"),
    ("/proc/net/snmp", "Ip", "OutNoRoutes"),
    ("/proc/net/snmp", "Ip", "OutDiscards"),
    ("/proc/net/snmp", "Icmp", "OutMsgs"),
    ("/proc/net/snmp", "Udp", "OutDatagrams"),
    ("/proc/net/snmp", "Udp", "SndbufErrors"),
    ("/proc/net/snmp", "Tcp", "ActiveOpens"),
    ("/proc/net/netstat", "IpExt", "OutMcastPkts"),
    ("/proc/net/netstat", "IpExt", "OutBcastPkts"),
    ("/proc/net/snmp6", "", "Ip6OutRequests"),
    ("/proc/net/snmp6", "", "Ip6OutNoRoutes"),
    ("/proc/net/snmp6", "", "Ip6OutMcastPkts"),
    ("/proc/net/snmp6", "", "Icmp6OutMsgs"),
    ("/proc/net/snmp6", "", "Udp6OutDatagrams"),
];

/// How long the endpoint lives while the counters are watched.
const WATCHED: Duration = Duration::from_secs(30);

/// The counters of `text`, a file of `/proc/net` in either form: pairs of lines — a heading and its
/// names, then the same heading and its values (`snmp`, `netstat`) —, or one name and value a line
/// (`snmp6`, where the heading is empty).
fn counters(text: &str) -> BTreeMap<(String, String), u64> {
    let mut found = BTreeMap::new();
    let lines: Vec<&str> = text.lines().collect();
    if lines.first().is_some_and(|line| line.contains(':')) {
        for pair in lines.chunks(2) {
            let [names, values] = pair else { continue };
            let (Some((heading, names)), Some((_, values))) = (names.split_once(':'), values.split_once(':')) else { continue };
            for (name, value) in names.split_whitespace().zip(values.split_whitespace()) {
                if let Ok(value) = value.parse() {
                    found.insert((heading.to_string(), name.to_string()), value);
                }
            }
        }
    } else {
        for line in lines {
            let mut words = line.split_whitespace();
            if let (Some(name), Some(Ok(value))) = (words.next(), words.next().map(str::parse)) {
                found.insert((String::new(), name.to_string()), value);
            }
        }
    }
    found
}

/// The namespace's counters of packets sent, now, each named `file heading name`; one that the
/// kernel does not keep is missing, not zero.
fn sent() -> BTreeMap<String, u64> {
    let mut read = BTreeMap::new();
    let mut now = BTreeMap::new();
    for (file, heading, name) in SENT {
        let counters = read.entry(file).or_insert_with(|| std::fs::read_to_string(file).map(|text| counters(&text)).unwrap_or_default());
        if let Some(value) = counters.get(&(heading.to_string(), name.to_string())) {
            now.insert(format!("{file} {heading} {name}"), *value);
        }
    }
    now
}

/// Gives the namespace a default route over loopback for `family` (`-4` or `-6`), with the system's
/// `ip`.
fn route_over_loopback(family: &str) {
    let status = std::process::Command::new("ip").args([family, "route", "add", "default", "dev", "lo"]).status().expect("running ip");
    assert!(status.success(), "ip {family} route add default dev lo failed: the container must be allowed to change its own namespace (tests/native.sh)");
}

/// Sends one datagram to a host of each family's documentation range (RFC 5737, RFC 3849), from a
/// socket of its own: the control that proves the counters see a send to any host.
fn send_outside() {
    for (from, to) in [("0.0.0.0:0", "192.0.2.1:9"), ("[::]:0", "[2001:db8::1]:9")] {
        let socket = std::net::UdpSocket::bind(from).expect("binding the control's socket");
        socket.send_to(b"control", to).unwrap_or_else(|error| panic!("the control's datagram to {to} was not sent: {error}"));
    }
}

/// The interfaces of the namespace, by name.
fn interfaces() -> Vec<String> {
    let text = std::fs::read_to_string("/proc/net/dev").expect("reading /proc/net/dev");
    text.lines().filter_map(|line| line.split_once(':')).map(|(name, _)| name.trim().to_string()).collect()
}

/// FR-025, FR-035, FR-036, User Story 4 scenario 2, User Story 5 scenario 1, spec 013 SC-004: an
/// endpoint with only its credentials, an empty relay map and a rule that allows relays sends nothing
/// for 30 s — no packet to any host, to the local network, to a group, or to
/// loopback —, not even for a dial with no locator, on counters that a datagram to any host moves.
#[tokio::test(flavor = "multi_thread")]
async fn an_endpoint_with_only_its_credentials_sends_nothing() {
    let interfaces = interfaces();
    assert_eq!(interfaces, ["lo"], "the namespace must have the loopback interface alone: run the test through tests/native.sh");
    route_over_loopback("-4");
    route_over_loopback("-6");
    let key = IdentityKey::from_seed([7; 32]);
    let public = key.public_key();
    let credentials = Credentials::new(Chain::empty(), key).expect("an authority's credentials");
    let relays = Rule::new(Direction::Relay, vec!["anyone".parse().expect("a selector")], None, Vec::new()).expect("a rule");
    let access = Access::new(public, Vec::new(), vec![relays], Blacklist::default());
    let before = sent();
    assert!(before.len() >= 10, "the kernel keeps too few of the counters: {before:?}");
    let endpoint = Endpoint::bind(Options::default(), credentials, Arc::new(access), backend::backend(), Box::new(Timeless::new(0))).await.expect("binding the endpoint");
    tokio::time::sleep(WATCHED / 2).await;
    let stranger = IdentityKey::from_seed([8; 32]).public_key();
    match endpoint.dial(stranger, &[]).await {
        Err(Error::NoLocator { key }) => assert_eq!(key, stranger),
        other => panic!("a dial with no locator: {other:?}"),
    }
    tokio::time::sleep(WATCHED / 2).await;
    let after = sent();
    endpoint.close().await;
    let changed: Vec<String> = before.iter().filter(|(name, value)| after.get(*name) != Some(value)).map(|(name, value)| format!("{name}: {value} → {:?}", after.get(name))).collect();
    assert!(changed.is_empty(), "the endpoint sent packets: {changed:?}");
    let quiet = sent();
    send_outside();
    let control = sent();
    for name in ["/proc/net/snmp Ip OutRequests", "/proc/net/snmp Udp OutDatagrams", "/proc/net/snmp6  Ip6OutRequests", "/proc/net/snmp6  Udp6OutDatagrams"] {
        assert!(control.get(name) > quiet.get(name), "the counters did not see the control's datagrams: {name} {:?} → {:?}", quiet.get(name), control.get(name));
    }
}
