//! The simulated networks (spec 004, feature 023): the NATs, firewalls and links a loopback lacks,
//! built of Linux network namespaces by patchbay — the lab iroh's own team proves hole punching in —
//! inside the build container, which keeps no route out. Each scenario runs in a lab of its own:
//! routers, devices behind them, iroh's relay server on a public router, and cygnus's endpoints on the
//! devices, used through `cygnus-core`'s public interface alone, as an application uses it.
//!
//! A test binary of its own, with no standard harness (`harness = false`): the lab enters a user
//! namespace, which only a process with one thread may do, and the standard harness starts its
//! threads first. `main` reads the harness's arguments: a filter runs the scenarios whose path —
//! `simulated::` and the name — holds it, `--ignored` runs none, and the others are left alone. The keys, the chains and the relay's
//! certificate are the throwaway ones `scripts/chain.sh testset` writes to `CYGNUS_TEST_CHAINS`.
//!
//! Every lab is IPv4 alone, so that a direct route names one address a rule can be written for.

/// The tests' backend (`tests/backend/mod.rs`): AWS-LC, the tests' alone.
#[cfg(target_os = "linux")]
#[allow(dead_code, reason = "the scenarios use part of the tests' backend")]
mod backend;

#[cfg(target_os = "linux")]
mod lab {
    use std::collections::BTreeSet;
    use std::future::Future;
    use std::net::{IpAddr, SocketAddr};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use cygnus_core::access::{Access, Direction, NO_RULE, Prefix, Rule, Via};
    use cygnus_core::chain::Chain;
    use cygnus_core::config::Options;
    use cygnus_core::identity::{IdentityKey, PublicKey};
    use cygnus_core::lists::Blacklist;
    use cygnus_core::members::Taken;
    use cygnus_core::order::Timeless;
    use cygnus_core::relay::{Check, Relay, RelayRef, RelayUrl, Relays};
    use cygnus_core::tls::Credentials;
    use cygnus_core::transport::{Connection, Ended, Endpoint, Event, Events, Route};
    use iroh_relay::server::{Access as Admit, AccessControl, CertConfig, ClientRequest, QuicConfig, RelayConfig, Server, ServerConfig, TlsConfig};
    use patchbay::{Device, Firewall, IpSupport, LinkCondition, LinkDirection, Nat, NatConfig, Router, RouterPreset};
    use tokio::sync::{mpsc, oneshot, watch};
    use tokio::task::JoinHandle;

    /// The scenarios, by name, in the order they run.
    const SCENARIOS: [&str; 6] = ["relay_then_direct", "udp_refused", "idle_through_nats", "a_peer_drops", "direct_only", "underlay_only"];

    /// The port every endpoint listens on: cygnus's own.
    const PORT: u16 = 7523;

    /// The one-way delay of each member's link, so that the lab's times are a network's, not a
    /// loopback's: a round trip through the relay crosses each member's link twice.
    const LATENCY: Duration = Duration::from_millis(20);

    /// The folder of the throwaway keys, chains and certificates.
    fn chains() -> PathBuf {
        PathBuf::from(std::env::var_os("CYGNUS_TEST_CHAINS").expect("CYGNUS_TEST_CHAINS is not set: run the suites through tests/native.sh"))
    }

    /// The text of the file `name` of the throwaway set.
    fn text(name: &str) -> String {
        std::fs::read_to_string(chains().join(name)).unwrap_or_else(|error| panic!("{name}: {error}"))
    }

    /// The public key of the throwaway node `name`.
    fn key(name: &str) -> PublicKey {
        PublicKey::from_text(text(&format!("{name}.pub")).trim()).unwrap_or_else(|error| panic!("{name}.pub: {error}"))
    }

    /// The credentials of the throwaway node `name`: its chain and its key.
    fn credentials(name: &str) -> Credentials {
        let chain = Chain::from_text(&text(&format!("{name}.chain"))).unwrap_or_else(|error| panic!("{name}.chain: {error}"));
        let identity = IdentityKey::from_pkcs8_pem(&text(&format!("{name}.key.pem"))).unwrap_or_else(|error| panic!("{name}.key.pem: {error}"));
        Credentials::new(chain, identity).unwrap_or_else(|error| panic!("{name}'s credentials: {error}"))
    }

    /// The TLS configuration the lab's relay serves its certificate with — the throwaway relay's key, in
    /// a certificate `chain.sh` made —: ring's provider, as iroh's relay server is built with. cygnus
    /// checks it by its key alone, so the address the lab gives the relay is never read.
    fn relay_tls() -> rustls::ServerConfig {
        use rustls::pki_types::pem::PemObject;
        let certificate = rustls::pki_types::CertificateDer::from_pem_file(chains().join("relay.crt.pem")).expect("the relay's certificate");
        let key = rustls::pki_types::PrivateKeyDer::from_pem_file(chains().join("relay.key.pem")).expect("the relay's key");
        rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key)
            .expect("the relay's certificate and key")
    }

    /// A rule allowing anyone for `direction`, under `via` and `underlay`.
    fn rule(direction: Direction, via: Option<Via>, underlay: Vec<Prefix>) -> Rule {
        Rule::new(direction, vec!["anyone".parse().expect("a selector")], via, underlay).expect("a rule")
    }

    /// The policy of a member: anyone holds the network's records (`control`), with `rules` for the
    /// connections.
    fn policy(rules: Vec<Rule>) -> Arc<Access> {
        let mut all = vec![rule(Direction::Control, None, Vec::new())];
        all.extend(rules);
        Arc::new(Access::new(key("root"), Vec::new(), all, Blacklist::default()))
    }

    /// The rules of a member that dials and accepts anyone, on any path.
    fn anyone() -> Vec<Rule> {
        vec![rule(Direction::In, None, Vec::new()), rule(Direction::Out, None, Vec::new())]
    }

    /// The options of a member at home at `relay`, when one is given, that ends a silent connection after
    /// `idle`.
    fn options(relay: Option<&RelayUrl>, idle: Duration) -> Options {
        let home = relay.map(|url| vec![Relay { url: url.clone(), check: Check::Key(key("relay")) }]).unwrap_or_default();
        Options { listen: SocketAddr::new([0, 0, 0, 0].into(), PORT), relays: Relays { home, dial: None, measure: false }, idle, ..Options::default() }
    }

    /// The endpoint of the throwaway member `name`, with `options`, admitting by `rules`.
    async fn bind(name: &str, options: Options, rules: Vec<Rule>) -> Endpoint {
        Endpoint::bind(options, credentials(name), policy(rules), crate::backend::backend(), Box::new(Timeless::new(0))).await.unwrap_or_else(|error| panic!("binding {name}: {error}"))
    }

    /// What `f` gives within `limit`, or a panic naming `what`.
    async fn within<T>(limit: Duration, what: &str, f: impl Future<Output = T>) -> T {
        tokio::time::timeout(limit, f).await.unwrap_or_else(|_| panic!("{what}, after {limit:?}"))
    }

    /// The first event of `events` that `wanted` takes within `limit`, if one comes.
    async fn first<T>(events: &mut Events, limit: Duration, mut wanted: impl FnMut(Event) -> Option<T>) -> Option<T> {
        let found = async {
            loop {
                if let Some(found) = wanted(events.next().await?) {
                    return Some(found);
                }
            }
        };
        tokio::time::timeout(limit, found).await.ok().flatten()
    }

    /// The first event of `events` that `wanted` takes, within `limit`, or a panic naming `what`.
    async fn event<T>(events: &mut Events, limit: Duration, what: &str, wanted: impl FnMut(Event) -> Option<T>) -> T {
        first(events, limit, wanted).await.unwrap_or_else(|| panic!("{what}, after {limit:?}"))
    }

    /// Whether `route` is direct.
    fn direct(route: &Route) -> bool {
        matches!(route, Route::Direct(_))
    }

    /// The keys a relay served, as they come.
    #[derive(Debug)]
    struct Served(watch::Sender<BTreeSet<PublicKey>>);

    impl AccessControl for Served {
        /// Every node allowed, its key told.
        async fn on_connect(&self, request: &ClientRequest) -> Admit {
            let key = PublicKey::from_bytes(*request.endpoint_id().as_bytes());
            self.0.send_modify(|served| {
                served.insert(key);
            });
            Admit::Allow
        }
    }

    /// A lab with iroh's relay server on a device behind its public router `dc`.
    struct Lab {
        /// The lab.
        lab: patchbay::Lab,
        /// Where the relay serves.
        relay: RelayUrl,
        /// The relay's address.
        relay_ip: IpAddr,
        /// The nodes the relay served.
        served: watch::Receiver<BTreeSet<PublicKey>>,
        /// The relay's task.
        server: JoinHandle<()>,
    }

    impl Drop for Lab {
        /// The relay stops with its lab.
        fn drop(&mut self) {
            self.server.abort();
        }
    }

    /// `device`'s link delays every packet by `delay`, both ways.
    async fn slow_down(device: &Device, delay: Duration) {
        if delay.is_zero() {
            return;
        }
        let mut condition = LinkCondition::new();
        condition.latency_ms = u32::try_from(delay.as_millis()).expect("a short delay");
        device.default_iface().expect("an interface").set_condition(condition, LinkDirection::Both).await.expect("the link's delay");
    }

    /// A new lab, its relay serving HTTPS on 443 and QUIC address discovery on 7842 (research R4), its
    /// relay's link `slow` in each direction.
    async fn lab_with_relay(slow: Duration) -> Lab {
        let lab = patchbay::Lab::new().await.expect("a lab");
        let dc = lab.add_router("dc").preset(RouterPreset::Public).ip_support(IpSupport::V4Only).build().await.expect("the router dc");
        let device = lab.add_device("relay").uplink(dc.id()).build().await.expect("the relay's device");
        slow_down(&device, slow).await;
        let ip = IpAddr::V4(device.ip().expect("the relay's address"));
        let (tell, served) = watch::channel(BTreeSet::new());
        let (ready, started) = oneshot::channel();
        let tls = relay_tls();
        let server = device
            .spawn(async move |_| {
                let mut relay = RelayConfig::new(SocketAddr::new(ip, 80));
                relay.tls = Some(TlsConfig::new(SocketAddr::new(ip, 443), CertConfig::Manual { server_config: tls }));
                relay.access = Arc::new(Served(tell));
                let mut config = ServerConfig::default();
                config.relay = Some(relay);
                config.quic = Some(QuicConfig::new(SocketAddr::new(ip, 7842)));
                let server = Server::spawn(config).await.unwrap_or_else(|error| panic!("the lab's relay: {error}"));
                ready.send(()).expect("the lab waits for its relay");
                std::future::pending::<()>().await;
                drop(server);
            })
            .expect("the relay's task");
        within(Duration::from_secs(10), "the lab's relay starting", started).await.expect("the relay started");
        let relay = RelayUrl::parse(&format!("https://{ip}")).expect("the relay's URL");
        Lab { lab, relay, relay_ip: ip, served, server }
    }

    impl Lab {
        /// A router `name` of the lab: a home router with `nat` when it is some, a public one otherwise,
        /// behind `firewall` when one is given, or its preset's.
        async fn router(&self, name: &str, nat: Option<NatConfig>, firewall: Option<Firewall>) -> Router {
            let preset = if nat.is_some() { RouterPreset::Home } else { RouterPreset::Public };
            let mut router = self.lab.add_router(name).preset(preset).ip_support(IpSupport::V4Only).nat(nat);
            if let Some(firewall) = firewall {
                router = router.firewall(firewall);
            }
            router.build().await.unwrap_or_else(|error| panic!("the router {name}: {error}"))
        }

        /// The device of the member `name`, behind `router`, its link slowed by [`LATENCY`].
        async fn member(&self, name: &str, router: &Router) -> Device {
            let device = self.lab.add_device(name).uplink(router.id()).build().await.unwrap_or_else(|error| panic!("the device {name}: {error}"));
            slow_down(&device, LATENCY).await;
            device
        }

        /// Waits until the lab's relay serves the node `name`.
        async fn served(&self, name: &str) {
            let key = key(name);
            let mut served = self.served.clone();
            within(Duration::from_secs(20), &format!("the relay serving {name}"), served.wait_for(|served| served.contains(&key))).await.expect("the relay runs");
        }
    }

    /// The record of the member `name`, once it names the lab's relay as its home (spec 013, FR-002).
    async fn record_at_relay(endpoint: &Endpoint, name: &str) -> Vec<u8> {
        let at = RelayRef::Key(key("relay"));
        let own = key(name);
        let mut changes = endpoint.members().own();
        within(Duration::from_secs(20), &format!("{name}'s record naming the relay"), async {
            loop {
                if endpoint.members().get(&own).is_ok_and(|member| member.relays() == std::slice::from_ref(&at)) {
                    return changes.now().expect("signed");
                }
                changes.changed().await.expect("the table is open");
            }
        })
        .await
    }

    /// Sends `message` on a new stream of `connection` and reads the peer's echo of it.
    async fn echo(connection: &Connection, message: &[u8]) -> Vec<u8> {
        let mut stream = connection.open(0).await.expect("a stream");
        stream.send(&[message]).await.expect("sent");
        stream.finish().expect("finished");
        stream.receive().await.expect("the echo").expect("one message back")
    }

    /// When a message came in, and the route the connection took then, as the echoing member saw them.
    type Seen = (Instant, Option<Route>);

    /// Echoes every stream the peer of `connection` opens, until the connection ends, and gives how
    /// it ended; tells `seen` when each message came in, and the route then.
    async fn echoing(connection: Connection, seen: Option<mpsc::UnboundedSender<Seen>>) -> Ended {
        loop {
            tokio::select! {
                ended = connection.closed() => return ended,
                accepted = connection.accept() => {
                    let Ok((_, mut stream)) = accepted else { return connection.closed().await };
                    let mut messages = Vec::new();
                    while let Ok(Some(message)) = stream.receive().await {
                        if let Some(seen) = &seen {
                            let _ = seen.send((Instant::now(), connection.route()));
                        }
                        messages.push(message);
                    }
                    let messages: Vec<&[u8]> = messages.iter().map(Vec::as_slice).collect();
                    if stream.send(&messages).await.is_ok() {
                        let _ = stream.finish();
                    }
                }
            }
        }
    }

    /// The accepting member `name` on `device`: binds with `options` and `rules`; when it has a home
    /// relay, waits until its record names it and hands the record over on `record`; accepts one
    /// connection, echoes it until it ends — telling `seen` when each message came in, and the route
    /// then —, and gives how it ended.
    fn accepting(device: &Device, name: &'static str, options: Options, rules: Vec<Rule>, record: oneshot::Sender<Vec<u8>>, seen: Option<mpsc::UnboundedSender<Seen>>) -> JoinHandle<Ended> {
        device
            .spawn(async move |_| {
                let homed = !options.relays.home.is_empty();
                let endpoint = bind(name, options, rules).await;
                let own = if homed { record_at_relay(&endpoint, name).await } else { Vec::new() };
                record.send(own).expect("the dialing member waits for the record");
                let connection = within(Duration::from_secs(60), &format!("{name} accepting"), endpoint.accept()).await.expect("a connection");
                let ended = echoing(connection, seen).await;
                endpoint.close().await;
                ended
            })
            .expect("the accepting member's task")
    }

    /// The dialing member `name` on `device`: binds with `options` and `rules`; when it has a home
    /// relay, waits until its record names it; takes the peer's `record` when it has one, dials `peer`
    /// at `locators`, and runs `script` on the endpoint's events, the connection and the time the dial
    /// took.
    #[expect(clippy::too_many_arguments, reason = "one member's whole part in a scenario, each argument its own")]
    fn dialing<F, Fut, T>(device: &Device, name: &'static str, options: Options, rules: Vec<Rule>, record: oneshot::Receiver<Vec<u8>>, peer: &'static str, locators: Vec<SocketAddr>, script: F) -> JoinHandle<T>
    where
        F: FnOnce(Events, Connection, Duration) -> Fut + Send + 'static,
        Fut: Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        device
            .spawn(async move |_| {
                let homed = !options.relays.home.is_empty();
                let endpoint = bind(name, options, rules).await;
                if homed {
                    record_at_relay(&endpoint, name).await;
                }
                let record = within(Duration::from_secs(30), &format!("{peer}'s record"), record).await.expect("the accepting member runs");
                if !record.is_empty() {
                    assert!(matches!(endpoint.members().take(&record), Ok(Taken::Kept)), "{peer}'s record taken");
                }
                let events = endpoint.events();
                let started = Instant::now();
                let connection = within(Duration::from_secs(20), &format!("{name} dialing {peer}"), endpoint.dial(key(peer), &locators)).await.unwrap_or_else(|error| panic!("{name} dialing {peer}: {error}"));
                let opened = started.elapsed();
                let result = script(events, connection, opened).await;
                endpoint.close().await;
                result
            })
            .expect("the dialing member's task")
    }

    /// The address and port `device` is reached at, directly.
    fn at(device: &Device) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(device.ip().expect("an address")), PORT)
    }

    /// The default NAT of a home router: mapping independent of the destination, filtering by address
    /// and port (RFC 4787's most common home router), with its binding timeouts.
    fn home_nat() -> NatConfig {
        Nat::Moderate.to_config().expect("a NAT")
    }

    /// The round trip from `device` to `to`: the fastest of three TCP connections to it to open — the
    /// first one on a fresh link also waits for the neighbour's hardware address.
    async fn round_trip(device: &Device, to: SocketAddr) -> Duration {
        device
            .spawn(async move |_| {
                let mut fastest = Duration::MAX;
                for _ in 0..3 {
                    let started = Instant::now();
                    let stream = tokio::net::TcpStream::connect(to).await.unwrap_or_else(|error| panic!("a TCP connection to {to}: {error}"));
                    fastest = fastest.min(started.elapsed());
                    drop(stream);
                }
                fastest
            })
            .expect("the round trip's task")
            .await
            .expect("the round trip")
    }

    /// Runs the nftables commands `commands` in `router`'s namespace, and gives what nft printed.
    async fn nft(router: &Router, commands: &str) -> String {
        let mut nft = tokio::process::Command::new("nft");
        nft.arg(commands).stdout(std::process::Stdio::piped());
        let output = router.spawn_command(nft).expect("nft in the router's namespace").wait_with_output().await.expect("nft ran");
        assert!(output.status.success(), "nft {commands}: {}", output.status);
        String::from_utf8(output.stdout).expect("nft prints text")
    }

    /// Makes `router` drop every UDP datagram between `one` and `other`, both ways, whatever flow it
    /// belongs to: a table of the test's own, ahead of the lab's firewall, so that the members' direct
    /// path ends and their connections to the relay, over TCP, go on.
    async fn cut_udp(router: &Router, one: IpAddr, other: IpAddr) {
        nft(
            router,
            &format!(
                "add table inet cut; add chain inet cut forward {{ type filter hook forward priority -10; policy accept; }}; \
                 add rule inet cut forward ip saddr {one} ip daddr {other} meta l4proto udp drop; \
                 add rule inet cut forward ip saddr {other} ip daddr {one} meta l4proto udp drop"
            ),
        )
        .await;
    }

    /// Starts counting, in `router`, the UDP datagrams to or from `peer` that no established flow
    /// carries: each binding the NAT makes toward it, and each datagram from it the NAT has no
    /// binding for.
    async fn count_unbound(router: &Router, peer: IpAddr) {
        nft(
            router,
            &format!(
                "add table inet unbound; add chain inet unbound forward {{ type filter hook forward priority -20; policy accept; }}; \
                 add rule inet unbound forward meta l4proto udp ip daddr {peer} ct state new counter; \
                 add rule inet unbound forward meta l4proto udp ip saddr {peer} ct state new counter"
            ),
        )
        .await;
    }

    /// The datagrams [`count_unbound`] counted in `router`.
    async fn unbound(router: &Router) -> u64 {
        let listed = nft(router, "list chain inet unbound forward").await;
        let counters: Vec<u64> = listed.split("counter packets ").skip(1).map(|rest| rest.split_whitespace().next().and_then(|packets| packets.parse().ok()).unwrap_or_else(|| panic!("a counter in {listed}"))).collect();
        assert_eq!(counters.len(), 2, "two counters in {listed}");
        counters.iter().sum()
    }

    /// 013 FR-003, SC-001: two members behind home NATs meet through their relay at once — the dial in
    /// under one second, the first message at the peer within one round trip through the relay, as
    /// each member's TCP connection to the relay measures it —, then move to the direct path on the
    /// same connection, and the route says both.
    async fn relay_then_direct() {
        let lab = lab_with_relay(Duration::ZERO).await;
        let (home_a, home_b) = (lab.router("home-a", Some(home_nat()), None).await, lab.router("home-b", Some(home_nat()), None).await);
        let (a, b) = (lab.member("node-a", &home_a).await, lab.member("node-b", &home_b).await);
        let relay_at = SocketAddr::new(lab.relay_ip, 443);
        let through = round_trip(&a, relay_at).await + round_trip(&b, relay_at).await;
        let (record, received) = oneshot::channel();
        let (seen, mut arrivals) = mpsc::unbounded_channel();
        let accepted = accepting(&b, "node-b", options(Some(&lab.relay), Duration::from_secs(30)), anyone(), record, Some(seen));
        lab.served("node-b").await;
        let relay = lab.relay.clone();
        let dialed = dialing(&a, "node-a", options(Some(&lab.relay), Duration::from_secs(30)), anyone(), received, "node-b", Vec::new(), move |mut events, connection, opened| async move {
            assert!(matches!(connection.route(), Some(Route::Relay(through)) if through.url == relay), "opened through the relay: {:?}", connection.route());
            let sent = Instant::now();
            assert_eq!(echo(&connection, b"first").await, b"first");
            let echoed = sent.elapsed();
            let moved = event(&mut events, Duration::from_secs(30), "the move to the direct path", |event| match event {
                Event::Path { key: peer, route } if peer == key("node-b") && direct(&route) => Some(route),
                _ => None,
            })
            .await;
            assert_eq!(connection.route(), Some(moved), "the connection says the direct route");
            assert_eq!(echo(&connection, b"direct").await, b"direct", "the same connection carries on");
            connection.close(0);
            (opened, sent, echoed)
        });
        let (opened, sent, echoed) = dialed.await.expect("node-a's script");
        let (first_in, _) = arrivals.recv().await.expect("node-b took the first message");
        let arrived = first_in.saturating_duration_since(sent);
        println!("simulated relay_then_direct: dial {opened:?}; first message at the peer {arrived:?}, echoed {echoed:?}; a round trip through the relay {through:?}");
        assert!(opened < Duration::from_secs(1), "SC-001: the dial through the relay took {opened:?}");
        assert!(arrived <= through, "SC-001: the first message reached the peer after {arrived:?}, a round trip through the relay being {through:?}");
        accepted.await.expect("node-b's task");
    }

    /// 013 FR-003: a member whose network lets only TCP to ports 80 and 443 out reaches its peer through
    /// the relay, inside the relay's TLS over TCP, and stays there.
    async fn udp_refused() {
        let lab = lab_with_relay(Duration::ZERO).await;
        let office = lab.router("office", Some(home_nat()), Some(Firewall::Corporate)).await;
        let home_b = lab.router("home-b", Some(home_nat()), None).await;
        let (a, b) = (lab.member("node-a", &office).await, lab.member("node-b", &home_b).await);
        let (record, received) = oneshot::channel();
        let accepted = accepting(&b, "node-b", options(Some(&lab.relay), Duration::from_secs(30)), anyone(), record, None);
        lab.served("node-b").await;
        let dialed = dialing(&a, "node-a", options(Some(&lab.relay), Duration::from_secs(30)), anyone(), received, "node-b", Vec::new(), move |mut events, connection, _| async move {
            assert!(matches!(connection.route(), Some(Route::Relay(_))), "opened through the relay: {:?}", connection.route());
            assert_eq!(echo(&connection, b"over tcp").await, b"over tcp");
            let direct = first(&mut events, Duration::from_secs(10), |event| match event {
                Event::Path { route, .. } if direct(&route) => Some(route),
                _ => None,
            })
            .await;
            assert!(direct.is_none(), "no direct path opens through a network that refuses UDP: {direct:?}");
            assert!(matches!(connection.route(), Some(Route::Relay(_))), "still through the relay: {:?}", connection.route());
            assert_eq!(echo(&connection, b"still").await, b"still");
            connection.close(0);
        });
        dialed.await.expect("node-a's script");
        accepted.await.expect("node-b's task");
    }

    /// 004 FR-015: through two home NATs that forget a UDP binding after 10 s, a direct connection left
    /// idle for six of those timeouts — twice the connection's own idle time — stays open on its direct
    /// path, and neither NAT sees a datagram between the members that no binding carries meanwhile: the
    /// heartbeat held both bindings. A binding forgotten and made again would count, and so would a
    /// datagram that found none.
    async fn idle_through_nats() {
        let lab = lab_with_relay(Duration::ZERO).await;
        let mut nat = home_nat();
        nat.timeouts.udp = 10;
        nat.timeouts.udp_stream = 10;
        let (home_a, home_b) = (lab.router("home-a", Some(nat), None).await, lab.router("home-b", Some(nat), None).await);
        let (a, b) = (lab.member("node-a", &home_a).await, lab.member("node-b", &home_b).await);
        let idle = Duration::from_secs(30);
        let (record, received) = oneshot::channel();
        let accepted = accepting(&b, "node-b", options(Some(&lab.relay), idle), anyone(), record, None);
        lab.served("node-b").await;
        let (direct_up, up) = oneshot::channel();
        let (counting, counted) = oneshot::channel::<()>();
        let dialed = dialing(&a, "node-a", options(Some(&lab.relay), idle), anyone(), received, "node-b", Vec::new(), move |mut events, connection, _| async move {
            let was = event(&mut events, Duration::from_secs(30), "the direct path", |event| match event {
                Event::Path { route, .. } if direct(&route) => Some(route),
                _ => None,
            })
            .await;
            assert_eq!(echo(&connection, b"before").await, b"before");
            direct_up.send(()).expect("the scenario waits");
            counted.await.expect("the scenario counts");
            let moved = first(&mut events, idle * 2, |event| match event {
                Event::Path { route, .. } if route != was => Some(route),
                _ => None,
            })
            .await;
            assert!(moved.is_none(), "the idle connection left its direct path: {moved:?}");
            assert_eq!(connection.route(), Some(was), "still on the same direct path");
            assert_eq!(echo(&connection, b"awake").await, b"awake");
            connection.close(0);
        });
        within(Duration::from_secs(40), "the direct path", up).await.expect("node-a's script runs");
        let (uplink_a, uplink_b) = (IpAddr::V4(home_a.uplink_ip().expect("home-a's address")), IpAddr::V4(home_b.uplink_ip().expect("home-b's address")));
        count_unbound(&home_a, uplink_b).await;
        count_unbound(&home_b, uplink_a).await;
        counting.send(()).expect("node-a waits");
        dialed.await.expect("node-a's script");
        let (unbound_a, unbound_b) = (unbound(&home_a).await, unbound(&home_b).await);
        println!("simulated idle_through_nats: datagrams between the members no binding carried in the quiet: {unbound_a} at home-a, {unbound_b} at home-b");
        assert_eq!((unbound_a, unbound_b), (0, 0), "a NAT forgot a binding while the connection was idle");
        accepted.await.expect("node-b's task");
    }

    /// 004 FR-014: a direct connection whose peer's link goes down ends as silent, once the idle time
    /// has passed.
    async fn a_peer_drops() {
        let lab = lab_with_relay(Duration::ZERO).await;
        let (public_a, public_b) = (lab.router("public-a", None, None).await, lab.router("public-b", None, None).await);
        let (a, b) = (lab.member("node-a", &public_a).await, lab.member("node-b", &public_b).await);
        let idle = Duration::from_secs(10);
        let (record, received) = oneshot::channel();
        let accepted = accepting(&b, "node-b", options(None, idle), anyone(), record, None);
        let (up, opened) = oneshot::channel();
        let (cut, down) = oneshot::channel::<Instant>();
        let dialed = dialing(&a, "node-a", options(None, idle), anyone(), received, "node-b", vec![at(&b)], move |_, connection, _| async move {
            assert_eq!(echo(&connection, b"before").await, b"before");
            up.send(()).expect("the scenario waits");
            let ended = connection.closed().await;
            let since = down.await.expect("the link went down").elapsed();
            (ended, since)
        });
        within(Duration::from_secs(20), "the direct connection", opened).await.expect("node-a's script runs");
        b.default_iface().expect("an interface").link_down().await.expect("node-b's link down");
        cut.send(Instant::now()).expect("node-a waits");
        let (ended, since) = within(idle * 3, "the end by silence", dialed).await.expect("node-a's script");
        println!("simulated a_peer_drops: {ended:?} {since:?} after the link went down, the idle time being {idle:?}");
        assert_eq!(ended, Ended::Silent);
        assert!(since >= idle.saturating_sub(Duration::from_secs(1)) && since < idle * 2, "ended {since:?} after the link went down, the idle time being {idle:?}");
        accepted.abort();
    }

    /// 003 FR-011: a connection admitted only on a direct path ends as revoked, code 1, when the network
    /// between the two members starts dropping UDP and the transport moves the connection onto the
    /// relay. The dial names the key alone, so that the transport holds both the peer's locator and its
    /// relay, as the members' table gives them (spec 004, FR-025); the relay's link is slow, so that the
    /// connection opens on the direct path. The transport gives the direct path up after its own idle
    /// time for a path, 15 s.
    async fn direct_only() {
        let lab = lab_with_relay(Duration::from_millis(150)).await;
        let (public_a, public_b) = (lab.router("public-a", None, None).await, lab.router("public-b", None, None).await);
        let (a, b) = (lab.member("node-a", &public_a).await, lab.member("node-b", &public_b).await);
        let (record, received) = oneshot::channel();
        let accepted = accepting(&b, "node-b", options(Some(&lab.relay), Duration::from_secs(30)), vec![rule(Direction::In, Some(Via::Direct), Vec::new())], record, None);
        lab.served("node-b").await;
        let (up, opened) = oneshot::channel();
        let dialed = dialing(&a, "node-a", options(Some(&lab.relay), Duration::from_secs(30)), vec![rule(Direction::Out, Some(Via::Direct), Vec::new())], received, "node-b", Vec::new(), move |_, connection, _| async move {
            assert!(connection.route().as_ref().is_some_and(direct), "admitted on the direct path: {:?}", connection.route());
            assert_eq!(echo(&connection, b"direct").await, b"direct");
            up.send(()).expect("the scenario waits");
            connection.closed().await
        });
        within(Duration::from_secs(20), "the direct connection", opened).await.expect("node-a's script runs");
        cut_udp(&public_b, at(&a).ip(), at(&b).ip()).await;
        let ended = within(Duration::from_secs(60), "the end of the connection", dialed).await.expect("node-a's script");
        assert!(matches!(&ended, Ended::Revoked { refused } if refused.code() == NO_RULE), "ended as revoked, code 1: {ended:?}");
        accepted.abort();
    }

    /// 003 FR-011: a connection admitted only from the peer's network ends as revoked, code 1, when the
    /// peer moves to a router of another network while it is open.
    async fn underlay_only() {
        let lab = lab_with_relay(Duration::ZERO).await;
        let (public_a, public_b, public_c) = (lab.router("public-a", None, None).await, lab.router("public-b", None, None).await, lab.router("public-c", None, None).await);
        let (a, b) = (lab.member("node-a", &public_a).await, lab.member("node-b", &public_b).await);
        let network = public_b.downstream_cidr().expect("public-b's network");
        let underlay = Prefix::new(IpAddr::V4(network.network()), network.prefix_len()).expect("a prefix");
        let (record, received) = oneshot::channel();
        let accepted = accepting(&b, "node-b", options(None, Duration::from_secs(30)), anyone(), record, None);
        let (up, opened) = oneshot::channel();
        let dialed = dialing(&a, "node-a", options(None, Duration::from_secs(30)), vec![rule(Direction::Out, None, vec![underlay])], received, "node-b", vec![at(&b)], move |_, connection, _| async move {
            assert_eq!(echo(&connection, b"inside").await, b"inside");
            up.send(()).expect("the scenario waits");
            connection.closed().await
        });
        within(Duration::from_secs(20), "the connection", opened).await.expect("node-a's script runs");
        b.default_iface().expect("an interface").replug(public_c.id()).await.expect("node-b moving to public-c");
        let ended = within(Duration::from_secs(60), "the end of the connection", dialed).await.expect("node-a's script");
        assert!(matches!(&ended, Ended::Revoked { refused } if refused.code() == NO_RULE), "ended as revoked, code 1: {ended:?}");
        accepted.abort();
    }

    /// The scenario `name`.
    async fn scenario(name: &str) {
        match name {
            "relay_then_direct" => relay_then_direct().await,
            "udp_refused" => udp_refused().await,
            "idle_through_nats" => idle_through_nats().await,
            "a_peer_drops" => a_peer_drops().await,
            "direct_only" => direct_only().await,
            "underlay_only" => underlay_only().await,
            other => unreachable!("no scenario {other}"),
        }
    }

    /// Enters the user namespace, then runs every scenario the arguments choose, one after another, each
    /// on a runtime of its own (research R3 of feature 023).
    pub(super) fn run() {
        patchbay::init_userns().unwrap_or_else(|error| panic!("entering a user namespace: {error}"));
        let arguments: Vec<String> = std::env::args().skip(1).collect();
        if arguments.iter().any(|argument| argument == "--ignored") {
            println!("simulated: no scenario is ignored; none ran");
            return;
        }
        let filter = arguments.iter().find(|argument| !argument.starts_with('-'));
        let chosen: Vec<&str> = SCENARIOS.into_iter().filter(|name| filter.is_none_or(|filter| format!("simulated::{name}").contains(filter.as_str()))).collect();
        for name in &chosen {
            let started = Instant::now();
            let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("a runtime");
            runtime.block_on(scenario(name));
            println!("simulated {name} ... ok ({:.1} s)", started.elapsed().as_secs_f64());
        }
        println!("simulated: {} passed", chosen.len());
    }
}

/// Runs the scenarios on Linux; says elsewhere that they need it.
fn main() {
    #[cfg(target_os = "linux")]
    lab::run();
    #[cfg(not(target_os = "linux"))]
    println!("simulated: the simulated networks need Linux's network namespaces; none ran");
}
