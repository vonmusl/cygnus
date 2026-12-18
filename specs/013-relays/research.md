# Research: Relays, the peer's side

**Plan**: [plan.md](plan.md)

Read in iroh 1.5.0 and iroh-relay 1.5.0 as released (the sources the lock pins).

## R1 — One home relay, as iroh holds it

- **Finding**: iroh supports one relay transport per endpoint. A second one is refused at bind:
  "Currently we only support a single relay transport" (`socket.rs`). That transport keeps the
  endpoint at one **home relay**, the *preferred relay* of its net report: the relay of its map with
  the lowest latency, kept until another is better by a margin, and changed when the connection to it
  is lost (`net_report.rs`, `add_report_history_and_set_preferred_relay`). Other relays are reached
  on demand and closed when idle (`socket/transports/relay/actor.rs`, `is_home_relay`,
  `inactive_timeout`). The path selector and the custom transports are behind
  `unstable-custom-transports`, and the net report behind `unstable-net-report`: neither is covered by
  semver.
- **Decision**: one home relay, the iroh way (Q1). The relay map given at bind holds the home
  candidates. `Endpoint::watch_addr` already reports the home relay with the locators, so the record
  follows it as it follows the locators: signed again when it changes, and only then.
- **Alternatives**: several home relays through the unstable custom transports. Refused for now (Q1).
  cygnus's own implementation must allow them later.

## R2 — Announced relays, live in iroh's map

- **Finding**: `RelayMode::Custom(map)` makes a relay transport even when the map is empty
  (`impl From<RelayMode> for Option<TransportConfig>`). `RelayMap` is shared and changeable, and
  `Endpoint::insert_relay` / `remove_relay` change it while the endpoint runs.
- **Decision**:
  - The endpoint always runs a relay transport, its map holding the declared home candidates, or
    nothing at all.
  - When the members' table takes a record whose chain grants the role `relay`, which names a URL in
    `cy-serves` and which a `relay` rule allows, its relay is known as announced.
  - While the home candidates are fewer than four, the relay joins iroh's map, in the order of the
    keys.
  - When the record is dropped or refused, or the rules change, it leaves the map, the known relays,
    and the place it held.
  - The silence test proves that an empty map sends no packet (004 FR-035).
- **Alternatives**: a relay transport only when one is declared. Then a node with only a `relay` rule
  could never take its network's relay.

## R3 — A relay checked by its key, over stock TLS

- **Finding**:
  - iroh's relays speak HTTPS with X.509 certificates, and their QUIC address discovery speaks TLS the
    same way.
  - iroh takes the check of those servers from `ca_tls_config`, with
    `CaTlsConfig::custom_server_cert_verifier`, which builds one rustls `ServerCertVerifier` from the
    provider.
  - That verifier receives the end certificate and the server's name.
  - rustls exposes the certificate's `SubjectPublicKeyInfo`
    (`server::ParsedCertificate::subject_public_key_info`). It verifies a TLS 1.3 signature with the
    provider's algorithms (`crypto::verify_tls13_signature`), Ed25519 among them, for aws-lc-rs and
    ring alike.
- **Decision**: `relay::verify` is the one verifier for every server of the transport.
  - **A relay pinned by its key** (declared with a key, or announced): the certificate's
    `SubjectPublicKeyInfo` must be the Ed25519 algorithm with exactly that key, and its signature over
    the handshake must verify.
    - Its names, its issuer and its dates are not read: cygnus reads no clock, and the key is the
      relay's name (constitution 10.2.0, Principle III).
    - A host may serve several relays on different ports, so a certificate passes when its key is one
      of the keys pinned for that host.
  - **A relay declared under the Web PKI**: rustls's `WebPkiServerVerifier` over the embedded roots,
    as 004 FR-034 has done since the stock-iroh work.
  - **Any other host** fails its check.
- **The operator's side**: a stock iroh relay serves such a certificate from files
  (`CertConfig::Manual`). `scripts/chain.sh cert` writes one with `openssl req -x509` over the relay's
  Ed25519 key. The dates `openssl` requires are ignored.
- **Alternatives**: raw public keys (RFC 7250). A stock relay does not offer them, so FR-015 rules them
  out.

## R4 — Two endpoints, one key, never one relay

- **Finding**: an iroh relay holds one client per endpoint key; a second connection with the same key
  replaces the first. The relay protocol proves the client's key whether the relay is its home or is
  reached on demand.
- **Decision**: `relay::registry`, a process-wide set of (key, relay) pairs held by live endpoints:
  - a bind whose declared relays meet another endpoint's with the same key is refused, naming the
    relay;
  - an announced relay already held by such an endpoint is not taken, and an event says why;
  - an endpoint's pairs leave the set when it is dropped.
- **Limit**: endpoints in other processes are out of its reach. The documentation says so; FR-012 is
  met within one process, and cygnus-vpn runs every network of a host in one process (014).

## R5 — Dialing through a relay

- **Finding**: `EndpointAddr::with_relay_url` puts a relay in a dial address. iroh opens the
  connection through it at once, searches for a direct path over it at the same time, and moves the
  connection when a direct path opens (FR-003). Over a network that refuses UDP, the relay connection
  is its own HTTPS over TCP.
- **Decision**: a dial by key builds the address from the member's locators and from the relays in
  its `cy-relays` that are also this node's dial relays. A relay named by its key maps to its URL
  through the known relays.
  - A record with no locator, whose relays meet none of the dial relays, fails at once, naming both
    lists (013, edge case).
  - A dial with locators tries them; on timeout, the error names the relays it could not use.

## R6 — Paths per connection

- **Finding**: `Connection::paths_stream` gives the open paths now, then on every change. Each
  `PathInfo` tells `is_selected`, `is_relay` and its `remote_addr` (an IP address, or a relay URL).
  These are stable in 1.5.
- **Decision**: the task that already follows a connection's paths to judge again what a path
  qualifies (`Hold::following`) also publishes `Event::Path`: the peer's key, and the selected path,
  direct (its address) or relayed (its `RelayInfo`). It publishes on a change of the selected path,
  and only then (FR-013).

## R7 — A stock relay in the tests

- **Finding**: `iroh_relay::server::Server::spawn(ServerConfig)` runs iroh's relay server in process:
  - HTTPS from a rustls `ServerConfig` handed in (`CertConfig::Manual`);
  - access open to every key;
  - QUIC address discovery optional.
  
  The feature `server` adds 47 packages, all test-only (Q2), and turns on `tls-ring`.
- **Decision**:
  - The tests run two such servers on loopback, each with the certificate of R3.
  - The server's rustls configuration is built with an explicit provider, so that `ring` and
    aws-lc-rs, both compiled into the tests, never leave rustls to pick a process default.
  - The peers use `cygnus-core`'s own provider, X25519MLKEM768 first. A stock relay has no ML-KEM over
    ring, so the two agree on X25519, as FR-034 says.
- **QUIC address discovery**: the test servers run none. A peer's probe to the default port fails
  quietly, and the home relay is still chosen over HTTPS. The tests check that, not the probe.

## R8 — The revocation list that names its own path (003 FR-015)

- **Decision**: `Revocations::take` refuses the list whole when an entry names:
  - its signer's key;
  - a key of its signer's chain (each issuer, up to the root);
  - the network's root;
  - the identifier of a link of that chain.
  
  The error names the entry and which of these it is. The counting rule is unchanged for every other
  entry: a list that revokes another signer's path still silences that signer's list.
- **Consequence**: the case the counting rule covered for a list's own path ("silences its own")
  cannot occur any more. The module's documentation says the new rule.
