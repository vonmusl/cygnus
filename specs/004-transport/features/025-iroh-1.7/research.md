# Research: The transport's latest release

Read in iroh, iroh-relay, noq and noq-proto 1.7.0 as released (the sources the lock pins), against
1.5.0, with the release notes of 1.6.0 (2026-12-02) and 1.7.0 (2026-12-10).

## R1 — What 1.6.0 and 1.7.0 change for cygnus

- **Decision**: take both releases whole; no setting of cygnus's changes.
- **Rationale**:
  - **Relay protocol v3** (1.6.0) binds the relay handshake to the relay's URL; a client and a relay
    agree the newest version both speak, and a relay that speaks none of the client's is reported.
    cygnus configures nothing of it: its relays are iroh's stock server, as 013 FR-015 asks.
  - **The home relay leaving the map** (1.6.0): R3.
  - **Relay queues** (1.6.0): a datagram for a full relay queue is dropped instead of stalling every
    relay; a sender waits for room without reserving a slot. A peer reached through one slow relay
    no longer slows the others.
  - **NAT traversal before `after_handshake`** (1.6.0, documentation): what 004 FR-025 and the silence
    test already take as given — a dial probes the peer's paths before cygnus admits it, and the
    silence test counts what a node sends with nothing dialled.
  - **Post-quantum by default** (1.7.0): iroh's own default provider now offers X25519MLKEM768 first,
    and its feature `tls-aws-lc-rs` turns on rustls's `prefer-post-quantum`. cygnus never uses iroh's
    default provider: it builds its own (`tls::provider`) from its profile, and takes only the
    backend's signature schemes and key provider from `aws_lc_rs::default_provider()`, whose group
    order `prefer-post-quantum` changes and cygnus does not read.
  - **`handshake_completed()` and 0-RTT** (1.7.0): it now fails when a 0-RTT handshake never
    completes. A cygnus node sends no early data (004 FR-006) and admits a peer only after its
    handshake.
  - **noq 1.7.0**: no setting cygnus uses changes; `ConnectOptions::with_transport_config` (per dial)
    and path statistics with lost packets are there, unused today.
- **Alternatives considered**: staying on 1.5.0 until the releases offer the settings AD-05 waits
  for — refused by the maintainer (2026-12-26): the latest release, even where it still lacks them.

## R2 — What the releases leave open (004 AD-05)

- **Decision**: AD-05 stands as written.
- **Rationale**, in 1.7.0's `src/tls.rs`: the client's configuration keeps
  `Resumption::store(...)` and `enable_early_data = true` (cygnus's `max_tls_tickets(0)` leaves the
  store empty, so it never resumes and never sends early data); the server's sets
  `max_early_data_size = u32::MAX` and issues tickets, and `ServerConfigBuilder` offers no TLS
  setting (transport, validation tokens, token key, retry lifetime, incoming limits only). noq-proto
  still takes the Initial packets' suite from the provider's `TLS13_AES_128_GCM_SHA256`
  (`initial_suite_from_provider`), so every suite list holds it.
- **Alternatives considered**: a patch or fork of the transport — refused by the maintainer
  (2026-12-26): the transport stays as released until cygnus implements its own client.

## R3 — A home relay that leaves the map (013 AD-01)

- **Decision**: AD-01 narrowed to what 1.7.0 does; the deviation stays, the maintainer's.
- **Rationale**: in 1.5.0, a home relay that left the map stayed the home relay while no other
  candidate remained. In 1.7.0, a change of the map runs a new net report, and an empty map injects
  an empty report at once (`socket.rs`, `re_stun`); the relay actor then clears the home relay and
  tells every relay connection it is not home (`transports/relay/actor.rs`, `on_network_change`). A
  connection that is not home ends after `RELAY_INACTIVE_CLEANUP_TIME`, 60 s, from the last datagram
  sent through it (`reset_inactive_timeout`, on each send). Measured (T005): the announced relay that
  is left, the node's only home candidate, served the node's connection until 60.0 s after it was
  left, when the stock relay's `on_disconnect` saw it end. What remains: the connection lives a minute
  at least, and as long as a connection of the node still sends through that relay; the transport
  still cannot close one relay connection.
- **Alternatives considered**: closing the deviation — not this refactor's to decide: FR-001 asks
  that the node use no withdrawn relay, and a minute, or longer while traffic flows, is still use.

## R4 — The lock

- **Decision**: `cargo update -p iroh -p iroh-relay`, nothing else moved; the ceiling 441.
- **Rationale**: 434 → 441 packages. Moved: iroh, iroh-base, iroh-dns, iroh-relay (1.7.0), noq,
  noq-proto, noq-udp (1.7.0), netdev 0.48.1, netwatch 0.20.3, tokio-rustls-acme 0.11.0, and noq's
  AES-GCM family to its newer RustCrypto releases (aead 0.6, aes 0.9, aes-gcm 0.11, cipher 0.5, ctr
  0.10, ghash 0.6, inout 0.2, polyval 0.7, universal-hash 0.6, cpubits 0.1). In: ml-kem 0.3.7, kem,
  module-lattice, sha3, shake, keccak, sponge-cursor (all under the tests' relay server, for ring's
  post-quantum group) and tempfile (under tokio-rustls-acme). Out: opaque-debug, sorted-index-buffer.
  `cygnus-core`'s own build (`cargo tree -e normal,build`, default features): 251 crates → 250; none
  of ml-kem, sha3 or tempfile is in it.
- **Alternatives considered**: `cargo update` of everything — refused: it moves crates the release
  does not need, which a review of this change would have to read too.

## R5 — A build with no backend of the transport's own (for the feature that follows)

- **Decision**: none in this refactor; recorded for the feature that makes the backend optional.
- **Findings**: iroh 1.7.0 builds with none of `tls-ring`, `tls-aws-lc-rs` and `tls-ring-ml-kem`
  (its `build.rs` names the case, `with_crypto_provider`); then only `presets::Minimal`, `presets::N0`
  and `tls::default_provider` are missing, and `Builder::crypto_provider` is the one setting an
  endpoint must be given — which cygnus already gives. iroh's own keys for stateless resets and
  tokens come from BLAKE3 (`Blake3HmacKey`) and from the provider's AEAD (`RustlsTokenKey`), not from a
  backend. noq's backend-bound parts (`EndpointConfig::default`, its own client and server
  configurations) are the ones iroh does not use. rustls builds with no backend. What `cygnus-core`
  takes from aws-lc-rs today: its groups and suites by name (`tls/mod.rs`), the rest of its default
  provider (signature schemes, key provider), and the Web PKI's signature schemes for the transport's
  servers (`web_pki_provider`).
