# Quickstart: The application's cryptography

## Plug a backend into an endpoint

An application writes one type that implements `cygnus_core::backend::Backend` — its key exchanges,
its cipher suites, optionally its Web PKI checks — and `cygnus_core::random::Random`, keeps one value
of it for the whole program, and hands it to `bind`:

```rust
static BACKEND: MyBackend = MyBackend::new();

let endpoint = Endpoint::bind(options, credentials, policy, &BACKEND, ordering).await?;
```

A backend that lacks a piece is refused before anything is bound — `Error::Backend(Refused::NoInitial)`
when `TLS_AES_128_GCM_SHA256` is missing, which QUIC's Initial packets need —; a relay declared under
the Web PKI with a backend that gives no Web PKI check is refused naming its URL.

To offer cygnus's sntrup761 + X25519 hybrid, list it among the backend's key exchanges:

```rust
static HYBRID: LazyLock<Sntrup761X25519> = LazyLock::new(|| Sntrup761X25519::new(GROUP, &BACKEND));
```

The tests' backend, `crates/cygnus-core/tests/backend/mod.rs`, is a complete example over AWS-LC: it is
test code, never built into the library.

## Check it

```sh
sh tests/run.sh contracts             # SC-004: no backend crate or feature outside development
sh tests/native.sh test backend       # the check, and endpoints bound on a backend
sh tests/native.sh test tls           # the adapters, against RFC 9001's vectors and AWS-LC's own suites
sh tests/native.sh test transport     # handshakes, the orders, the refusals at bind
sh tests/native.sh test the_pinned_crate_gives_ntru_primes_known_answers   # the hybrid's known answers
mise run test && mise run clippy && mise run lint
```

And by hand, that a default build compiles no backend:

```sh
CARGO_HOME=$PWD/.build/test/cargo cargo tree --offline -p cygnus-core -e normal --target all -i aws-lc-rs
# warning: nothing to print.
```
