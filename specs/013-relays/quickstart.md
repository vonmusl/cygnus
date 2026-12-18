# Quickstart: Relays, the peer's side

**Plan**: [plan.md](plan.md)

## A relay of your own, pinned by its key

The relay's operator makes a key — a member of the network with the role `relay`, or a key of its
own — and a certificate over it, and runs iroh's relay with them:

```sh
sh scripts/chain.sh issue root relay --roles relay   # relay.key.pem, relay.pub, relay.chain
sh scripts/chain.sh cert relay relay.example.net     # relay.crt: self-signed; cygnus reads only its key
iroh-relay --config-path relay.toml                  # cert_mode = "Manual": relay.crt, relay.key.pem
```

Each node names the relay by its URL and key:

```toml
[[relays.home]]
url = "https://relay.example.net"
key = "<relay.pub, 64 hexadecimal digits>"
```

The node is found at that relay. Its record names the relay by its key, and peers that list it as a
dial relay reach the node through it when no direct path answers.

## The network's own relay, announced

A member with the role `relay` runs a relay server. With `cygnus-relay`, it sets `serves` and its
record carries the URL. Every node with a rule such as

```toml
[[access.rules]]
direction = "relay"
peers = ["root:<the network's root>"]
```

takes the relay as a home candidate and a dial relay, with nothing else to write. When the member is
revoked, the relay is left.

## Watching where the node is and how each peer is reached

```rust
let mut events = endpoint.events();
while let Some(event) = events.next().await {
    match event {
        Event::Home(Some(relay)) => println!("found at {}", relay.url),
        Event::Path { key, route: Route::Relay(relay) } => println!("{key} through {}", relay.url),
        Event::Path { key, route: Route::Direct(address) } => println!("{key} direct at {address}"),
        _ => {}
    }
}
```

## The checks

```sh
sh tests/native.sh test relay      # stock relays on loopback, pinned and announced, the move
sh tests/native.sh test silence    # an endpoint with no relay sends nothing
```
