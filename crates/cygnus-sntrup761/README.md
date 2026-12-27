# cygnus-sntrup761

**sntrup761 and X25519 at once — the hybrid OpenSSH also uses — as a key exchange for the backend of a [cygnus](https://github.com/vonmusl/cygnus) application.**

🦢 `cygnus-core` implements no cryptography but the identity's Ed25519: every key exchange is the application's backend's. This crate is one you may put there. `Sntrup761X25519::new(group, random)` is a `cygnus_core::backend::KeyExchange` under the TLS group number you choose — a private-use one, since none is registered; `GROUP`, `0xFE31`, is the one cygnus has used —, drawing its keys from the generator you give it.

🔐 The dialing end's share is a fresh sntrup761 public key followed by a fresh X25519 one (1 190 bytes); the accepting end encapsulates a secret to the first and answers with the ciphertext followed by its own X25519 key (1 071 bytes). The secret is the sntrup761 secret followed by the X25519 one, so reading a session takes breaking both. A peer's X25519 key of small order is refused, as RFC 7748 advises; the sntrup761 crate is pinned to the version checked against NTRU Prime's own known answers.

⚠️ Neither this combiner nor the sntrup761 crate under it has had a public security audit. Each is an *Accepted Deviation* in the [specification](https://github.com/vonmusl/cygnus/tree/master/specs/004-transport), with its safeguard and its way out.

## 🧩 Use

```rust
use cygnus_sntrup761::{Sntrup761X25519, GROUP};

// One for the program, drawing from the generator your backend gives.
static HYBRID: LazyLock<Sntrup761X25519> = LazyLock::new(|| Sntrup761X25519::new(GROUP, &BACKEND));

// Then list `&*HYBRID` among your backend's key exchanges, in the place you rank it.
```

Both ends must list it under the same number. With a peer that does not, the two ends agree another key exchange they both list, or none.

## ⚖️ License

📄 Free software, under the **Mozilla Public License 2.0**. Copyright © 2026 vonmusl.
