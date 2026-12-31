# cygnus-aws-lc

**A cryptographic backend for a [cygnus](https://github.com/vonmusl/cygnus) application on AWS-LC: what cygnus recommends, and nothing else.**

🦢 `cygnus-core` implements no cryptography but the identity's Ed25519: every key exchange, cipher suite, hash, Web PKI check and random byte comes from the backend the application hands to each endpoint, and cygnus ships no default. This crate is one backend you may take whole, or take apart.

| What | Offered |
|---|---|
| Key exchanges | X25519MLKEM768 (`0x11ec`), X25519 (`0x001d`) |
| Cipher suites | ChaCha20-Poly1305 (`0x1303`), AES-256-GCM (`0x1302`), AES-128-GCM (`0x1301`) |
| The Web PKI | every signature check of AWS-LC's that rustls's Web PKI table holds, for the relays' certificates |
| Random bytes | AWS-LC's generator |

🔐 Post-quantum first, always beside a classical half; Bernstein's cipher first, then a 256-bit key; AES-128-GCM last, since QUIC protects its Initial packets with it and every backend must give it. AWS-LC is a FIPS 140-3 validated module whose ML-KEM is formally verified; X25519MLKEM768's combination of its halves is rustls's, over AWS-LC. The crate writes no primitive and no construction of its own.

🎲 X25519's private key is drawn from the generator the endpoint hands the exchange — your backend's. X25519MLKEM768's secrets come from AWS-LC's own generator whatever it is handed: aws-lc-rs builds ML-KEM keys and encapsulations from no other (an *Accepted Deviation*, AD-12 of the [specification](https://github.com/vonmusl/cygnus/tree/master/specs/004-transport)). For every secret drawn from a generator of your own, list X25519 alone, or take `cygnus-rustcrypto`.

## 🧩 Use

```rust
use cygnus_aws_lc::{AwsLc, Exchange, Suite};

// The profile: the key exchanges and the suites in the order above, one for the program.
let backend: &'static AwsLc = AwsLc::recommended();

// Or lists of your own, in your order, kept for the program as `Endpoint::bind` asks.
let own = AwsLc::new(&[Exchange::X25519], &[Suite::Aes256Gcm, Suite::Aes128Gcm])?;
let own: &'static AwsLc = Box::leak(Box::new(own));
```

`AwsLc::new` refuses, with `cygnus-core`'s own `backend::Refused`, a list that is empty, names a piece twice, or leaves out `Suite::Aes128Gcm`. To mix in a key exchange or a suite of your own — the sntrup761 hybrid of `cygnus-sntrup761`, say —, write a backend of your own type and take the pieces from here: `Exchange::get`, `Suite::get`, `web_pki()` and `Generator`.

🧭 Nothing here is a default: an application that does not name this crate never compiles AWS-LC, and one that cannot build it — a microcontroller, a build held to another library — writes its backend against the same interfaces.

## ⚖️ License

📄 Free software, under the **Mozilla Public License 2.0**. Copyright © 2026 vonmusl.
