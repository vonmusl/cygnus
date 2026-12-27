# Data Model: A backend on AWS-LC

**Plan**: [plan.md](plan.md) · **Contract**: [api.md](contracts/api.md)

| Type | Holds | Made |
|---|---|---|
| `Exchange` | X25519MLKEM768 (`0x11ec`) or X25519 (`0x001d`) | — |
| `Suite` | ChaCha20-Poly1305 (`0x1303`, SHA-256, 32-byte key), AES-256-GCM (`0x1302`, SHA-384, 32), AES-128-GCM (`0x1301`, SHA-256, 16) | — |
| a key exchange object | rustls's group over AWS-LC, given `cygnus-core`'s interface | once for the process |
| a suite object | its number, AEAD, header protection, key schedule, and RFC 9001 §6.6's limits: ChaCha20-Poly1305 no confidentiality limit, 2^36 forgeries; the AES-GCM suites 2^23 packets, 2^52 forgeries | once for the process |
| a key schedule | SHA-256's or SHA-384's digest, HMAC and HKDF | once for the process |
| a Web PKI check | a TLS scheme if a handshake may use it, the key's and the signature's algorithm identifiers, AWS-LC's verifier | once for the process |
| `AwsLc` | its key exchanges and its suites, in order | by `recommended` (once) or `new` |
| `cygnus_core::backend::Refused` | what `new` refuses: `NoKeyExchange`, `NoCipherSuite`, `Twice { what, number }`, `NoInitial` | — |
