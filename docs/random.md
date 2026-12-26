# Random

**Where every random byte cygnus and its TLS draw comes from, and why the application chooses it.**

---

## 💡 About

🎲 cygnus draws from one place only: the `Random` trait in `crates/cygnus-core/src/random/`, which the application's cryptographic backend implements ([backend.md](backend.md)). cygnus ships no generator: the operating system's, hardware, a reviewed construction — the choice is the application's, and so is the code (spec 001, FR-001).

🧯 A draw that fails fails the operation that needed it, and never falls back to another source (FR-002): a handshake whose random values cannot be drawn does not happen.

🔌 The TLS provider takes the backend as its `secure_random`, so the handshake's randoms come from it ([tls.md](tls.md)); the backend's key exchanges draw their keys from whatever generator it gives them — `cygnus-sntrup761`'s hybrid takes one when it is built. What the transport draws for itself — connection identifiers, path challenges, its token keys — comes from its own generator, seeded by the operating system: an Accepted Deviation of spec 004 (AD-06), until cygnus's own client replaces the transport.
