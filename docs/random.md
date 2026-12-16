# Random

**Where every random byte cygnus and its TLS draw comes from, and why the application chooses it.**

---

## 💡 About

🎲 cygnus draws from one place only: the `Random` trait in `crates/cygnus-core/src/random/`, which the application implements and hands over. The operating system's generator is the implementation cygnus ships (`OsRandom`, feature `os-random`, on by default); an application with a generator of its own — hardware, a reviewed construction — plugs it in instead (spec 001, FR-001).

🧯 A draw that fails fails the operation that needed it, and never falls back to another source (FR-002): a handshake whose key share cannot be drawn does not happen.

🔌 The narrowed TLS provider takes the generator as its `secure_random`, so the handshake's randoms and the hybrid's key shares come from it ([tls.md](tls.md)). What the transport draws for itself — connection identifiers, path challenges, its token keys — comes from its own generator, seeded by the operating system: an Accepted Deviation of spec 004 (AD-06).
