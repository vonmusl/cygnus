# Random

**Where every random byte cygnus and its TLS draw comes from, and why the application chooses it.**

---

## 💡 About

🎲 cygnus draws from one place only: the `Random` trait in `crates/cygnus-core/src/random/`, which the application's cryptographic backend implements ([backend.md](backend.md)). cygnus ships no generator: the operating system's, hardware, a reviewed construction — the choice is the application's, and so is the code (spec 001, FR-001).

🧯 A draw that fails fails the operation that needed it, and never falls back to another source (FR-002): a handshake whose random values cannot be drawn does not happen.

🔌 The TLS provider takes the backend as its `secure_random`, so the handshake's randoms come from it ([tls.md](tls.md)); and the endpoint hands the backend's generator to every key exchange it starts and every share it answers, so an exchange draws its secrets from it and keeps no generator of its own (spec 004, FR-032). `cygnus-sntrup761`'s hybrid and `cygnus-rustcrypto`'s exchanges draw every secret from it; `cygnus-aws-lc`'s X25519 too, while its X25519MLKEM768 draws from AWS-LC's own generator (AD-12).

🪝 What the transport draws for itself — connection identifiers, path challenges, its token and reset keys, the seeds of its random-number library's generators — goes through `getrandom`. A program built with `--cfg getrandom_backend="custom"` defines `__getrandom_v03_custom`, and every such draw calls it: over the application's generator, those bytes are the application's too (FR-046). The flag is the program's to set — a library that sets it sets it for no one else —; `cygnus-rustcrypto`'s page shows the function, and the suite builds a program with it set, in a target of its own, and connects through it (SC-009). What stays the operating system's, through the standard library: the hash tables' keys, the async runtime's scheduling and the retries' jitter, none of which protects a secret (AD-06).
