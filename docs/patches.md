# Patches

**The changes cygnus makes, in the open, to crates it takes from crates.io.**

---

## 💡 About

🩹 A crate that stops cygnus from meeting its constitution is patched in the repository (constitution, Principle XI). `patches/<name>-<version>/` holds the release's SHA-256, as crates.io's index records it, and the patches, applied in the order of their names; `scripts/patched.sh` downloads each release, refuses a checksum that differs, unpacks it into `.build/patched/` and applies the patches, refusing one that does not apply. The workspace's `[patch.crates-io]` points at those folders, so the script runs before any cargo command — `tests/native.sh` runs it in its networked step. Each patch is an Accepted Deviation of the specification that needs it, dropped once the crate carries an equivalent change.

| Patch | What it does | Why |
|---|---|---|
| `iroh-1.5.0/0001-quic-initial-suite`, `iroh-relay-1.5.0/0001-quic-initial-suite` | QUIC's Initial packets take AES-128-GCM from the backend's provider when cygnus's offers none | the release takes the Initial cipher only from the negotiable suites; cygnus's default leaves AES-128-GCM out (spec 004, FR-002, AD-05) |
| `iroh-1.5.0/0002-session-resumption` | `Builder::session_resumption(false)`: no ticket kept or issued, no early data sent or accepted | the release always issues tickets and accepts early data when it accepts a connection; cygnus resumes nothing (FR-006, AD-05) |
| `iroh-1.5.0/0003-ca-crypto-provider` | `Builder::ca_crypto_provider`: the TLS to relays, their address discovery and DNS over HTTPS takes a provider of its own | the release takes one provider for peers and servers alike; cygnus checks peers by Ed25519 alone and servers by the Web PKI (FR-034, AD-05) |
| `iroh-1.5.0/0004-server-order`, `rustls-0.23.46/0001-server-group-order` | The accepting endpoint agrees the cipher suite and the key exchange group in its own order | rustls's server follows the dialer's order for the group; a cygnus node serves ML-KEM first whatever the dialer ranks first (FR-002, AD-05) |

✅ cygnus's own tests show them on every run: connections whose suites leave AES-128-GCM out, no second connection able to start with early data, and the accepting end's first choice agreed over the dialer's. The servers' provider is shown by its contents; relays themselves come with their own feature.
