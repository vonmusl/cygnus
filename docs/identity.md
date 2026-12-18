# Identity

**A node is its Ed25519 key — 32 bytes — and nothing else.**

---

## 💡 About

🔑 cygnus takes the private key of an identity from the application — PKCS #8, DER or PEM, as `openssl genpkey -algorithm ed25519` writes it, or the bare 32-byte seed — and never makes one (spec 001, FR-003). The key is held as a signer and wiped from memory when it goes; neither display nor debug formatting writes a byte of it (FR-004). The transport builds its own key from the same seed, so the key the handshake proves is the identity's.

🪪 A node's one name is its public key (FR-014). `PublicKey` is its 32 bytes and nothing more — a `#[repr(transparent)]` wrapper over `[u8; 32]`, converted to and from those bytes for free —, and it is held, compared, sorted and carried as those bytes in every structure cygnus gives: a peer, a link, a list, a record, the members' table, every event and every error. Where a person reads or writes a key — a configuration file, a log line, an error's text — it is 64 lowercase hexadecimal digits, the whole key, never a part of it.

🚫 `cygnus-core` derives no other name from a key: no identifier, no address, no subnet, no UUID, and it maps no key to an address. A name of that kind belongs to the application that wants one — the VPN gives every key an IPv6 address of its own, in `cygnus-vpn` ([address.md](address.md)) —, and whatever an application calls a node, `cygnus-core` dials, admits, judges, revokes and finds it by its key. The addresses `cygnus-core` does hold are the underlay's — where a peer is reached, a locator, a relay's URL —, never who it is.

📖 A public key reads from its 32 bytes or from 64 hexadecimal digits, upper or lower case, refusing another length, a character that is not a digit, a point Ed25519 does not accept, or one of small order (spec 002, FR-001); and it checks a signature strictly, refusing a non-canonical one, for the links of a chain ([chain.md](chain.md)). Every failure is a typed error saying what was read and why it was refused (FR-009).

🔗 One key in two networks is the same key in both: the handshake shows both the same public key, so the two can tell it is one machine. Where that matters, a machine takes one identity per network.

🧭 A key is proven, never claimed: whoever names one proves it with the private key, in the handshake ([transport.md](transport.md)).
