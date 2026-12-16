# Identity

**A node is its Ed25519 key, and its names carry the key's own leading bits, as Yggdrasil's addresses do.**

---

## 💡 About

🔑 cygnus takes the private key of an identity from the application — PKCS #8, DER or PEM, as `openssl genpkey -algorithm ed25519` writes it, or the bare 32-byte seed — and never makes one (spec 001, FR-003). The key is held as a signer and wiped from memory when it goes; neither display nor debug formatting writes a byte of it. The transport builds its own key from the same seed, so the key the handshake proves is the identity's.

🧬 The names come from the key exactly as Yggdrasil's do. The key is read as 256 bits; the identifier is a zero bit, the count of the key's leading zero bits in seven bits, then the 112 bits after its first one bit, inverted (FR-005). The address is the prefix octet followed by the identifier; the subnet is the /64 the same octet opens with the next bit set, followed by the count and the next 48 bits; the UUID lays the identifier's bits around the version and variant bits of a version 8 UUID (FR-006 to FR-010). A cygnus address is the one Yggdrasil gives the same key with its first octet, `02`, replaced by the prefix — `fd00:848a:604f:bb7e:4384:65db:8db6:6895` where Yggdrasil writes `200:848a:604f:bb7e:4384:65db:8db6:6895` —, and a cygnus subnet is Yggdrasil's with `03` replaced and the next bit set: `fd80:848a:604f:bb7e::/64`.

🧩 Yggdrasil walks the inverted key bit by bit; cygnus reads the key as two 128-bit numbers, takes the count from their leading zeros, and the 112 bits with one shift and one inversion. It is a fresh implementation of the layout, not a translation of Yggdrasil's code, and its tests hold it to Yggdrasil's own vectors and to a reading of the rule bit by bit.

🔍 An address holds 128 bits and a key 256, so no address is a whole key — not in cygnus, not in Yggdrasil. What a name holds comes back as a partial key: the count of zero bits, a one bit, and the 112 bits of an address or the 48 of a subnet, inverted back — 113 bits or more of the key (FR-011). A whole key found elsewhere, among the peers a node knows or by a lookup, is taken only when it matches them. Taking another node's address takes a key that agrees with it in all those bits: about 2^113 key generations at the least, and twice as many for every leading zero bit the key has.

🧭 The prefix is `fd`, the Unique Local range, unless the configuration names another octet (FR-012): `02` gives Yggdrasil's own addresses, and other octets keep networks apart. An octet whose /8 the Internet already gives a meaning to — `00`, `01`, `20` to `3f`, `fe`, `ff` — is refused, since routing it into a tunnel would take addresses from the host.

🔗 One key in two networks is the same key in both. Whatever octet each network uses, the handshake shows both the same public key, so the two can tell it is one machine; where that matters, a machine takes one identity per network. Hashing the network's root into the address would hide nothing — the key is still in the handshake — and would lose Yggdrasil's addresses and the partial key; what keeps two networks apart on one host is a prefix octet each.

🚫 A key whose first 128 bits are zero names no node: its count would not fit in seven bits. Nobody can hold its private key, so it can only arrive as text or in a link, where it is refused (FR-013); it is still given a name, the count taken as 127, so that an error can name it, and that name's partial key never matches it.

🪪 A public key reads from 64 hexadecimal digits too, refusing a point Ed25519 does not accept or one of small order; and it checks a signature strictly, refusing a non-canonical one, for the links of a chain ([chain.md](chain.md)).

🧭 A name never proves a node: whoever claims one proves it with the key, in the handshake ([transport.md](transport.md)).
