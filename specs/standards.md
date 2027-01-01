# Normative References

**The catalogue of standards, protocol specifications and technical references cygnus's specifications cite — one entry per document, with the identifier used in citations, the reference edition, what it governs here, how the text is obtained and the name of the file the text is looked for in.**

---

## 📐 How this catalogue is used

🔖 Every specification in `specs/` cites a standard by the **identifier** in the first column, followed by the clause: `[RFC-8439] §2.8`, `[RFC-9000] §10.1`. An identifier that is not in this file cannot appear in a specification — whoever needs a new reference first adds its row here.

📁 The texts **are not in the repository**: many are under copyright. They are read from the folder named by the environment variable **`CYGNUS_STANDARDS_DIR`**, and the **File** column gives the exact name expected inside it. Papers and project documents live in its `literature/` subfolder.

⚠️ A clause is cited as verified only when it was checked against the full text. When the file is not in the folder, or the text is paid, the citation carries the mark **`(clause not verified)`** in the specification itself. A paid text is never asked for: it is cited from public material.

🏷️ In the **Access** column: **paid** is sold by the publisher named; **free** is published in full by the publisher itself or by the authors; **draft** is an IETF working document, free and without an RFC number yet.

---

## 🔐 Cryptography — Bernstein's primitives first

🥇 **cygnus's preference in cryptography is for Daniel J. Bernstein's primitives** — the **ChaCha20** stream cipher, the **Poly1305** authenticator, the **X25519** key exchange, the **Ed25519** signatures and the post-quantum **sntrup761** encapsulation (NTRU Prime). Where there is a choice, his primitive wins over one designed by **NIST** or the **NSA**. The public record behind that trust is in this section: a random number generator designed by the NSA and standardized by NIST carried a back door ([LIT-DUAL-EC]), and NIST's elliptic curves grow from seeds that were never explained, while every constant of Curve25519 is justified ([LIT-SAFECURVES]).

📚 **NIST** documents stay in this catalogue for **practice** — key management, controls, secure development —, and never to choose an algorithm.

| ID | Document | Edition | Governs here | Access | File |
|---|---|---|---|---|---|
| `DJB-CHACHA` | D. J. Bernstein — *ChaCha, a variant of Salsa20* | 2008-01-28 | The stream cipher of every connection | free (author) | `literature/PAPER-ChaCha-Bernstein-2008.pdf` |
| `DJB-POLY1305` | D. J. Bernstein — *The Poly1305-AES message-authentication code* | 2005-03-29 | The one-time authenticator that goes with the cipher | free (author) | `literature/PAPER-Poly1305-Bernstein-2005.pdf` |
| `DJB-CURVE25519` | D. J. Bernstein — *Curve25519: new Diffie-Hellman speed records* | 2006-02-09 | The classical half of the key exchange | free (author) | `literature/PAPER-Curve25519-Bernstein-2006.pdf` |
| `DJB-ED25519` | D. J. Bernstein, N. Duif, T. Lange, P. Schwabe, B.-Y. Yang — *High-speed high-security signatures* | 2011-09-26 | Every node key, and the signatures of every certificate | free (authors) | `literature/PAPER-Ed25519-Bernstein-2011.pdf` |
| `NTRU-PRIME` | D. J. Bernstein et al. — *NTRU Prime: round 3* | 2020-10-07 | The post-quantum sntrup761 encapsulation | free (authors) | `NTRU-Prime-spec-20201007.pdf` |
| `SNTRUP761` | S. Josefsson — *Streamlined NTRU Prime sntrup761* (draft-josefsson-ntruprime-streamlined-00) | 2023 | The sntrup761 algorithm described as a protocol specification | draft (IETF) | `draft-josefsson-ntruprime-streamlined-00.txt` |
| `SNTRUP-SSH` | M. Friedl, J. Mojzis, S. Josefsson — *Secure Shell Key Exchange Method Using Hybrid Streamlined NTRU Prime sntrup761 and X25519 with SHA-512* (draft-ietf-sshm-ntruprime-ssh-03) | 2025 | The model of the sntrup761 + X25519 hybrid: the two secrets combined into one | draft (IETF) | `draft-ietf-sshm-ntruprime-ssh-03.txt` |
| `FIPS-203` | NIST FIPS 203 — *Module-Lattice-Based Key-Encapsulation Mechanism Standard* (ML-KEM) | 2024-08-13 | The post-quantum half of cygnus's default key exchange, ML-KEM-768: chosen by the maintainer for the public analysis it has had and the verified implementation it has, never for its endorsement | free (NIST) | `NIST-FIPS-203.pdf` |
| `TLS-MLKEM` | K. Kwiatkowski, P. Kampanakis, B. Westerbaan, D. Stebila — *Post-quantum hybrid ECDHE-MLKEM Key Agreement for TLSv1.3*, Internet-Draft (draft-ietf-tls-ecdhe-mlkem) | draft, read as current | The X25519MLKEM768 group: its number, 0x11EC, and how its shares and secret are laid out | draft (IETF) | `draft-ietf-tls-ecdhe-mlkem.txt` |
| `LIT-AWS-LC` | AWS — *AWS-LC* and *aws-lc-rs*, project documentation; NIST CMVP certificate 5314 (AWS-LC 3 Cryptographic Module) | 2026 | The backend `cygnus-aws-lc` offers an application, and the one cygnus's own tests run on — never a default —: its ML-KEM from mlkem-native, formally verified, and its FIPS 140-3 validation | free (online: aws.github.io/aws-lc-rs, csrc.nist.gov) | — |
| `LIT-RUSTCRYPTO` | The RustCrypto project — *ml-kem*, *curve25519-dalek*, *chacha20poly1305*, *aes-gcm*, *chacha20*, *aes*, *sha2*, *hmac*, *hkdf*, project documentation; NCC Group's audit of its AEADs and ciphers | 2026 | Every primitive of `cygnus-rustcrypto`, in Rust alone, and cygnus's choice for a program with no standard library: the AEADs and ciphers audited once by NCC Group, a large part of curve25519-dalek formally verified; ML-KEM, SHA-2, HMAC and HKDF without a public audit — ml-kem says it was never independently audited | free (online: github.com/RustCrypto, github.com/dalek-cryptography) | — |
| `LIT-GETRANDOM` | The rust-random project — *getrandom*, project documentation, version 0.4 | 2026 | The one hook through which a program feeds the transport's own random draws from its generator: the custom backend, set when the program is built | free (online: docs.rs/getrandom) | — |
| `RFC-8439` | RFC 8439 — *ChaCha20 and Poly1305 for IETF Protocols* | 2018 | The ChaCha20-Poly1305 AEAD construction | free (IETF) | `RFC-8439.txt` |
| `RFC-7748` | RFC 7748 — *Elliptic Curves for Security* | 2016 | The X25519 function | free (IETF) | `RFC-7748.txt` |
| `RFC-8032` | RFC 8032 — *Edwards-Curve Digital Signature Algorithm (EdDSA)* | 2017 | Ed25519 | free (IETF) | `RFC-8032.txt` |
| `BLAKE3` | J. O'Connor, J.-P. Aumasson, S. Neves, Z. Wilcox-O'Hearn — *BLAKE3: one function, fast everywhere* | version 20211102 | Hashing, key derivation and keyed hashing — its compression function is ChaCha's quarter round | free (authors) | `BLAKE3-spec.pdf` |
| `RFC-4086` | RFC 4086 — *Randomness Requirements for Security* | 2005 | Where the random bytes of keys, nonces and identifiers come from | free (IETF) | `RFC-4086.txt` |
| `RFC-5869` | RFC 5869 — *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)* | 2010 | The key derivation of every TLS 1.3 key schedule a backend gives, and its known answers | free (IETF) | `RFC-5869.txt` |
| `LIT-DUAL-EC` | D. J. Bernstein, T. Lange, R. Niederhagen — *Dual EC: A Standardized Back Door* | 2015-07-31 | The documented reason for preferring Bernstein over NIST and the NSA | free (authors) | `literature/PAPER-Dual-EC-Bernstein-Lange-Niederhagen-2015.pdf` |
| `LIT-SAFECURVES` | D. J. Bernstein, T. Lange — *SafeCurves: choosing safe curves for elliptic-curve cryptography* | site, read on 2026-10-14 | Rigid constants: why Curve25519 and not NIST's curves | free (authors) | `literature/SAFECURVES-index.html`, `literature/SAFECURVES-rigid.html` |

---

## 🔗 Transport, TLS and QUIC

🛰️ **cygnus is built on iroh: every connection is QUIC whose handshake is mutual TLS 1.3**, with one preferred cipher suite, one key-exchange group and one signature scheme. These are the documents that define what crosses the wire.

| ID | Document | Edition | Governs here | Access | File |
|---|---|---|---|---|---|
| `RFC-8446` | RFC 8446 — *The Transport Layer Security (TLS) Protocol Version 1.3* | 2018 | The version, the suite, the key-exchange group and the mutual authentication of every connection | free (IETF) | `RFC-8446.txt` |
| `RFC-9325` | RFC 9325 (BCP 195) — *Recommendations for Secure Use of TLS and DTLS* | 2022 | The practice of configuring TLS | free (IETF) | `RFC-9325.txt` |
| `RFC-7250` | RFC 7250 — *Using Raw Public Keys in Transport Layer Security (TLS) and Datagram Transport Layer Security (DTLS)* | 2014 | The handshake in which each end proves its Ed25519 key without a certificate, before its chain is judged | free (IETF) | `RFC-7250.txt` |
| `RFC-7301` | RFC 7301 — *Transport Layer Security (TLS) Application-Layer Protocol Negotiation Extension* | 2014 | The application protocol every use names, and the refusal of a peer that does not speak it | free (IETF) | `RFC-7301.txt` |
| `RFC-9000` | RFC 9000 — *QUIC: A UDP-Based Multiplexed and Secure Transport* | 2021 | Streams and their limits, connection IDs, idle timeout, stateless reset, address validation | free (IETF) | `RFC-9000.txt` |
| `RFC-9001` | RFC 9001 — *Using TLS to Secure QUIC* | 2021 | TLS inside QUIC: what the handshake keys protect, and what keys from public values protect — the Initial and Retry packets —, the cipher exception of the constitution | free (IETF) | `RFC-9001.txt` |
| `RFC-9002` | RFC 9002 — *QUIC Loss Detection and Congestion Control* | 2021 | The round trip a dial's loss recovery starts from — the previous connection's over the same network, or 333 ms —, and the timer granularity below which none is taken | free (IETF) | `RFC-9002.txt` |
| `RFC-9287` | RFC 9287 — *Greasing the QUIC Bit* | 2022 | The grease of the fixed bit, which cygnus never announces, so that every packet of its connections keeps the bit set | free (IETF) | `RFC-9287.txt` |
| `RFC-9221` | RFC 9221 — *An Unreliable Datagram Extension to QUIC* | 2022 | The datagrams that carry tunnelled packets, with no retransmission | free (IETF) | `RFC-9221.txt` |
| `RFC-9308` | RFC 9308 — *Applicability of the QUIC Transport Protocol* | 2022 | The share of networks that block UDP, which relays answer; how an application maps its data onto QUIC — in order on one stream, large and independent on a stream of its own, read as it comes (§4.4), datagrams not flow-controlled (§15) | free (IETF) | `RFC-9308.txt` |
| `RFC-8085` | RFC 8085 (BCP 145) — *UDP Usage Guidelines* | 2017 | Keep-alive pacing for NAT bindings; what an application does with an ICMP error — checked against what it sent, never a reason to abort on its own | free (IETF) | `RFC-8085.txt` |
| `RFC-6887` | RFC 6887 — *Port Control Protocol (PCP)* | 2013 | Asking the local router to map the endpoint's port, so that a node behind it can be dialed | free (IETF) | `RFC-6887.txt` |
| `RFC-4787` | RFC 4787 (BCP 127) — *Network Address Translation (NAT) Behavioral Requirements for Unicast UDP* | 2007 | The kinds of NAT the simulated networks build — their mapping, their filtering, their binding timeouts —, against which hole punching and keep-alives are proven | free (IETF) | `RFC-4787.txt` |
| `LIT-PATCHBAY` | n0 — *patchbay*, project documentation: routers, NATs, firewalls and links built of Linux network namespaces | 0.8.0, 2026 | The simulated networks the test suite runs cygnus in | free (online: n0-computer.github.io/patchbay) | — |
| `LIT-IROH` | n0 — *iroh*, project documentation: dialing by key, direct connections first, relays as fallback | 1.7.0, 2026 | The transport cygnus is built on: every connection, dialing by key, the direct path first | free (online: docs.iroh.computer) | — |

---

## 🪪 Certificates and identifiers

📜 **Identity is an Ed25519 key, proven by a chain of links in COSE and CBOR Web Token form**, and named by the key's own leading bits — as an identifier, a UUID and an IPv6 address.

| ID | Document | Edition | Governs here | Access | File |
|---|---|---|---|---|---|
| `RFC-5958` | RFC 5958 — *Asymmetric Key Packages* | 2010 | A root's private key in its file: the PKCS #8 structure openssl writes | free (IETF) | `RFC-5958.txt` |
| `RFC-8410` | RFC 8410 — *Algorithm Identifiers for Ed25519, Ed448, X25519, and X448 for Use in the Internet X.509 Public Key Infrastructure* | 2018 | The algorithm identifier and the private key's form of an Ed25519 key in PKCS #8, as `cygnus-chain` writes and reads it | free (IETF) | `RFC-8410.txt` |
| `RFC-4648` | RFC 4648 — *The Base16, Base32, and Base64 Data Encodings* | 2006 | The base64 of a chain's text armour | free (IETF) | `RFC-4648.txt` |
| `RFC-7468` | RFC 7468 — *Textual Encodings of PKIX, PKCS, and CMS Structures* | 2015 | The PEM text of an identity's private key, and the lines of a chain's text armour | free (IETF) | `RFC-7468.txt` |
| `RFC-9562` | RFC 9562 — *Universally Unique IDentifiers (UUIDs)* | 2024 | The version 8 UUID `cygnus-vpn` gives a public key, and its `urn:uuid:` form | free (IETF) | `RFC-9562.txt` |
| `RFC-9052` | RFC 9052 — *CBOR Object Signing and Encryption (COSE): Structures and Process* | 2022 | The envelope of a chain's link, of a revocation list and of a member's record: the COSE_Sign1 message, its headers and the bytes its signature covers | free (IETF) | `RFC-9052.txt` |
| `RFC-9053` | RFC 9053 — *CBOR Object Signing and Encryption (COSE): Initial Algorithms* | 2022 | EdDSA with Ed25519 in COSE, and the key type and curve of an Ed25519 COSE key | free (IETF) | `RFC-9053.txt` |
| `RFC-8392` | RFC 8392 — *CBOR Web Token (CWT)* | 2018 | The claims of a link and of a revocation list: a link's identifier, the private claims named by text | free (IETF) | `RFC-8392.txt` |
| `RFC-8747` | RFC 8747 — *Proof-of-Possession Key Semantics for CBOR Web Tokens (CWTs)* | 2020 | The claim that binds a link to its subject's key | free (IETF) | `RFC-8747.txt` |
| `RFC-8949` | RFC 8949 — *Concise Binary Object Representation (CBOR)* | 2020 | The encoding of links, chains, revocation lists and records, in its deterministic form | free (IETF) | `RFC-8949.txt` |
| `RFC-9596` | RFC 9596 — *CBOR Object Signing and Encryption (COSE) "typ" (type) Header Parameter* | 2024 | The type that names a cygnus link, revocation list or record in its protected header, so that a signature made for anything else never passes as one | free (IETF) | `RFC-9596.txt` |
| `RFC-5280` | RFC 5280 — *Internet X.509 Public Key Infrastructure Certificate and Certificate Revocation List (CRL) Profile* | 2008 | Not used: cygnus has no X.509. Its path validation is the design cygnus's own chain validation answers, rule for rule, for the failures X.509 implementations have had | free (IETF) | `RFC-5280.txt` |
| `LIT-YGGDRASIL-ADDRESS` | yggdrasil-go — `src/address/address.go`: `AddrForKey`, `SubnetForKey`, `GetKey` (LGPLv3; read, not copied) | commit `2c7f050`, 2026-10-24 | The derivation of a node's identifier, address, subnet and partial key from its key: the count of leading bits, the bits after the first one, inverted | free (online: github.com/yggdrasil-network/yggdrasil-go) | — |

---

## 🌐 IPv6 addressing

🧭 **A node's address is its identifier under a prefix octet**: the Unique Local range by default, followed by the key's own leading bits.

| ID | Document | Edition | Governs here | Access | File |
|---|---|---|---|---|---|
| `RFC-4193` | RFC 4193 — *Unique Local IPv6 Unicast Addresses* | 2005 | The fd00::/8 range a node's address and subnet live in by default | free (IETF) | `RFC-4193.txt` |
| `RFC-4291` | RFC 4291 — *IP Version 6 Addressing Architecture* | 2006 | The text form and the structure of an IPv6 address and of a prefix, and the ranges already assigned a meaning that a configured prefix may not take | free (IETF) | `RFC-4291.txt` |
| `RFC-4632` | RFC 4632 — *Classless Inter-domain Routing (CIDR): The Internet Address Assignment and Aggregation Plan* | 2006 | The text form of an IPv4 network, an address and a prefix length, in an access rule's `underlay` | free (IETF) | `RFC-4632.txt` |
| `RFC-8200` | RFC 8200 — *Internet Protocol, Version 6 (IPv6) Specification* | 2017 | The packet the tunnel carries: its header, source and destination, and the minimum link MTU | free (IETF) | `RFC-8200.txt` |
| `RFC-4443` | RFC 4443 — *Internet Control Message Protocol (ICMPv6) for the Internet Protocol Version 6 (IPv6) Specification* | 2006 | What the tunnel answers a packet too big for the path, or sent where no rule lets it go; the destination unreachable a datagram sent over IPv6 may bring back, which the transport ends nothing for | free (IETF) | `RFC-4443.txt` |

---

## 🧱 Packets, the tunnel and its firewall

🧱 **`cygnus-vpn` carries IP packets between its members, and filters them**: IPv4 between the addresses a network grants, the answers a router owes for a packet too big or refused, and the flows a stateful firewall tracks and how long each may stay idle.

| ID | Document | Edition | Governs here | Access | File |
|---|---|---|---|---|---|
| `RFC-791` | RFC 791 — *Internet Protocol* | 1981 | The IPv4 packet the tunnel carries between granted addresses, and its fragmentation | free (IETF) | `RFC-791.txt` |
| `RFC-792` | RFC 792 — *Internet Control Message Protocol* | 1981 | The destination unreachable a datagram sent over IPv4 may bring back, which the transport ends nothing for | free (IETF) | `RFC-792.txt` |
| `RFC-1191` | RFC 1191 — *Path MTU Discovery* | 1990 | The ICMP answer, with the next hop's MTU, to an IPv4 packet too big that may not be fragmented | free (IETF) | `RFC-1191.txt` |
| `RFC-1812` | RFC 1812 — *Requirements for IP Version 4 Routers* | 1995 | The ICMP code a router answers with when it filters a packet: communication administratively prohibited | free (IETF) | `RFC-1812.txt` |
| `RFC-6092` | RFC 6092 — *Recommended Simple Security Capabilities in Customer Premises Equipment (CPE) for Providing Residential IPv6 Internet Service* (Informational) | 2011 | A stateful filter's flows: how long each protocol's may stay idle at the least, how a flow is refreshed, the ICMP errors that belong to it | free (IETF) | `RFC-6092.txt` |
| `RFC-9293` | RFC 9293 — *Transmission Control Protocol (TCP)* | 2022 | The reset that answers a segment the firewall refuses | free (IETF) | `RFC-9293.txt` |

---

## 🛡️ Security practice

🧰 **Practice, not algorithms**: how keys are managed, which controls a networked component keeps, and how its software is developed.

| ID | Document | Edition | Governs here | Access | File |
|---|---|---|---|---|---|
| `ETSI-303-645` | ETSI EN 303 645 — *Cyber Security for Consumer Internet of Things: Baseline Requirements* | v3.1.3, 2024 | Stored security parameters, secure communication, input validation, resilience | free (ETSI) | `ETSI-EN-303-645-v3.1.3.pdf` |
| `NIST-800-53` | NIST SP 800-53 — *Security and Privacy Controls* | rev. 5 | Control catalogue: SC-5, SC-8, SC-12, SC-13, SC-23, SI-10, SI-11 | free (NIST) | `NIST-SP-800-53r5.pdf` |
| `NIST-800-57` | NIST SP 800-57 Part 1 — *Recommendation for Key Management* | rev. 5, 2020 | Key management practice: separation by purpose, derivation, lifetime | free (NIST) | `NIST-SP-800-57pt1r5.pdf` |
| `NIST-800-218` | NIST SP 800-218 — *Secure Software Development Framework (SSDF)* | 1.1, 2022 | Third-party dependencies and the software supply chain | free (NIST) | `NIST-SP-800-218.pdf` |

---

## 🐾 Inspiration

🌍 **cygnus is inspired by Yggdrasil**, and by ironwood, the routing library under it; **`cygnus-vpn` follows Nebula**, Slack's overlay network, wherever the constitution does not ask otherwise. All three are cited for design, not compliance: where an idea is taken from them, the specification says so and cites it. Nebula's license, MIT, lets its code be taken as well, its notice kept beside it.

| ID | Document | Edition | Governs here | Access | File |
|---|---|---|---|---|---|
| `LIT-YGGDRASIL` | Yggdrasil Network — project documentation and whitepaper: addresses derived from keys, the TUN interface | site, read on 2026-11-29 | The idea of an IPv6 address that carries a key's own leading bits, found back to the whole key by a lookup among nodes, and of a tunnel that carries it | free (online: yggdrasil-network.github.io) | — |
| `LIT-IRONWOOD` | ironwood — the routing library under Yggdrasil: `network/router.go`, `network/bloomfilter.go`, `network/pathfinder.go` (MPL-2.0; read for the design, not copied) | commit `0712ecc`, 2026-10-23 | The lookup among nodes: a tree rooted at the lowest key, a filter per link of what lies behind it, and a lookup that follows only the links whose filter holds what it seeks | free (online: github.com/Arceliar/ironwood) | — |
| `LIT-NEBULA` | Nebula — Slack's overlay network (MIT): its documentation — `config/firewall`, `config/pki`, `config/lighthouse`, `config/relay`, `config/tun` — and its source, the firewall, the certificates and the tunnel | v1.12.0, 2026-10-29 | `cygnus-vpn`'s model: a firewall over the identities a chain proves, with flows it tracks; addresses and routes a network grants its members; the tunnel device and the packets that cross it | free (online: nebula.defined.net, github.com/slackhq/nebula) | — |

---

## 🧩 The family

🧩 **cygnus has two siblings**, free software under the same philosophy: merkv, a replicated key-value store, and egregora, an overlay. `cygnus-core` depends on neither; `cygnus-vpn` builds its members' table on both. They are cited for what `cygnus-vpn` takes from them.

| ID | Document | Edition | Governs here | Access | File |
|---|---|---|---|---|---|
| `LIT-MERKV` | merkv — *Mesh Embedded Replicated Key-Value*, the family's replicated store: specification and constitution (github.com/vonmusl/merkv) | master, 2026 | The store `cygnus-vpn` keeps each network's records and revocation lists in, replicated among its members by exchanging only what differs | free (online: github.com/vonmusl/merkv) | — |
| `LIT-EGREGORA` | egregora — the family's overlay: specification and constitution (github.com/vonmusl/egregora) | master, 2026 | The overlay `cygnus-vpn` carries the replicated records over, on admitted connections, checking each message before it relays it | free (online: github.com/vonmusl/egregora) | — |
