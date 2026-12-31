# Chain

**How a node shows it belongs to a network: links in standard COSE form, each an issuer's signed statement about a key, up to an authority.**

---

## 💡 About

🔗 The transport proves a peer's key; a chain says which authority trusts that key, and for what. A **link** is a COSE_Sign1 message (RFC 9052) over CBOR Web Token claims (RFC 8392): the subject's key in a confirmation claim, the issuer's key, a 16-byte identifier a revocation can name, the roles the subject holds — `member`, `relay`, `issuer`, `lists` — and its groups, for an issuer how many links may follow below it (1 to 3) and which roles and groups it may grant, and a claim of the application's own, `cy-app`. A **chain** is up to four links, leaf first, each one's issuer the next one's subject; a node whose own key is an authority presents none (spec 002).

✍️ The signature is Ed25519 by the issuer's key over COSE's signature structure, whose protected header names EdDSA and the type `cygnus-link-v2`. A signature made for anything else — another protocol, another type, the claims alone — does not verify as a link's; a link cannot be moved under another issuer, since the issuer's key is in what was signed. Every signature is checked strictly, so a key of small order or a malleable signature never passes. A link remembers what its check found, and so does every copy of it: the bytes never change once read, so a chain checked once — by the transport or the members' table — is validated again by the policy at no cost.

📏 cygnus reads links with a strict CBOR reader of its own, in CBOR's deterministic encoding and nothing else: the shortest head for every value, definite lengths, a map's keys in order and once, no floating point, no tag but COSE_Sign1's. Every claim of cygnus's is critical — a claim it does not name refuses the link, a time of validity among them —, every list has its bounds (16 groups of 64 bytes at most), a link is at most 1 024 bytes and a chain 4 096. A link whose issuer is its own subject, a key that names no node ([identity.md](identity.md)), or links that do not follow on are refused before any signature is checked. So one link has one set of bytes: a tested fuzzer changes 100 000 chains and none of them passes.

🔍 Admission checks every link of a received chain on its own — each signature under the issuer it names, with no authority in mind — before any policy sees it (FR-010), so a policy is only shown a sound chain; which authority it must reach, and how deep, is the policy's ([admission.md](admission.md)).

🧗 Validating a chain against an authority walks up from the leaf to the first link the authority signed, within the depth the policy allows — 0 for the authority's own key, 1 for a key it signed, and so on —, and the links above it are not read: a node may present a chain up to its root and still be admitted under an anchor below it. On the way, two rules hold every link to its issuer's:

- **Only an issuer issues.** A key above the leaf, other than the authority, signs a link only if its own link grants it the role `issuer`, and no more links follow below it than its depth (FR-012). A member cannot mint members, by construction.
- **Nothing beyond.** A link grants no role, no group, no grant and no depth beyond what its issuer's link lets it grant; the depth it grants is less than its issuer's (FR-013).

The link the authority signed is bounded by the specification's tables alone. A validated path gives the keys from the leaf to the authority, the identifier of every link on it, and the roles and groups the leaf holds (FR-007).

🧾 A link states no time and never expires: trust in a key ends when a revocation names it or its link ([membership.md](membership.md)), so validating a chain reads no clock.

📜 A chain's text is its **armour**: its bytes in base64 between `-----BEGIN CYGNUS CHAIN-----` and `-----END CYGNUS CHAIN-----`, as PEM's text is. cygnus writes it in lines of 64 characters and reads lines of any length, but refuses any other character, a wrong padding or bits left over after the last byte: one chain, one text. The admission message carries the chain's bytes ([transport.md](transport.md)); a configuration carries its armour ([config.md](config.md)).

📦 The application's claim is bytes the application signs into a link — `cygnus-vpn`'s grants of addresses and routes first among them. cygnus reads none of it: the claim counts toward the link's 1 024 bytes, and the validated path gives back the claim of every link on it, leaf first, as a range of bytes the link already holds, for the application to judge, whether each lies within the one above it included (FR-016). `cygnus-chain` writes it from a `Statement`, and `chain.sh` with `--app <hex>`, the same bytes (FR-017).

🎭 The path gives the roles and groups to the admission policy: the default one, the access rules, selects by them — a rule's chain selector matches only a leaf granted the role its direction asks for, and a peer is admitted into the first group its leaf's link grants ([access.md](access.md)).

---

## 🛠️ Making chains

🔧 `cygnus-core` makes no key and signs no link (constitution, Principle V): the code that validates a chain never makes one. Two makers do, each written apart from it and proven against the other, byte for byte; any tool that signs the same bytes will do.

🐚 `scripts/chain.sh` makes them with openssl — `openssl genpkey` for the keys, `openssl pkeyutl -sign -rawin` for the links — and writes the CBOR itself, in POSIX `sh`:

```bash
sh scripts/chain.sh root  net/root                                          # net/root.key.pem, .pub.pem, .pub
sh scripts/chain.sh issue net/root  net/staff --roles issuer --depth 1 \
    --grant-roles member --grant-groups staff                              # an issuer for the staff
sh scripts/chain.sh issue net/staff net/laptop --groups staff              # a member, by default
sh scripts/chain.sh sign  net/staff node.pub.pem net/phone --groups staff  # a key made on the device itself
sh scripts/chain.sh inspect net/laptop.link                                # its identifier, subject and issuer
sh scripts/chain.sh issue net/root  net/lists --roles lists                # a list key
sh scripts/chain.sh revoke net/lists net/root.pub 1 1 net/revoked \
    --links <an identifier> --keys <a key>                                 # a revocation list, order 1, 1
```

📄 `<out>.pub` is the key as 64 hexadecimal digits — a rule's key, a blacklist's entry —, `<out>.link` the link's bytes in hexadecimal, `<out>.chain` the armour a node presents: its link, then its issuer's chain, and `<out>.revocations` a revocation list's bytes in hexadecimal, signed by the list key with its chain inside ([access.md](access.md)). The script checks no rule: it will write a chain or a list cygnus refuses, which is how the test set gets one broken chain per rule and the lists the policy must refuse.

🦀 `cygnus-chain` makes them in the application's own program, a crate apart that `cygnus-core` never depends on: a `KeyPair` from 32 bytes of the application's backend, read and written as the PKCS #8 openssl writes; a `Signer` — a key pair with the chain it presents, empty for an authority — that issues links and signs revocation lists. It refuses before it signs whatever `cygnus-core` would refuse, each refusal a typed error, and gives a chain only once `cygnus-core` validates it, a list only once a policy of its network would take it (specs 002 FR-014, FR-015; 003 FR-016).

```rust
let root = Signer::new(KeyPair::generate(backend)?, Chain::empty())?;
let issuing = Issuing { depth: 1, roles: vec![Role::Member], groups: vec!["staff".into()] };
let key = KeyPair::generate(backend)?;
let chain = root.issue(backend, key.public_key(), &Statement { roles: vec![Role::Issuer], issuing: Some(issuing), ..Statement::default() })?;
let staff = Signer::new(key, chain)?;                             // an issuer for the staff
let laptop = KeyPair::generate(backend)?;
let chain = staff.issue(backend, laptop.public_key(), &Statement { groups: vec!["staff".into()], ..Statement::member() })?;
let (armour, pem) = (chain.to_text(), laptop.to_pkcs8_pem());   // a member: what chain.sh writes
```

🔁 Its tests make every link, list and key of `chain.sh`'s test set again: the same bytes for the same keys, identifiers and claims, the same text for every key, and a refusal for exactly the chains `cygnus-core` refuses.
