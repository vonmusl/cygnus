# cygnus-chain

**The maker of [cygnus](https://github.com/vonmusl/cygnus)'s chains: Ed25519 key pairs, links and revocation lists, each checked by `cygnus-core` before you get it.**

🦢 cygnus admits a peer by the chain of signed links it presents, from its key up to a key the network trusts. The format is cygnus's own — COSE_Sign1 messages carrying CBOR claims, no X.509 —, so its maker lives right beside it, in a crate of its own. `cygnus-core` validates chains and makes none, and never depends on this crate. What this crate makes is byte for byte what the repository's `scripts/chain.sh` makes with openssl for the same keys, identifiers and claims: the tests remake every link, list and key of the script's test set and compare.

| What | How |
|---|---|
| A key pair | `KeyPair::generate` from 32 bytes of your backend's generator, or `KeyPair::from_seed`; read and written as PKCS #8 in PEM, exactly as openssl writes it |
| A link | `Signer::issue`: a signer — a key pair with the chain it presents, empty for an authority — signs a subject's key with a `Statement` of roles, groups, for an issuer what it may grant, and a claim of the application's own, which `cygnus-core` carries and gives back with the validated chain |
| A revocation list | `Signer::revoke`: a signer holding the role `lists` signs `Revocations` for its network; a list of no entry ends what it revoked before |

🔐 Before it signs, it refuses whatever `cygnus-core` would refuse — a role twice, a group too long, a depth out of bounds, a grant beyond the issuer's own, an entry on the signer's own path —, each as a typed error that says what. Then it hands you a chain only once `cygnus-core` validates it against the key at its top, and a list only once a policy of its network would take it. Signatures are the identity's Ed25519 (ed25519-dalek), deterministic; every random byte comes from your backend. It keeps nothing and writes no file: you store keys, chains and lists where you choose.

## 🧩 Use

```rust
use cygnus_chain::{Issuing, KeyPair, Revocations, Signer, Statement};
use cygnus_core::chain::{Chain, Role};
use cygnus_core::order::Order;

// The network's root: an authority, so its chain is empty.
let root = Signer::new(KeyPair::generate(backend)?, Chain::empty())?;

// An issuer below it, which may issue members of staff one link below its own.
let issuing = Issuing { depth: 1, roles: vec![Role::Member], groups: vec!["staff".into()] };
let key = KeyPair::generate(backend)?;
let chain = root.issue(backend, key.public_key(), &Statement { roles: vec![Role::Issuer], issuing: Some(issuing), ..Statement::default() })?;
let anchor = Signer::new(key, chain)?;

// A member of staff: the chain it presents, and its private key, to keep.
let node = KeyPair::generate(backend)?;
let chain = anchor.issue(backend, node.public_key(), &Statement { groups: vec!["staff".into()], ..Statement::member() })?;
let (armour, pem) = (chain.to_text(), node.to_pkcs8_pem());

// A key of the role lists revokes the issuer's link.
let key = KeyPair::generate(backend)?;
let chain = root.issue(backend, key.public_key(), &Statement { roles: vec![Role::Lists], ..Statement::default() })?;
let lists = Signer::new(key, chain)?;
let list = lists.revoke(&Revocations { network: root.key().public_key(), order: Order { epoch: 1, count: 0 }, keys: vec![], links: vec![anchor.chain().links()[0].id()] })?;
```

`backend` is your application's cryptographic backend — any `cygnus_core::random::Random`, such as `cygnus-aws-lc`'s. The bytes and the rules are specified in the repository's `specs/002-chains` and `specs/003-membership`.

## ⚖️ License

MPL-2.0. A program that uses `cygnus-chain` keeps its own license; it only tells its users where `cygnus-chain`'s source is.
