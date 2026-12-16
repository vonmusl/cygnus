# Chain

**How a node shows it belongs to a network: Ed25519 keys, each signed by the key above it, up to an authority.**

---

## 💡 About

🔗 The transport proves a peer's key; a chain says which authority trusts that key. A **link** is 128 bytes: the key, the key above it, and the Ed25519 signature of the key above over `cygnus-chain-v1`, a zero byte, the key above and the key (spec 002). A **chain** is up to four links, leaf first, each one's key above the next one's key; a node whose own key is an authority presents none.

🔍 Admission checks every link of a received chain on its own — each signature under the key above it, with no authority in mind — before any policy sees it (FR-010), so a policy is only shown a sound chain; which authority it must reach, and how deep, is the policy's ([admission.md](admission.md)).

🛡️ The link names both ends of what it signs, under a context of cygnus's own. A signature made for anything else does not verify as a link; a link cannot be moved under another key, since the key above is in what was signed; a link above itself, or links that do not follow on, are refused before any signature is checked. Every signature is checked strictly, so a key of small order or a malleable signature never passes; and a key whose first 128 bits are zero, which names no node ([identity.md](identity.md)), is refused as a link's key or its key above.

🧗 Validating a chain against an authority walks up from the leaf until the link whose key above is the authority's, within the depth a whitelist group allows — 0 for the authority's own key, 1 for a key it signed, and so on. The links above that one are not read: a node may present a chain up to its root and still be admitted by a group whose authority is an anchor below it.

🧾 There is no date in a link: a key is trusted until the blacklist says otherwise ([membership.md](membership.md)).

> 🚧 **Specified, not built yet.** Spec 002 now asks for links in COSE form — a COSE_Sign1 over CBOR Web Token claims: the subject's key, an identifier, roles, groups, and for an issuer what it may grant and how deep —, signed only by keys granted the issuer role and granting nothing beyond what their issuer holds, and expiring never (FR-002, FR-007, FR-010 to FR-013; `specs/deviations.md`). This document describes the 128-byte links the code reads today, and `scripts/chain.sh` makes.

---

## 🛠️ Making chains

🔧 cygnus makes no key and signs no link (constitution, Principle V). `scripts/chain.sh` makes them with openssl — `openssl genpkey` for the keys, `openssl pkeyutl -sign -rawin` for the links —, and any tool that signs the same bytes will do.

```bash
sh scripts/chain.sh root  net/root                  # net/root.key.pem, .pub.pem, .pub
sh scripts/chain.sh issue net/root   net/anchor     # a key for the anchor, its link and its chain
sh scripts/chain.sh issue net/anchor net/node-a     # a node's key, its link and its chain
sh scripts/chain.sh sign  net/anchor node.pub.pem net/node-b   # a key made on the node itself
```

📄 `<out>.pub` is the key as 64 hexadecimal digits — a whitelist's authority, a blacklist's entry —, and `<out>.chain` the links a node presents, one per line, leaf first, as its configuration takes them ([config.md](config.md)).
