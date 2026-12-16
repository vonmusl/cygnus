# Membership

**Whom an endpoint admits, in which group, and whom it shuts out: two plain lists, cygnus's default admission policy.**

---

## 💡 About

📋 The **whitelist** is an ordered list of groups, each an authority's public key, a depth and a name; a peer is admitted into the first group its chain fits, for the key its handshake proved ([chain.md](chain.md)). The **blacklist** is a list of keys: a peer whose path holds one — its own key, or a key that signed on its path — is refused, so blocking an anchor shuts out everything it signed (spec 003).

🔁 Both lists change while connections are open. Every change judges every open connection again at once: the one no longer admitted is closed as revoked, the one whose group changed is told its new group.

🤝 cygnus neither signs, checks nor orders the lists: where they come from, and how securely, is the application's.

🧩 Together the two lists are cygnus's default admission policy ([admission.md](admission.md)): they judge an application's connection and a lookup's link alike, refuse with code 1 a chain that fits no group and with code 2 a blocked path, and are one implementation among any the application may plug in (spec 003, FR-006).

> 🚧 **Specified, not built yet.** Spec 003 now asks for access rules that only allow — directions `control`, `in`, `out` and `relay`, selectors over the proven chain, qualifiers on the path — and for revocation lists the network's list key signs; the revocations, judged first, and the rules together become the default policy, and the whitelist and the blacklist stay as a policy cygnus offers (FR-004, FR-007 to FR-014; `specs/deviations.md`). This document describes the code as it stands.
