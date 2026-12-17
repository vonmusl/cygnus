# Membership

**Whom an endpoint admits, in which group, and whom it shuts out: two plain lists, a policy cygnus offers beside its default.**

---

## 💡 About

📋 The **whitelist** is an ordered list of groups, each an authority's public key, a depth and a name — a text of 1 to 64 bytes —; a peer is admitted into the first group its chain fits, for the key its handshake proved ([chain.md](chain.md)). The **blacklist** is a list of keys and link identifiers: a peer whose path holds one — its own key, a key that signed on its path, or a link of it — is refused, so blocking an anchor's key shuts out everything it signed, and blocking its link everything issued under that link (spec 003, FR-002).

🔁 Both lists change while connections are open. Every change judges every open connection again at once: the one no longer admitted is closed as revoked, the one whose group changed is told its new group.

🤝 cygnus neither signs, checks nor orders the lists: where they come from, and how securely, is the application's.

🧩 Together the two lists are an admission policy ([admission.md](admission.md)) an application may plug in instead of the default, the revocations and the access rules ([access.md](access.md)), or stack after it: they judge every connection alike, whatever it is for, refuse with code 1 a chain that fits no group and with code 2 a blocked path (spec 003, FR-006). The blacklist is the same structure the default policy takes as the application's own revocations.
