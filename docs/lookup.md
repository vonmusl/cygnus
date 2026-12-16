# Lookup

**Finding a member's whole key, and where it is, from its address alone — by reading the members' table every member holds.**

---

## 💡 About

> 🚧 **Specified, not built yet.** Nothing of this domain is in the code: spec 007 is pending whole (FR-001, FR-002, FR-009 to FR-019; see `specs/deviations.md`). This document describes the design the specification asks for, so the work that builds it starts from the why.

🔍 An address carries 113 bits or more of a key, never the whole of it ([identity.md](identity.md)). The rest, and where the member is reached now, come from its network's **membership table** (spec 007). Every member signs a **record** about itself — its locators, the relays it is found at, how far it is from each, and its chain —, so any member can check on its own that a record is a member's. Every member holds every record of its network, so finding a member from its address, from an address in its subnet, or from its key is a read of the local table, with no round trip and no message to anyone.

🔄 **Replication is the application's.** `cygnus-core` keeps no links and replicates nothing of its own. It serves the **members' protocol** — connections under `cygnus-members/<version>`, apart from the application's, each admitted like every other connection — to a replication the application plugs in. It hands that replication the node's own record each time it signs one, judges every record and revocation list before the replication keeps it or passes it on, and keeps the table its lookups read. `cygnus-vpn` plugs in merkv over egregora (spec 014, FR-026, FR-027), and `cygnus-core` depends on neither.

⚖️ **Judged before kept.** A record is taken only when it is for the node's network, its signature verifies under the key it carries, its chain validates to the network's root with that key as its leaf, nothing on the chain is revoked, the access rules allow the key, and it is newer than the one held. A record ends only on an event — a newer record replaces it, a revocation, a chain or a rule that stops holding —, never for its age: whether a member is up is not the table's to say.

🔌 **Into the dial.** A dial by key alone will take the locators and home relays the table holds for the key, as well as those the dial gives (spec 007, FR-010; spec 004, FR-025). What the table holds is a hint: the handshake still proves the key. Today the dial takes only the locators it is given, and fails at once when it has none ([transport.md](transport.md)).

🧭 **Why not a lookup among nodes.** Yggdrasil finds a key by asking the network: links between nodes, a spanning tree over them, filters of the subnets behind each link, and lookups that travel the tree. That suits a global mesh, where no one can hold every member. A permissioned network knows its members, so each can hold them all: a read of the local table is faster than any round trip, tells no other member what was sought, and leaves no tree for a member to steer.
