# Access

**Whom a node admits, and for what: rules that only allow, revocations that always win, every open connection judged again the moment either changes.**

---

## 💡 About

🧩 `crates/cygnus-core/src/access/` is cygnus's default admission policy ([admission.md](admission.md)): `Access`, for one network, named by its root's key (spec 003). It judges every candidate in one order. The **revocations** come first, and a revoked key or link anywhere on the chain the peer presented refuses it with code 2, whatever any rule says. Then the **network**: a peer that asks for another one is refused with code 1, as no rule of this one allows it — save a peer this node dials as a member of another network the dial names, when the policy declares that network's root among its other roots (spec 003, FR-019; [introductions.md](introductions.md)). Then the **rules**, which only allow: a peer is admitted when any rule of its direction allows it, and with no rule, no one is admitted (constitution, Principle XIV).

🧭 **Directions.** A rule judges one kind of connection. `control` is the members' protocol, on either side. `in` is the application's connection the peer dials, a tunnel to this node. `out` is the one this node dials. `relay` is no connection: it says which announced relays the node accepts to go through ([relays.md](relays.md)). `introduce` is the introduction protocol, on either side: who may ask this node for an introduction, or make one to it ([introductions.md](introductions.md)); with no rule of it, no one does. The transport asks it of the policy for `Purpose::Relay` when an announced relay's record is taken, and keeps it watched, so a revocation or a change of rules leaves the relay at once; `Access::judge_relay` asks the same of `Access` alone, once. The transport tells the policy the use and the side, and the direction follows from them, so a node that dials a peer no `out` rule allows refuses the connection itself. `Direction` is non-exhaustive: a later release may add one without breaking an application's match.

🎯 **Selectors.** A rule names whom it allows, any of them enough:

| Selector | Matches |
|---|---|
| `root:<key>` | a chain that validates to that root, within four links |
| `authority:<key> depth <n>` | a chain that validates to that key within `n` links, 1 to 4 |
| `group:<name>` | a chain to the network's root whose leaf's link grants that group |
| `key:<key>` | that key, whatever its chain |
| `any-root` | a chain to the network's root, or to any of the other roots the policy is given |
| `anyone` | every peer that passed the revocations and asks for this network |

🎭 **Roles.** A chain selector matches only a leaf whose link grants the role the direction asks for: `member` for `control`, `in`, `out` and `introduce`, `relay` for `relay`. `key:` and `anyone` ask for none. A key may hold one role or several; the network's owner decides, and one key per purpose stays the recommended practice (constitution, Principle V). An authority itself presents no link, so it holds no role: it is selected by `key:` or `anyone`.

🛣️ **Qualifiers.** A rule may also ask for the path: `via = "direct"` or `"relay"`, and `underlay`, the networks the peer's outer address must lie in, written as `192.0.2.0/24` or `2001:db8::/32` with no host bit set. An IPv4 address carried in IPv6 is read as IPv4. Every qualifier must hold, and a path cygnus cannot place — a custom transport, no path chosen yet — satisfies none, so a qualified rule fails closed. A `relay` rule takes no qualifier. The transport follows iroh's path events and tells the policy every move of a connection's path; the connection is judged again on the new path and revoked when no rule allows it there.

👥 **Groups.** A peer is admitted into the first group its leaf's link grants as its chain validates to the network's root, or into none: a peer selected by `key:`, `anyone`, or a root of another network has no group of this one. The group is the chain's to say, never the rule's.

🚫 **Revocations.** The application's blacklist holds keys and link identifiers. A peer is refused when its own key, any link of its chain, or any key that signed one of them is revoked, so revoking an anchor's link shuts out everything issued under it, and nothing else that anchor's key signed elsewhere.

🧾 **Revocation lists.** A network's list keys — keys granted the role `lists` by a chain to the root — sign revocation lists: a COSE_Sign1 message of the type `cygnus-revocations-v1`, whose claims are the network's root key, an order, the keys and link identifiers revoked, at most 1 024 in all, and the signer's chain; at most 40 960 bytes. `Access::take_list` reads one strictly, checks its bound before any signature, verifies its signature under the chain's leaf, and takes it only for this network, from a signer the root grants `lists`, whose own path nothing revokes. The **order** is two numbers the signer chose, compared first by first; cygnus gives them no meaning, so the signer's tooling may count restarts and messages, or read a trusted clock. The policy keeps the newest list of each signer, at most 16 signers, and refuses a list not newer than the one it holds from that signer; it holds a list whether or not its signer is revoked, so every node holding the same lists counts them alike, whatever order they arrived in. The revocations in force are worked out in one pass: a list whose signer the blacklist revokes says nothing at all; the entries of every other held list are heard; and a list counts when its signer's path holds nothing the blacklist or a heard list revokes. Two signers that revoke each other both count for nothing, a signer that revokes its own path retires, and a stolen list key is undone by the blacklist alone: its lists are heard by no one from then on, and every other signer's count again.

🔁 **Live.** The rules, the other roots, the blacklist and the lists each change through one function — `set_rules`, `set_roots`, `set_blacklist`, `take_list` —, and every open connection under the policy is judged again at once: the one no longer allowed is closed as revoked, with the reason. A connection once revoked stays revoked, and one whose hold is gone is judged no more; a member's record in the table is followed the same way, and dropped when its key is revoked ([lookup.md](lookup.md)). With 64 open connections, a list revoking an anchor's link and a change of rules each close every connection they no longer allow in well under a second (spec 003, SC-001, SC-004).

🪶 **Pure where it can be.** `rules.rs` and `revocation.rs` judge without I/O, clock or lock, on `core` and `alloc` alone (constitution, Principle XV): what a microcontroller will run one day. `mod.rs` holds what a live node adds: the shared state, its lock, and the watched connections.

---

## 🛠️ Writing rules

📝 In the TOML form ([config.md](config.md)), US1's private network in three rules — its members hold the network's links, dial this node and are dialed by it:

```toml
[access]
roots = []                     # other networks' roots, for any-root

[[access.rules]]
direction = "control"
peers = ["root:<the root's 64 hexadecimal digits>"]

[[access.rules]]
direction = "in"
peers = ["root:<the root>", "key:<a guest's key>"]
via = "direct"                 # optional
underlay = ["192.0.2.0/24"]    # optional

[[access.rules]]
direction = "out"
peers = ["root:<the root>"]
```

📮 **For the replication.** A replication that carries the network's lists between members asks `Access::judge_list` before it keeps or passes a list on — the checks of `take_list`, nothing kept —, and offers on what `Access::offered` gives: every list the policy takes from then on, from the replication or from the application, in the order taken, and every list held again when the subscriber fell behind (spec 007, FR-015, FR-019).

🔐 A revocation list, made with `scripts/chain.sh` or `cygnus-chain`'s `Signer::revoke` ([chain.md](chain.md)) and handed to `Access::take_list`:

```bash
sh scripts/chain.sh issue   net/root net/lists --roles lists
sh scripts/chain.sh inspect net/anchor.link                      # its identifier
sh scripts/chain.sh revoke  net/lists net/root.pub 1 1 net/revoked --links <that identifier>
```
