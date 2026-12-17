# Data Model: Access rules

## Admission (`admission/`)

| Entity | Fields | Rules |
|---|---|---|
| `Candidate` | key, chain, network, purpose, side, path | built by the transport alone, after every link verified and the leaf matched the proven key |
| `Purpose` | `Application { version }` · `Members` | `Members` is a connection of the members' protocol (spec 007); the transport names it once that protocol exists |
| `Side` | `Dialing` · `Accepting` | which end this node is |
| `Path` | `Direct(SocketAddr)` · `Relayed` · `Unknown` | the connection's selected path now; the address in its plain form |
| `GroupName` | text | what a policy admits a peer into; a policy admits into one or none |
| `Hold` | what the policy keeps per connection | `Hold::following` is also told every move of the connection's path |
| `Follow` (trait) | `moved(&Path)` | the policy judges the connection again |
| `Verdict` | `Revoked(Refused)` · `Regrouped(Option<GroupName>)` | as today, with a group that may be none |

## Access (`access/`)

| Entity | Fields | Rules |
|---|---|---|
| `Direction` | `Control` · `In` · `Out` · `Relay` | judged from purpose and side: members' → `Control`; application accepting → `In`; dialing → `Out`; `Relay` only by the relay judgement |
| `Selector` | `Root(key)` · `Authority { key, depth }` · `Group(name)` · `Key(key)` · `AnyRoot` · `Anyone` | keys whole; text forms `root:<64 hex>`, `authority:<64 hex> depth <n>`, `group:<name>`, `key:<64 hex>`, `any-root`, `anyone` |
| `Via` | `Direct` · `Relay` | a qualifier on the connection's path |
| `Prefix` | address, length | text `address/length`; no host bit set; length ≤ 32 or ≤ 128 |
| `Rule` | direction, selectors (one or more), via (optional), underlay prefixes (none or more) | allows when any selector matches and every qualifier given holds; a `Relay` rule takes no qualifier |
| `Blacklist` (in `lists/`, shared) | keys, link identifiers | the application's revocations |
| `Order` | two `u64`, compared first by first | stated by a list's signer; no meaning to cygnus |
| `RevocationList` | network, order, keys, links, signer's chain, its bytes | read and checked as research R6 says |
| `Access` | network, roots, rules, blacklist, held lists (by signer), open connections | the default policy; every change through one function, then every open connection judged again |
| `access::Error` | `List { reason }` and the refusals of a list, `Rule { reason }`, `Selector { text, reason }`, `Prefix { text, reason }` | each names what was refused and why, with the bound |
| `access::Refused` | `Network { asked, ours }` · `NoRule { direction }` · `Revoked { what }` | codes 1, 1, 2 |

### Judging a candidate

1. Any key of the chain — its leaf's and each link's issuer — or any link identifier revoked → code 2.
2. The network asked for is not the policy's → code 1.
3. The candidate's direction; the rules of that direction; the first that allows admits it.
4. None → code 1.
5. Admitted into the first group of its leaf's link, when the chain validates to the network's root and
   the leaf holds the direction's role; otherwise into none.

### The revocations in force

`U` = the blacklist ∪ the entries of every held list. A held list counts when its signer's chain holds
no key and no link in `U`. The revocations in force = the blacklist ∪ the entries of every list that
counts.

### Taking a revocation list

The bytes checked as R6 says; the list's signer is its chain's leaf; a list replaces the held list of its
signer only when its order is greater; a new signer is taken while fewer than 16 are held; then every
open connection is judged again.

## Transport (`transport/`)

| Entity | Change |
|---|---|
| Admission message | `0x01`, network (32), chain length (2, big-endian), chain |
| `Garbled` | `Network { reason }`: the network named is a key cygnus refuses |
| `Peer` | `network()`; `group()` is `Option<GroupName>` |
| `Event::GroupChanged` | `group: Option<GroupName>` |
| `Groups` | follows `Option<GroupName>` |
| `Options::network` | `Option<PublicKey>`; none: the root the endpoint's chain ends at |

## Configuration (`config/`)

| Entity | Change |
|---|---|
| `Config` | `options`, `credentials`, `access` (the default policy), `whitelist` (empty unless given) |
| TOML | `[endpoint] network`; `[access] roots`; `[[access.rules]]` `direction`, `peers`, `via`, `underlay`; `[blacklist] keys`, `links`; `[[whitelist]]` optional, `name` a text |
