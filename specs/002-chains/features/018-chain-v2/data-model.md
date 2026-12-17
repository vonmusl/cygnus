# Data Model: Chain v2

**Plan**: [plan.md](plan.md)

## Link

| Field | Type | From |
|---|---|---|
| `bytes` | the link's own bytes, as read | the whole COSE_Sign1 |
| `issuer` | `PublicKey` | `cy-issuer` |
| `subject` | `PublicKey` | `8`: `{1: {1: 1, -1: 6, -2: key}}` |
| `id` | `LinkId` — 16 bytes | `7` |
| `roles` | `Roles` — a set of `Role::{Member, Relay, Issuer, Lists}` | `cy-roles`, empty when absent |
| `groups` | the groups, 0 to 16 texts of 1 to 64 bytes | `cy-groups`, none when absent |
| `depth` | `Option<u8>`, 1 to 3 | `cy-depth`, with `issuer` only |
| `grants` | `Grants { roles: Roles, groups }` | `cy-grants`, empty when absent |
| `signed` | the signature structure's bytes | built from the protected header and the payload as read |
| `signature` | 64 bytes | the fourth element |

## Chain

Up to four links, leaf first, each link's issuer the next link's subject; none for a node whose own
key is an authority. Its bytes are the CBOR array of its links' bytes; its text the armour of those.

## ValidatedPath

| Field | Meaning |
|---|---|
| `keys` | every key from the leaf to the authority |
| `links` | the identifier of every link on the path, leaf first |
| `roles`, `groups` | what the leaf's link grants; none when the leaf is the authority |

## The admission message

| Bytes | Meaning |
|---|---|
| 1 | `0x01`, an admission |
| 2 | the chain's length, big-endian, at most 4 096 |
| that length | the chain's bytes; `0x80` for the empty chain |

## The configuration

`[identity] chain` is the chain's armour, a TOML multi-line string; absent, the chain is empty — a node
whose own key is an authority.
