# Quickstart: Access rules

**Plan**: [plan.md](plan.md)

## A private network in three rules

```toml
[endpoint]
network = "<the root's 64 hexadecimal digits>"

[[access.rules]]
direction = "control"
peers = ["root:<the root>"]

[[access.rules]]
direction = "in"
peers = ["root:<the root>"]

[[access.rules]]
direction = "out"
peers = ["root:<the root>"]
```

## Revoke a link

```sh
sh scripts/chain.sh root  net/root
sh scripts/chain.sh issue net/root net/lists --roles lists
sh scripts/chain.sh issue net/root net/anchor --roles issuer --depth 1 --grant-roles member
sh scripts/chain.sh issue net/anchor net/laptop --roles member
sh scripts/chain.sh inspect net/anchor.link     # its identifier, 32 hexadecimal digits
sh scripts/chain.sh revoke net/lists net/root.pub 1 1 net/revoked --links <that identifier>
```

The application hands the bytes to `Access::take_list`: every connection through the anchor closes as
revoked, and a new dial is refused with code 2.

## Validate the outcomes

| Scenario | Where | Expect | Covers |
|---|---|---|---|
| Every direction × selector × role, the rules in every order | `crates/cygnus-core/src/access/tests.rs` | allowed or refused as the tables say | FR-007, FR-008, FR-009, FR-013, SC-003 |
| Qualifiers on each path, a path that moves | same | allowed, then revoked when it moves out of the rule | FR-011 |
| A revoked key or link anywhere on the chain, a rule allowing it | same | code 2 | FR-014 |
| Lists: another network, no `lists`, a bad signature, an older order, a 17th signer, the bounds, a duplicate, an unknown claim | same | refused, nothing changes | FR-004, FR-010 |
| A list whose signer another list revokes | same | counts for nothing | FR-010 |
| openssl's list against ed25519-dalek's | same | the same signature | FR-010 |
| Three rules: member in, stranger out, no rule nobody | `crates/cygnus-core/src/transport/tests.rs` | as US1 | FR-007, US1 |
| The network named and given; another network | same | `Peer::network`; code 1 | 004 FR-004, FR-009, FR-028 |
| 64 connections, a list, then a change of rules | same | all closed in under 1 s | FR-012, SC-001, SC-004 |
| A configuration with only key and chain | `crates/cygnus-core/src/config/tests.rs` | nothing admitted | 005 FR-003 |
| A real path that moves | `checklists/field.md` CHK001 | judged again | FR-011 |
| `mise run spec-status` | — | 55 open deviations | |
