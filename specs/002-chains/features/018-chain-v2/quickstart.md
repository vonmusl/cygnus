# Quickstart: Chain v2

**Plan**: [plan.md](plan.md)

## Make a network's chains

```sh
sh scripts/chain.sh root  net/root
sh scripts/chain.sh issue net/root   net/staff  --roles issuer --depth 1 --grant-roles member --grant-groups staff
sh scripts/chain.sh issue net/staff  net/laptop --roles member --groups staff
cat net/laptop.chain          # -----BEGIN CYGNUS CHAIN----- …
sh scripts/chain.sh inspect net/laptop.link
```

## Validate the outcomes

| Scenario | Where | Expect | Covers |
|---|---|---|---|
| Every good chain of the test set against its root | `crates/cygnus-core/src/chain/tests.rs` | a path with keys, link identifiers, roles, groups | FR-002, FR-007, US1 |
| Against another root, and at the anchor's depth | same | refused; passes at depth 1 | FR-002, FR-003, US1 |
| Armour and bytes | same | one chain | FR-011, US2 |
| A member's own link; a grant beyond; one level too deep | same | `NotIssuer`, `Beyond`, `TooDeep` | FR-012, FR-013, US3 |
| Another algorithm, type, unknown claim, another encoding | same | refused as read, naming the place | FR-011, rules 3, 6 |
| A forged signature, a moved link, a signature meant for anything else | same | `Signature` | FR-002, FR-010, rules 4, 8 |
| Four links, ten times | same | fastest under 2 ms | SC-002 |
| 100 000 mutated chains and armours | same | no panic | SC-004 |
| A configuration's chain as its armour | `crates/cygnus-core/src/config/tests.rs` | the same chain | 005 FR-004 |
| Two endpoints admit each other with v2 chains | `crates/cygnus-core/src/transport/tests.rs` | admitted, as before | 004 FR-004 |
| `mise run spec-status` | — | 68 open deviations | |
