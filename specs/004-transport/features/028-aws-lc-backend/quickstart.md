# Quickstart: Proving the AWS-LC backend

**Plan**: [plan.md](plan.md) · **Contract**: [api.md](contracts/api.md)

```sh
sh tests/native.sh test aws_lc     # the crate's tests, with their output
mise run test                      # every contract, then every suite
mise run clippy
mise run spec-status               # expect: cygnus-aws-lc with no row
```

| Scenario | Where | Expected | Proves |
|---|---|---|---|
| The profile | `cygnus-aws-lc` unit tests | X25519MLKEM768, X25519; ChaCha20-Poly1305, AES-256-GCM, AES-128-GCM; `backend::check` passes | FR-043 |
| Lists empty, repeated, without AES-128-GCM | unit tests | each refused, naming why | FR-043 |
| RFC 5869's HKDF vectors; RFC 9001 Appendix A's client Initial | unit tests | equal, byte for byte | FR-043 (the pieces wired right) |
| Two endpoints on the profile | `tests/handshake.rs` | they agree X25519MLKEM768 and ChaCha20-Poly1305 | User Story 7, scenario 5 |
| An endpoint on X25519 and AES-256-GCM (with AES-128-GCM) dials one on the profile | `tests/handshake.rs` | they agree X25519 and AES-256-GCM | User Story 7, scenario 5 |
