# Implementation Plan: The transport as released

**Branch**: `feature/016-stock-iroh` | **Specification**: [004-transport](../../spec.md), with [005-configuration](../../../005-configuration/spec.md) and [013-relays](../../../013-relays/spec.md)

**Input**: the maintainer's decision to drop every patch to iroh, iroh-relay and rustls and build on
their crates.io releases, using every setting they offer to keep the security they gave — 004 FR-002,
FR-006 and FR-034 rewritten to match, AD-05 rewritten, constitution 7.0.0

## Summary

cygnus stops patching its transport. iroh, iroh-relay and rustls come from crates.io as released, so
`cygnus-core` can be published there and built on: a crate on crates.io cannot carry its workspace's
`[patch.crates-io]` to those who depend on it, and egregora's adapter will. Every setting the releases
offer is turned to the strictest: the endpoint keeps no TLS ticket (`max_tls_tickets(0)`), so it never
resumes a session and never sends early data; server names stay out of the handshake, as the release
already does; one provider serves peers and the transport's servers, and the servers' certificates
are checked under the Web PKI by a verifier of cygnus's own, with every signature scheme the backend
implements, while a peer's proof stays Ed25519 alone. What the releases cannot do becomes 004 AD-05:
AES-128-GCM sits last in every suite list, because the transport takes QUIC's Initial cipher from it;
the dialing end's order decides; and an accepting endpoint still issues tickets.

## Philosophy and Goals

- **G5 — A foundation, not a product**, through **T4** and **T7**: `cygnus-core` becomes something
  anyone can build on from the public registry, with the transport everyone gets, and no fork of it.
- **G7 — Secure and private by default**, through **T8**: between two nodes of the default profile
  nothing changes — the post-quantum hybrid and ChaCha20-Poly1305, a full handshake on every
  connection a node dials —, and what the releases leave open is written, bounded and tested.
- **G2 — Straight to the other end**, through **T1**: the transport's stock relays stay usable.

## Design Questionnaire

Asked of the maintainer, and answered.

| # | Question | Answer |
|---|---|---|
| Q4 | Keep the patches as a formal dependency, or drop them and use stock iroh? | Drop them all, stock iroh — "use all available resources in stock iroh to maintain security levels" |
| — | Tickets | `max_tls_tickets(0)`: the endpoint keeps none, so it resumes nothing and sends no early data; the accepting end's tickets are an Accepted Deviation |
| — | AES-128-GCM | Last in every list: the transport takes the Initial packets' cipher from it |
| — | One provider or two | One, for peers and servers; the servers' certificates checked by a Web PKI verifier of cygnus's own |
| — | The order | The dialing end's: the release has no setting for the server's |

Settled by the principles, without a question:

- **A suite list without AES-128-GCM** is refused when the configuration is validated, with the
  reason, rather than completed silently: the constitution never weakens a choice silently, and fails
  closed (Principles II, III).
- **The patch tooling leaves with the patches** — `patches/`, `scripts/patched.sh`, `docs/patches.md`,
  the patch step of `tests/native.sh` and the patch entries the dependency contract allowed: Principle
  XI drops a patch once it is no longer needed, and counts every line fewer as attack surface fewer.
  The rule itself stays, for a crate that falls short later.
- **The constitution goes to 7.0.0**: Principle III no longer lets the accepting end decide the order
  and no longer gives the servers a profile of their own — a redefinition, so MAJOR.

## Technical Context

**Crates affected**: `cygnus-core` — `tls/` (the peers' default gains AES-128-GCM last; the servers'
provider gives way to a Web PKI provider for the servers' verifier), `config/` (the `servers` option
and `[endpoint.crypto.servers]` leave; a suite list must hold AES-128-GCM), `transport/endpoint.rs`
(stock builder settings). Workspace: `[patch.crates-io]` leaves.

**New dependencies**: none. iroh, iroh-relay and rustls come from crates.io at the versions already
locked; the lock's count should not move.

**Wire**: unchanged between two nodes of the default profile. A node now offers AES-128-GCM last; a
dialer's order decides where it ranks differently from the accepting end.

**Cryptography**: no primitive added or removed. AES-128-GCM moves from "explicit choice only" to
"last in every list", the floor two peers share when they share no other suite (AD-05).

**Tests**: the dialing end's order decides, key exchange and suite alike; two nodes of the default
profile agree X25519MLKEM768 whichever end dials; two peers sharing no other suite agree AES-128-GCM;
a configuration without AES-128-GCM is refused; an endpoint keeps no ticket, so its second connection
cannot start with early data, while endpoints keeping tickets can; the servers' verifier checks the Web
PKI's signature schemes while a peer's proof stays Ed25519 alone.

## Standards Consulted

`CYGNUS_STANDARDS_DIR` is not set on this host: every citation carries `(clause not verified)`.

| ID | Clauses | Text checked | What it decides in this plan |
|---|---|---|---|
| RFC-9001 | §5.2 | no — clause not verified | the Initial packets' AES-128-GCM |
| RFC-8446 | §2.2, §4.1.1, §4.2.7, §4.2.9 | no — clause not verified | tickets and early data; who agrees the order; resumption with a fresh key exchange |
| LIT-IROH | the 1.5.0 release's builder | yes — its sources, read | the settings it offers: `max_tls_tickets`, `crypto_provider`, `ca_tls_config` |

## Constitution Check

| Principle / rule | Verdict |
|---|---|
| III The strongest by default | pass — 7.0.0: the dialing end's order, one set of lists, AES-128-GCM last, the servers checked under the Web PKI |
| VI Every wire encrypted and authenticated | pass — 7.0.0: a node keeps no ticket; the accepting end's tickets are AD-05 |
| XI Distrust of packages | pass — every dependency from crates.io as released; no patch |
| IX Opaque library | pass — no transport type reaches the application; the verifier's provider stays in `tls/` |

## Open Specification Deviations

| Specification | Requirement | What the code does today | Does this plan fix it? |
|---|---|---|---|
| all | the rows of `specs/deviations.md` | as each row says | no — none is this plan's; this plan changes three implemented requirements and the code with them, and adds no row |

## Standards Deviations Found

004 AD-05, rewritten: the transport and its TLS library as released.

## Impact on the Living Specification

| Specification | Requirement | Change |
|---|---|---|
| `specs/004-transport/spec.md` | FR-002, FR-006, FR-034, AD-05 | rewritten; stay `[implemented]` |
| `specs/005-configuration/spec.md` | FR-003 | the defaults' wording; stays `[pending]` |
| `specs/013-relays/spec.md` | FR-011 | the profile's wording; stays `[pending]` |

## Project Structure

```text
Cargo.toml                                   # [patch.crates-io] leaves
patches/, scripts/patched.sh, docs/patches.md   # removed
tests/native.sh, tests/contracts/cargo-deps.sh  # no patch step; no manifest may patch
crates/cygnus-core/Cargo.toml                # the transport's comment
crates/cygnus-core/src/tls/mod.rs, tests.rs  # AES-128-GCM last; the Web PKI provider
crates/cygnus-core/src/config/mod.rs, toml.rs, tests.rs   # one profile; AES-128-GCM required
crates/cygnus-core/src/transport/endpoint.rs, tests.rs    # stock settings; the order and ticket tests
docs/tls.md docs/transport.md docs/config.md docs/organization.md README.md
```

## Complexity Tracking

> Not needed: no violation to justify.
