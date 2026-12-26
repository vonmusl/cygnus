# Implementation Plan: The application's cryptography

**Branch**: `feature/026-crypto-backends` | **Specification**: [004-transport](../../spec.md), with [001-keys-and-identity](../../../001-keys-and-identity/spec.md), [005-configuration](../../../005-configuration/spec.md) and [013-relays](../../../013-relays/spec.md)

**Input**: the maintainer's decisions of 2026-12-26 — constitution 12.0.0, 12.1.0 and 13.0.0 —, and
the deviations they opened: 001 FR-001; 004 FR-002, FR-018, FR-032, FR-033, FR-034, FR-037, FR-038,
FR-040, FR-041; 005 FR-001, FR-003 (`cygnus-core`); 004 FR-042 (`cygnus-sntrup761`)

## Summary

`cygnus-core` stops compiling cryptography, but the identity's Ed25519. Every other primitive an
endpoint uses comes from a **backend** the application writes and hands to `bind`: its key exchanges;
its cipher suites, each with a keyed AEAD, a keyed header protection and the hash, keyed hash and key
derivation of its key schedule; the signature checks of the Web PKI; and its generator. The backend is
cygnus's own trait (`backend::Backend`), with no type of the TLS library in it. `bind` is generic over
it and takes it as `&'static B`; `cygnus-core`'s adapters turn it into the provider the transport
needs, kept to that endpoint. AWS-LC, the hybrid of sntrup761 and X25519, the operating system's
generator and every cryptographic word of the configuration leave the crate. The hybrid moves,
unchanged, to a crate of its own, `cygnus-sntrup761`, which any backend may take. The tests plug in a
backend over AWS-LC — X25519MLKEM768 first —, a development dependency never shipped, and the
dependency contract refuses a backend crate or feature anywhere but in the development dependencies.

## Philosophy and Goals

- **G7 — Secure and private by default**, through **T8**: the strongest cryptography is the one the
  application chooses and answers for; cygnus can neither lower it nor ship anything the application
  did not choose.
- **G5 — A foundation, not a product**, through **T4** and **T7**: an application with cryptography of
  its own — a validated module, a microcontroller's accelerator, a closed profile — builds on
  `cygnus-core` with nothing of cygnus's choosing compiled in.
- **Principle XV — Ready for a microcontroller**, from G5: no C library in the default graph; a
  bare-metal build brings only what its own backend brings.

## Design Questionnaire

Answered by the maintainer on 2026-12-26.

| # | Question | Answer |
|---|---|---|
| Q1 | The shape of the interface | cygnus's own trait, resolved at build time (Principle XVI), with no type of the TLS library in it |
| Q2 | cygnus's sntrup761 + X25519 hybrid | Moves to a crate of its own, `cygnus-sntrup761`; `cygnus-core` never depends on it (004 FR-042) |
| Q3 | An AES-128-GCM kept to the Initial packets | No gate in cygnus: whether a session may agree it is the backend's choice (FR-039 dropped) |
| Q4 | egregora and merkv | Keep their own cryptography (ed25519-dalek and blake3, both built with no standard library) |
| Q5 | Ed25519 | Stays `cygnus-core`'s own, ed25519-dalek, for identity alone (constitution 13.0.0; 001 FR-015) |
| — | A default backend, a closed profile of cygnus's | None (the maintainer): the application builds its backend; the tests use AWS-LC with X25519MLKEM768 |

## Technical Context

**Crates affected**:
- `cygnus-core`, 0.1.0 → 0.2.0 (the public interface changes):
  - `backend/` (new, pure, `core` + `alloc`): `Backend`, `KeyExchange`, `PendingExchange`,
    `CipherSuite`, `Aead`, `HeaderProtection`, `KeySchedule`, `HashState`, `Hash`, `WebPki`,
    `CryptoError`, and `check`, which refuses an incomplete backend naming what it lacks (`Refused`).
  - `random/`: `Random` and `RandomError` stay — the backend is one; `OsRandom` and the feature
    `os-random` leave.
  - `tls/`: the adapters from a backend to the TLS library (`custom.rs` becomes `adapt.rs`: groups;
    suites with their records, packets, header protection and key schedule; the generator; a key
    provider that loads no key; the Web PKI's signature checks); `Profile`, `KeyExchange`,
    `CipherSuite`, `DEFAULT_GROUP` and `kx.rs` leave; `KEPT` keyed by the backend's objects.
  - `transport/`: `bind` and `bind_with` take `backend: &'static B` in place of `random`; the Web PKI
    verifier from the backend; a relay only the Web PKI could vouch for refused at `bind` when the
    backend gives no signature check for it (FR-040).
  - `config/`: `Options::peers` and `Options::group` leave; so does the TOML table
    `[endpoint.crypto]`, and a file that still names it is refused as an unknown key.
  - `Cargo.toml`: `iroh` and `rustls` with no cryptographic feature; `sntrup761`, `curve25519-dalek`
    and `getrandom` leave; the development dependencies gain `aws-lc-rs` and `rustls` with `aws_lc_rs`.
- `cygnus-sntrup761` (new; `publish = false` until the maintainer says otherwise): the hybrid, moved
  from `tls/kx.rs` with its tests and known answers, as a `KeyExchange` built from its group number
  and a generator.
- `cygnus-vpn`: untouched — it builds no endpoint yet.

**New dependencies**: none new to the lock. Development only: `aws-lc-rs` (1.19.0, locked today under
`rustls`) and `rustls`'s feature `aws_lc_rs` — the tests' backend: AWS-LC, ML-KEM formally verified,
FIPS 140-3 validated ([LIT-AWS-LC]). `cygnus-sntrup761` takes `sntrup761 =0.4.0` (pinned, as today),
`curve25519-dalek` 5 and `zeroize`, all locked today.

**Wire and disk formats**: none change. Two endpoints whose backends give the same groups and suites in
the same order agree what two 0.1.0 endpoints of that profile agreed.

**Cryptography**: compiled into `cygnus-core`: Ed25519 alone (ed25519-dalek, the identity's, unaudited
as before, recorded under constitution IV). Everything else is the application's backend; the
transport's own values stay AD-06. In `cygnus-sntrup761`: sntrup761 (AD-01) and its combiner with
X25519 (AD-02), as today. In the tests: AWS-LC.

**Hosts and networks**: nothing new for `checklists/field.md`; every scenario runs on loopback and in
the simulated networks, with the tests' backend.

**Tests**: native, in `crates/cygnus-core/src/`, `crates/cygnus-core/tests/` and
`crates/cygnus-sntrup761/`; the tests' backend is one file, `crates/cygnus-core/tests/backend/mod.rs`,
included where a test needs it (research R8). Contracts: `tests/contracts/cargo-deps.sh` (SC-004). All
in the build image, with no route out.

**Performance goals**: none new in the domain. One more indirect call per packet than with the TLS
library's own suites; a key is expanded once, when it is set, never per packet (research R3).

**Constraints**: iroh 1.7.0 and rustls 0.23.46 as released (AD-05); no `unsafe`; pure logic on `core`
and `alloc` (rule 26) — the interfaces are, the adapters live with the TLS library.

## Standards Consulted

`CYGNUS_STANDARDS_DIR` is not set on this host: every citation carries `(clause not verified)`.

| ID | Clauses | Text checked | What it decides in this plan |
|---|---|---|---|
| RFC-8446 | §4.2.7, §4.2.8, §5.2, §7.1, §B.4 | no — clause not verified | groups and suites by number; the AEAD of records; the key schedule's hash, HMAC and HKDF |
| RFC-9001 | §5.2, §5.3, §5.4 | no — clause not verified | AES-128-GCM and SHA-256 for the Initial packets; packet and header protection |
| RFC-9000 | §8.1 | no — clause not verified | no address-validation token sent; the token key the transport's |
| RFC-5280 | §6 | no — clause not verified | the Web PKI's path, built by the TLS library, its signatures checked by the backend |
| RFC-8032 | §5.1 | no — clause not verified | the identity's Ed25519, `cygnus-core`'s own |
| NTRU-PRIME · SNTRUP-SSH · RFC-7748 | RFC-7748 §6.1 | no — clause not verified | the hybrid in `cygnus-sntrup761`, unchanged |
| TLS-MLKEM · FIPS-203 · LIT-AWS-LC | — | no — clause not verified | the tests' backend, X25519MLKEM768 first |
| LIT-IROH | the 1.7.0 release | yes — its sources, read | a build with no backend of its own; what the transport takes from the provider |
| ETSI-303-645 | §5.5-3 | no — clause not verified | one place per cryptographic interface: `backend/` |

## Constitution Check

| Principle / rule | Verdict |
|---|---|
| III The Cryptography Is the Application's | pass — the purpose of this feature: nothing compiled but the identity's Ed25519; the backend kept to its endpoint; the Initial packets' AES-128-GCM from the backend |
| IV Audited First | pass — no implementation added; AWS-LC only as a development dependency; the hybrid's deviations go with it to its crate |
| VI Every Wire Encrypted and Mutually Authenticated | pass — the handshake, the proof and the admission do not change; an incomplete backend is refused before the endpoint exists |
| IX An Opaque Library, a Typed Protocol | pass — no type of the TLS library in the interface; the breaking change is a minor release before 1.0 (0.2.0) |
| X Explicit Errors | pass — an incomplete backend, and a relay nothing can check, each refused naming what lacks |
| XI Distrust of Packages | pass — the closed lists shrink; a backend crate or feature is refused outside development |
| XV Ready for a Microcontroller | pass — no C library in the default graph; the interfaces on `core` + `alloc` |
| XVI Zero-Cost Abstractions | pass — `bind` generic over the backend; keys expanded once; the TLS library's own dynamic tables the only dispatch, as before |
| Rule 1 No cryptography but the identity's Ed25519 | pass — checked by the dependency contract (SC-004) |
| Rule 17 A crate's deviations come first | pass — `cygnus-core`'s 12 rows and `cygnus-sntrup761`'s 1 are this feature's; `cygnus-relay`'s and `cygnus-vpn`'s are untouched |

## Open Specification Deviations

| Specification | Requirement | Crate | What the code does today | Does this plan fix it? |
|---|---|---|---|---|
| `specs/001-keys-and-identity/spec.md` | FR-001 | `cygnus-core` | Ships `OsRandom` (`random/mod.rs`); the handshake draws from the generator `bind` is given | yes |
| `specs/004-transport/spec.md` | FR-002 | `cygnus-core` | Offers a profile's groups and suites, AWS-LC's, the hybrid or the application's (`tls/mod.rs`) | yes |
| `specs/004-transport/spec.md` | FR-018 | `cygnus-core` | Draws the handshake's values from the generator `bind` is given, AWS-LC's groups from their own (`tls/mod.rs`) | yes |
| `specs/004-transport/spec.md` | FR-032 | `cygnus-core` | `CustomKeyExchange`, beside AWS-LC's groups and the hybrid (`tls/custom.rs`) | yes |
| `specs/004-transport/spec.md` | FR-033 | `cygnus-core` | `CustomCipherSuite`, its key schedule AWS-LC's suite's of the same hash (`tls/custom.rs`) | yes |
| `specs/004-transport/spec.md` | FR-034 | `cygnus-core` | The Web PKI's signature schemes AWS-LC's (`tls/mod.rs`, `web_pki_provider`) | yes |
| `specs/004-transport/spec.md` | FR-037 | `cygnus-core` | No backend interface: AWS-LC compiled in | yes |
| `specs/004-transport/spec.md` | FR-038 | `cygnus-core` | AWS-LC, sntrup761 and getrandom compiled in, curve25519-dalek directly | yes |
| `specs/004-transport/spec.md` | FR-040 | `cygnus-core` | The Web PKI checked with AWS-LC's signature schemes | yes |
| `specs/004-transport/spec.md` | FR-041 | `cygnus-core` | One provider per profile and generator, kept for the process (`tls/mod.rs`, `KEPT`) | yes |
| `specs/004-transport/spec.md` | FR-042 | `cygnus-sntrup761` | The hybrid built into `cygnus-core` (`tls/kx.rs`) | yes |
| `specs/005-configuration/spec.md` | FR-001 | `cygnus-core` | `Options::peers`, `Options::group`, `[endpoint.crypto]` (`config/`) | yes |
| `specs/005-configuration/spec.md` | FR-003 | `cygnus-core` | A default profile of AWS-LC's groups and suites (`tls/mod.rs`, `Profile::peers`) | yes |
| `specs/013-relays/spec.md` | FR-006 to FR-010, FR-015, FR-016 | `cygnus-relay` | No relay daemon yet | no — its own branch |
| `specs/014-vpn/spec.md` | 29 rows | `cygnus-vpn` | No tunnel yet | no — their own branches |

## Standards Deviations Found

| Standard | What the standard asks | What the design does | Maintainer's decision |
|---|---|---|---|
| RFC-9001 §5.2 · RFC-8446 §4.2.7 | AES-128-GCM for QUIC's Initial packets, apart from the suites TLS agrees | The transport takes it from the provider's suites, so the backend's list holds it, and may agree it in a session | keep → AD-05, rewritten: the backend decides (Q3) |
| RFC-9000 §10.3 | The transport's own secrets unpredictable | The transport keeps its generator, BLAKE3 for reset keys, its own ed25519-dalek to sign the handshake, and its own AES-GCM for Retry integrity tags | keep → AD-06, rewritten |
| RFC-4086 · RFC-8446 §4.2.8 | Every key share from the interface's generator | Every key share is the backend's, from its own generator | AD-07 removed: nothing is drawn outside the backend |

## Impact on the Living Specification

| Specification | Requirement | Change |
|---|---|---|
| `specs/001-keys-and-identity/spec.md` | FR-001 | `[pending]` → `[implemented]` |
| `specs/004-transport/spec.md` | FR-002, FR-018, FR-032, FR-033, FR-034, FR-037, FR-038, FR-040, FR-041, FR-042 | `[pending]` → `[implemented]`, with Code and Test |
| `specs/004-transport/spec.md` | AD-01, AD-02 | changed: the hybrid in `cygnus-sntrup761` |
| `specs/004-transport/spec.md` | AD-05, AD-06 | changed: the backend's Initial cipher; the transport's own primitives |
| `specs/004-transport/spec.md` | AD-07 | removed |
| `specs/005-configuration/spec.md` | FR-001, FR-003 | `[pending]` → `[implemented]` |
| `specs/deviations.md` | the 13 rows above | removed |

## Project Structure

### Documents of this feature

```text
specs/004-transport/
├── spec.md
├── checklists/
├── plan.md              # This file
├── research.md
├── data-model.md
├── quickstart.md
├── contracts/api.md
├── tasks.md             # /speckit-tasks
└── features/
    └── 026-crypto-backends/   # Where the six above move in the PR that closes the work
```

### Source code

```text
Cargo.toml                                     # the new crate a member
crates/cygnus-core/Cargo.toml
crates/cygnus-core/src/lib.rs
crates/cygnus-core/src/backend/mod.rs          # new: the interfaces and the backend's check
crates/cygnus-core/src/backend/tests.rs        # new
crates/cygnus-core/src/random/mod.rs           # OsRandom leaves
crates/cygnus-core/src/tls/mod.rs              # the provider from a backend; KEPT by object
crates/cygnus-core/src/tls/adapt.rs            # was custom.rs: the adapters
crates/cygnus-core/src/tls/kx.rs               # leaves, moved to cygnus-sntrup761
crates/cygnus-core/src/tls/tests.rs
crates/cygnus-core/src/transport/endpoint.rs   # bind<B>; the Web PKI from the backend
crates/cygnus-core/src/transport/{tests,relayed}.rs
crates/cygnus-core/src/config/{mod,toml,tests}.rs
crates/cygnus-core/tests/backend/mod.rs        # new: the tests' backend, AWS-LC
crates/cygnus-core/tests/{silence,simulated}.rs
crates/cygnus-sntrup761/                       # new: Cargo.toml, README.md, LICENSE, src/{lib,tests}.rs, tests/handshake.rs
tests/contracts/cargo-deps.sh                  # SC-004; the new crate's closed lists
tests/fixtures/cargo-deps/                     # a backend crate and feature outside development refused
docs/tls.md, docs/config.md, docs/random.md, docs/backend.md (new), docs/organization.md
README.md, crates/cygnus-core/README.md, crates/cygnus-sntrup761/README.md, AGENTS.md
```

**Structure decision**: the interfaces are pure and live in one module, `backend/` (constitution III,
*One place per interface*); their translation to the TLS library stays in `tls/`, the one module that
names it. The hybrid is a workspace crate beside `cygnus-core`, depending on it and never the other way.
The tests' backend is test code, one file, outside every build of the library.

## Complexity Tracking

No violation to justify.
