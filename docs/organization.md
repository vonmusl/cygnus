# Organization

**The map of the repository — every folder and file, what it holds and why — and the rules that cross modules.**

---

## 🗺️ The repository

🧭 The table lists what git tracks. What Spec Kit generates for an agent — the agent's folder and most of `.specify/` — exists only per machine and is ignored (`.gitignore`).

| Path | What it holds |
|---|---|
| `README.md` | The introduction |
| `AGENTS.md` | The day-to-day rules for people and coding agents, subordinate to the constitution |
| `LICENSE` | The terms: the Mozilla Public License 2.0 |
| `logo/` | The logo in its three forms — on its night sky, on no background, in black and white —: the Swan in sky blue bridging Vega and Altair, the Summer Triangle in light red, every star where the sky has it (`README.md`, "The name") |
| `mise.toml` | The repository's tasks |
| `Cargo.toml`, `Cargo.lock` | The workspace and every locked package |
| `crates/cygnus-core/` | The library, which names a node by its key alone: identity, chains and the COSE envelope they share with revocation lists and members' records, the admission interface, the access rules and revocations that are its default policy, the lists, the orderings of the records a node signs, the members' records, their table and the store that keeps them, the interfaces of the application's cryptographic backend and the TLS made of it, the check of a relay's certificate by its key, a peer's use of relays — the ones it declares and the ones its network announces —, the introduction protocol's messages and the introductions it makes, takes and asks for, the transport, the configuration |
| `crates/cygnus-core/README.md` | The library's page on crates.io: what it holds, its features, its status |
| `crates/cygnus-core/LICENSE` | A link to `LICENSE`, so the published library carries its terms |
| `crates/cygnus-core/vectors/stable-v1/` | The stable profile's vectors, shipped in the package: the bytes of a connection, links and chains, a revocation list, a member's record and the introduction protocol's messages, from keys of public seeds, which every release checks and never edits (`docs/wire.md`) |
| `crates/cygnus-core/tests/backend/mod.rs` | The tests' cryptographic backend, AWS-LC through aws-lc-rs: the one file the unit tests take in and the integration tests declare as a module, never a dependency of a crate built on the library |
| `crates/cygnus-aws-lc/` | A backend an application may take whole: AWS-LC with what the constitution recommends and nothing else, its one profile, the application's own lists from those, and each piece for a backend of the application's own type; the library never depends on it |
| `crates/cygnus-aws-lc/README.md` | The crate's page on crates.io: what it offers, how to take it |
| `crates/cygnus-rustcrypto/` | A backend in Rust alone an application may take whole: RustCrypto's implementations of what the constitution recommends, over the application's own generator, every secret drawn from it, `no_std`; its tests include the program that sets the transport's random-number hook; the library never depends on it |
| `crates/cygnus-rustcrypto/README.md` | The crate's page on crates.io: what it offers, how to take it, and the hook that sends the transport's draws to the same generator |
| `crates/cygnus-chain/` | The maker of chains, which the library never depends on: Ed25519 key pairs from the application's backend and their PKCS #8 text, a signer that issues links and signs revocation lists, refusing before it signs what the library would refuse; its tests remake `scripts/chain.sh`'s set byte for byte |
| `crates/cygnus-chain/README.md` | The crate's page on crates.io: what it makes, how to use it |
| `crates/cygnus-releases/` | The suite across releases, never published: `tests/releases.rs` runs this release against the two published before it — each under a name of its own, at its exact version, on the backend published beside it — on loopback, both ways |
| `crates/cygnus-sntrup761/` | sntrup761 and X25519 at once, the hybrid key exchange an application may put in its backend: the one construction this repository writes, which the library never depends on |
| `crates/cygnus-vpn/` | The VPN, an application on the library: for now the IPv6 names of a key — identifier, address, subnet, UUID —, `no_std` |
| `scripts/chain.sh` | Makes keys, COSE links, chains, revocation lists and a relay's self-signed certificate with openssl in POSIX `sh`, and the tests' throwaway set: good chains and lists, one broken chain per rule, lists the policy must refuse, and the relays' certificates |
| `.gitignore` | What git never tracks: build output, agents' folders, Spec Kit's generated scaffold |
| `.specify/memory/constitution.md` | The constitution: the philosophy, the goals that follow from it, and the principles that follow from both |
| `.specify/templates/overrides/` | The templates of a specification, a plan, a task list, a checklist and the constitution |
| `.specify/extensions/git/git-config.yml` | How Spec Kit's git extension names branches and commits |
| `specs/standards.md` | The catalogue of standards the specifications may cite |
| `specs/deviations.md` | Every `[pending]` requirement, one row each with its crate — a crate's rows gone before any new feature of it |
| `specs/agent-setup.sh` | Sets a checkout up for one coding agent, with Spec Kit pinned |
| `specs/branch-number.sh` | The next branch number, one sequence across every branch type |
| `specs/status.sh` | What the specification still asks for, by domain |
| `specs/NNN-<domain>/` | One domain: `spec.md`, `checklists/`, and the plans of its features under `features/` |
| `image/Containerfile` | The one build image: a pinned Alpine with the tools the simulated networks use, and a pinned Rust; nothing cygnus builds |
| `tests/run.sh` | Every contract, then the native suites |
| `tests/native.sh` | The native suites, in the build image, with no network; then the hook's test, built with the transport's random-number hook set, in a target of its own |
| `tests/lint.sh` | ShellCheck over every script, in a pinned container |
| `tests/contracts/` | The structural contracts, each proven on its fixtures first |
| `tests/fixtures/` | The fixtures the contracts prove themselves on |
| `crates/cygnus-core/tests/memory.rs` | The test of what a connection holds, idle and written full one way, every allocation of its process counted by an allocator of its own, a binary of its own run alone (spec 004, SC-007) |
| `crates/cygnus-core/tests/silence.rs` | The test that an endpoint with only its credentials, an empty relay map and a rule that allows relays sends nothing, a binary of its own |
| `crates/cygnus-core/tests/simulated.rs` | The simulated networks: NAT routers, firewalls, links and iroh's relay server in Linux network namespaces, built by patchbay, and the scenarios a real network decides — a binary of its own, with no harness |
| `tests/spec_format.rs` | The Rust twin of `tests/contracts/spec-format.sh`, run by the native suite once the workspace has a crate that holds it |
| `docs/` | The how and the why, one document per module, and the bytes on the wire that stay (`wire.md`) |

---

## 🧱 Rules that cross modules

📐 **The specification is the what, the document is the how.** A document here never holds a requirement; when it explains a module, the module's specification says what the module must do, and the document says how and why it does it.

🧾 **One document per module.** A new module gets its document in the same change, and a new folder or file gets its line in the table above.
