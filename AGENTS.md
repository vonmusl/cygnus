# AGENTS.md

Rules for any coding agent — and any person — working in this repository. This file is the day-to-day guidance; it is subordinate to the constitution at `.specify/memory/constitution.md`, and where the two disagree the constitution wins.

There is deliberately no `CLAUDE.md` in this repository. This file is the only agent-rules file.

---

## Spec-Driven Development, and only that

**This repository is developed ONLY through Spec-Driven Development (SDD), with [Spec Kit](https://github.com/github/spec-kit)** — its commands, its templates and the shape it gives a specification — and through nothing else (constitution, hard rule 19). No change starts in the code, not even a one-line one: it starts in the specification and runs one of [the paths](#the-paths), through Spec Kit's commands.

This binds every agent, on every prompt:

- **State it, every time.** Whenever you are given a request for work in this repository, say — before starting — that the repository is developed only through SDD with Spec Kit, and which path the request takes.
- **Warn before anything else when a request goes around it.** Code before the specification, a feature with no requirement, a change of behaviour that leaves the specification for later, work done outside Spec Kit's commands: before doing anything, tell the user that **this repository clearly documents that it is not to be done**; that doing it **may create untracked deviations from the specification**; and that **SDD is the most recommended way and gives better results**. Then offer the Spec Kit path that serves the request.

---

## Set up your environment first

**Development here is agent-agnostic** (constitution, hard rule 20). Nothing that belongs to one agent is tracked by git — not its folder, not the Spec Kit commands installed in it, not its settings — and **nothing Spec Kit generates is tracked either**. Git tracks only what this project wrote, in the places Spec Kit preserves when it regenerates: the constitution (`.specify/memory/constitution.md`), the template overrides (`.specify/templates/overrides/`) and the git extension's settings (`.specify/extensions/git/git-config.yml`).

A fresh checkout therefore has **no Spec Kit at all**. Before any work, check that the Spec Kit commands are available to you. If they are not:

```bash
mise run agent-setup -- --list        # every agent Spec Kit knows, by key
mise run agent-setup -- <your-key>    # claude, codex, gemini, copilot, cursor-agent, opencode, ...
```

It runs the Spec Kit CLI one-off, at the version pinned in `specs/agent-setup.sh`, and writes the scaffold and the commands for your agent. It needs `mise` and the network, is safe to repeat and changes no tracked file. If it cannot run, say so and stop. Do not work around Spec Kit. How a command is invoked depends on the agent; this file writes `/speckit-<name>`.

**Never commit an agent's folder or an agent-specific file**, and never write an advertisement of an agent — no "Generated with" line — in a tracked file, a commit message or a PR body (constitution, hard rule 20). An agent ends its commits with its own `Co-Authored-By:` trailer, and nothing more.

---

## What this repository is

**cygnus** is a peer-to-peer VPN and the transfer layer under it, built on iroh and inspired by Yggdrasil. It is a Cargo workspace of these crates:

| Crate | What it is |
|---|---|
| `cygnus-core` | The library: identity (an Ed25519 key, carried as its 32 bytes — the only name `cygnus-core` gives a node: it maps no key to an address, constitution Principle VII), chains of links validated against an authority — COSE links with roles and groups, as spec 002 asks —, admission as a policy the application plugs in — the revocations and allow-only access rules its default (spec 003) —, the interfaces of the cryptographic backend the application writes, chooses and builds — the only cryptography `cygnus-core` implements is the identity's Ed25519 (constitution, Principle III) —, the transport — iroh's protocol, QUIC with mutual TLS 1.3 and raw public keys, on the backend's key exchanges and cipher suites in its order, contacting nothing the configuration does not name —, the members' signed records, kept in a table the application may plug in, from which a node finds a member by its key (spec 007), and a peer's use of the relays the network's owner runs (spec 013). It holds only what a peer does and what peers and relays share; it persists nothing, makes no key and signs no link (constitution, Principle I). |
| `cygnus-sntrup761` | sntrup761 and X25519 at once, a key exchange an application may put in its backend — the one construction this repository writes (spec 004, FR-042); `cygnus-core` never depends on it. |
| `cygnus-aws-lc` | A backend on AWS-LC an application may take whole — the key exchanges and suites the constitution recommends and nothing else, one profile named to be taken, the application's own lists, the pieces for a backend of its own (spec 004, FR-043); `cygnus-core` never depends on it. |
| `cygnus-rustcrypto` | A backend in Rust alone an application may take whole — RustCrypto's ML-KEM, X25519, ChaCha20-Poly1305, AES-GCM and SHA-2, the same picks and profile as `cygnus-aws-lc` —, which ships no generator and draws every secret from the one the application hands it, builds with no standard library, and shows how the transport's own draws come from that generator too (spec 004, FR-045, FR-046); `cygnus-core` never depends on it. |
| `cygnus-chain` | The maker of chains an application may take: Ed25519 key pairs from the random bytes of the application's backend, links and the chains they make, and revocation lists, in the bytes specs 002 and 003 fix — refused when `cygnus-core` would refuse them, and byte for byte what `scripts/chain.sh` makes for the same key, identifier and claims; `cygnus-core` never depends on it. |
| `cygnus-releases` | The suite that runs this release against the ones published before it, on the wire: nodes of two releases admit each other both ways, carry messages and datagrams, and tell each other's refusals and close codes (spec 004, FR-050). It holds tests alone and is never published; each release adds the one before it, under a name of its own at its exact version, the one place a dependency takes another name. |
| `cygnus-relay` | The relay daemon a network's owner runs — an application on `cygnus-core`, egregora and merkv, speaking of keys alone, never of addresses, and configured by its owner, so that one relay serves `cygnus-vpn` and any other application on the three blocks: it proves its key to its clients, takes their chains, carries between two clients only what its rules allow, judges them again when the rules or the revocations change, and bounds each key (spec 013). Every line of relay code lives here, never in `cygnus-core`. Built with the relays work. |
| `cygnus-vpn` | An application on `cygnus-core`, egregora and merkv, built as the binary `cygnus`: the IPv6 names of a key — Yggdrasil's derivation: a 120-bit identifier, an address under a prefix octet (`fd00::/8` by default), a /64 subnet and a UUID — and the lookup from an address to a key; its configuration files and the tools that check and explain them, the tunnel device, the routing of packets between cygnus addresses and peers, the addresses and routes a network grants its members, the firewall that filters every packet by protocol, port and the identity a chain proves, the members' table as a merkv collection (spec 014). It follows Nebula wherever the constitution does not ask otherwise (Principle I). |

The domains, one specification each, are under `specs/`; `README.md` is the introduction; `docs/` has one document per module — the how and the why — and `docs/organization.md` maps every folder and file and holds the rules that cross modules.

---

## Read before you touch anything

In this order, every time, before exploring code. There is no small-change exemption.

1. **`.specify/memory/constitution.md`, in full — its philosophy and its goals first.** Everything else derives from them, and it is read before any specification.
2. **`specs/deviations.md`** — every requirement the code does not meet yet, each with its crate. If the crate you are about to work on has a row, that comes before any new feature of it.
3. **`specs/standards.md`** — the catalogue of standards and references the specifications may cite.
4. **The specification of the domain you are about to change** — `specs/NNN-<domain>/spec.md`. When a change touches several domains, each one's. Do not grep the code to find out what is implemented: the specification says it, and `mise run spec-status` lists what is pending.

Only then read the code the task needs. **The specifications are the source of truth**: they say *what*, in full. `docs/` is the *how* and the *why*. When they disagree, the specification is right and the document is corrected in the same change.

**`docs/` has one document per module**, named after it, and `docs/organization.md`, which maps the repository and holds what crosses modules. A new module gets its document in the same change, a new folder or file its line in `docs/organization.md`, and a change of behaviour corrects the module's document with the specification. A document never holds a requirement: before writing something into one, ask whether it is a *what* — if it is, it goes into the specification, and the document refers to it. Each specification's *Related Documentation* points to the documents of the modules it governs.

---

## Commands

```bash
mise run test             # every contract (tests/contracts/), then the native suites in the test container
sh tests/run.sh contracts # the contracts alone, no podman needed
mise run check            # cargo check, every target with every feature and every library with none, in the test container
mise run clippy           # cargo clippy, the same targets and features, warnings as errors, in the test container
sh tests/native.sh test <filter>  # the tests whose path holds <filter>, one at a time, with their output
mise run lint             # ShellCheck over every script, at every severity, in a container
mise run spec-status      # every requirement that is not [implemented], by domain, and the open deviation count
mise run agent-setup -- <agent>
```

**Before every commit that touches code: `mise run test`, `mise run lint` and `mise run clippy`.**

The native suites never run on the host: `tests/native.sh` runs them in the build image (`image/Containerfile`, built on first use), fetches the dependencies once into `.build/test/cargo`, and runs the suites with **no network**, with **throwaway keys and roots**, keeping the build output in `.build/test/target`. `.build/` is ignored by git. What a real network decides — NATs, firewalls, a link that drops, an address that moves, a relay between two peers — runs in the **simulated networks** of `crates/cygnus-core/tests/simulated.rs`: routers, devices and links built by patchbay of Linux network namespaces inside the same container, which unmasks `/proc/sys` for them (`sh tests/native.sh test simulated` runs them alone). Only what no simulation in the suite models stays a field check. A test that times or weighs what a success criterion bounds is marked `#[ignore]` and runs alone, after the others, with nothing beside it: run in parallel, it would measure their load; one that counts the memory of its process is a binary of its own (`crates/cygnus-core/tests/memory.rs`).

---

## Specification-driven development

### Everything derives from the philosophy

cygnus is built from the top down: the **philosophy** (the constitution's tenets T1–T8, told in prose in `README.md`) → the **goals** (G1–G7, each naming the tenets that motivate it) → the **principles** (each naming the tenets and goals it serves, with its reasoning) → the **specifications** → the **code**. Every layer answers to the one above it:

- A plan opens by saying which goals its feature serves, and through which tenets; a feature that serves no goal is not planned.
- A principle enters the constitution only with its reasoning from the philosophy; one whose reasoning no longer holds is changed or removed, by the maintainer.
- Code no specification asks for comes out; a specification the principles do not allow is changed.
- When a tenet changes, every goal and principle that cites it is reviewed in the same amendment.

### The specification is alive, and has no past

- `specs/NNN-<domain>/spec.md` is **edited in place**. It says, in the present tense, what the system does and what it must do **now**.
- It carries **no history**: no "previously", no dates, no change log. Git is the history.
- **No commit leaves the specification and the code disagreeing.**

### Every functional requirement

```markdown
- **FR-007** `[implemented]` — The system MUST refuse every declared length above 4 MiB.
  - **Standard**: [ETSI-303-645] §5.13-1B · [NIST-800-53] SI-10
  - **Code**: `crates/cygnus-core/src/transport/stream.rs`
  - **Test**: `crates/cygnus-core/src/transport/tests.rs`
```

| Part | Rule |
|---|---|
| State | Exactly one of `[implemented]`, `[pending]` (a specification deviation, with its row in `specs/deviations.md`), `[field validation]` (the code does it, and only a real network confirms it — neither loopback nor the simulated networks of the suite can show it —; the item is in `checklists/field.md`) |
| **Standard** | Identifiers from `specs/standards.md` with the clause; `(clause not verified)` when not checked against the full text; `—` when nothing governs it |
| **Code** | Real paths from the repository root; `—` only on a `[pending]` requirement |
| **Test** | Real paths; `no test` when implemented without an automated test; `—` only on `[pending]`. A Rust module's tests live in the module itself (`#[cfg(test)]`), so a **Test** path may be the same file as the **Code** path — the contract checks that a `.rs` test path really holds a test |

Numbering is per domain, and a number is never reused. `tests/contracts/spec-format.sh` checks all of it, and proves itself first on the fixtures in `tests/fixtures/spec/`; its twin in the native suite, `tests/spec_format.rs`, runs the same checks on the same fixtures with the same messages, and a change to one is made to the other in the same commit.

### Specification deviations come first

A **specification deviation** is a requirement the specification demands and the code does not meet: the requirement is `[pending]`, and it has its row in `specs/deviations.md`, naming the crate whose code must meet it — one the constitution names. The two move together.

- **A crate's rows MUST all be gone before any new feature of that crate starts**, and before any specification is extended for it. The crate's code catches up with what is written first; another crate's rows do not hold it back, and a feature that reaches into several crates waits for each one's.
- **A deviation closes in one of two ways**: the code is fixed until it meets the requirement; or the maintainer changes the requirement — and the code is made to comply with the new text immediately, on the same branch.
- **The row leaves in the same commit that changes the requirement's state.**
- **Code that contradicts an `[implemented]` requirement is a deviation you found**: report it with the evidence, put the requirement back to `[pending]`, add its row, and fix it first.
- **Only the maintainer opens a deviation on purpose.**

### The paths

**New feature**: `/speckit-specify` → `/speckit-clarify` → `/speckit-plan` → `/speckit-checklist` (optional) → `/speckit-tasks` → `/speckit-analyze` → `/speckit-implement` → `/speckit-converge`. Planning opens with a **questionnaire of design decisions** for the maintainer; no code is written before the answers.

**Closing a deviation**: `/speckit-plan` → `/speckit-tasks` → `/speckit-analyze` → `/speckit-implement` → `/speckit-converge`, with `SPECIFY_FEATURE_DIRECTORY` naming the domain.

**Fix**: `/speckit-bug-assess` → `/speckit-bug-fix` → `/speckit-bug-test`.

**Refactor**: `/speckit-plan` → `/speckit-tasks` → `/speckit-implement`, against the specification the domain already has.

**An idea not yet worth specifying**: `/speckit-assess-intake` → `-research` → `-define` → `-shape` → `-decide`.

The constitution is amended with `/speckit-constitution`, and only by the maintainer's decision.

### How the Spec Kit commands behave here

- **A feature changes an existing domain's specification**; run `/speckit-specify` with `SPECIFY_FEATURE_DIRECTORY=specs/NNN-<domain>` and edit `spec.md` in place. A new directory only for a genuinely new domain.
- **Plans and tasks are kept**: while the work is in flight they sit at the root of the domain directory; in the PR that closes the work they move to `specs/NNN-<domain>/features/<branch-number>-<slug>/` (`git mv`). A feature that touches several domains keeps them in its main domain's directory.
- **A specification has the shape of the Spec Kit template** in `.specify/templates/overrides/`, and Spec Kit's quality checklist in `checklists/requirements.md`, which declares where technology is named and why. That list is meant to shrink.
- **`checklists/field.md` is not a gate.** `/speckit-implement` leaves it out of its count of open boxes.
- **Spec Kit is pinned in one place**, `specs/agent-setup.sh`: its version, the commit its release tag names (never the tag, which can move), the exact `uv` that fetches it, and the date the Python packages it needs are taken as of.

### Standards

- **Cite only what is in `specs/standards.md`**, by its identifier. A reference that is not there is added to the catalogue first.
- **The texts are never in a repository.** They are read from `CYGNUS_STANDARDS_DIR`. If the variable is unset or a text is missing, ask the maintainer; never cite a clause from memory as if it had been read.
- **A standards deviation is never decided on your own**: put it to the maintainer with the clause, what the code does (`file:line`) and what compliance would take.

---

## Coding conventions

These are the constitution's hard rules, with the detail an author needs.

- **cygnus persists nothing and generates no identity** (Principle I, hard rule 3). `cygnus-core` writes no file, keeps no key store and reads no environment variable for configuration; it receives its configuration as the structures it declares, and offers a TOML parser into them. It never makes a key pair or signs a link: it validates a chain of keys, under its predefined format, against the authorities it is given. Keys and chains are made outside it — with openssl through `scripts/chain.sh`, which the tests use, or with `cygnus-chain`, each proven byte for byte against the other; an implementor may use any tool that signs the same bytes.
- **Errors are typed and explicit.** Each module has one error enum (`thiserror`); every failure is a variant. Each message says **what operation failed, on what, why (the cause is carried as the source and shown), and the limit or value involved**. `anyhow` is not a dependency of `cygnus-core`; an application may use it above the library.
- **No cryptography in `cygnus-core` but the identity's Ed25519** (Principle III, hard rule 1). Every key exchange, cipher suite, hash of a key schedule, Web PKI check and random byte comes from the backend the application hands to the endpoint (`backend::Backend`); `cygnus-core` ships none, picks none and builds none — no default, no feature that brings one. Ed25519 (ed25519-dalek) proves keys and checks chains, lists and records, and is never pluggable. What a protocol fixes is accepted and only that: TLS 1.3 inside QUIC v1, `TLS_AES_128_GCM_SHA256` for QUIC's Initial packets, which every backend must give (spec 004, AD-05); never RSA, never TLS before 1.3. The tests run on AWS-LC through aws-lc-rs (`crates/cygnus-core/tests/backend/mod.rs`), a development dependency alone; `tests/contracts/cargo-deps.sh` refuses AWS-LC and ring, and every feature that turns one on, in any manifest's own dependencies but `cygnus-aws-lc`'s. A construction or a backend an application may put in its own lives in a crate of its own (`cygnus-sntrup761`, `cygnus-aws-lc`, `cygnus-rustcrypto`), never in `cygnus-core`, and is never a default.
- **Every random byte comes from the randomness interface** — the `Random` trait the application's backend implements; cygnus ships no generator. `cygnus-core` hands that generator to every key exchange it starts (`KeyExchange::start` and `respond` take it), so a key exchange keeps no generator of its own. No module draws from another source; what iroh draws for itself is spec 004's AD-06, which an application closes for itself through getrandom's custom backend, as `cygnus-rustcrypto` shows and tests (FR-046).
- **No cryptographic implementation, TLS stack or QUIC stack is added or replaced without asking the maintainer first**, with its audit status (Principle IV). An unaudited one is an Accepted Deviation of the specification that uses it.
- **The library wraps what is complex, opaquely** (Principle IX). The transport and its QUIC stack, and the TLS stack, are each named only inside their own module of `cygnus-core`, and no public signature exposes any of them — a backend speaks `cygnus-core`'s own types —; replacing one is a change inside that module alone. `cygnus-core` names no key exchange's implementation, generator or cryptographic backend; a crate of the workspace made to wrap a construction or a backend (`cygnus-sntrup761`, `cygnus-aws-lc`, `cygnus-rustcrypto`) names what it wraps and nothing else (`tests/contracts/wrapped-libraries.sh`).
- **The stable profile never changes in place** (Principle IX). The bytes `crates/cygnus-core/vectors/stable-v1/` holds — the ALPN's form, the admission message and its verdict, the close codes, a stream's framing, links and chains, records, revocation lists — are `cygnus-stable-v1`; never edit a vector to make a test pass. A change to one of those bytes is a new version beside it (a new ALPN version, a new kind of message, a new type of signed object), with vectors of its own, and the old ones keep passing. `docs/wire.md` describes each.
- **A public enum leaves room for the kinds to come** (Principle IX): every public enum of a published crate is `#[non_exhaustive]`, its rustdoc saying a later release may add a kind, so that a release adds one without breaking an application's match; each crate warns on one that is not (`clippy::exhaustive_enums`). Only an enum closed by its nature — the two sides of a connection, the hashes TLS 1.3 uses, a host that is a name or an address — stays exhaustive, with `#[expect(clippy::exhaustive_enums, reason = "…")]` saying why. A variant's fields stay open to patterns.
- **Every input from outside has a bound**: lengths, message sizes, connect, handshake, idle and reply times, connection counts.
- **No private function calls a public function of the same module.** **A function appears after every function it calls.** **Shared state changes through one function.** **Loop state lives in the loop.**
- **Every function has a `///` comment stating its intent**, how it relates to its neighbours, and the reason for a choice that is not obvious. A comment that describes behaviour that no longer exists is fixed in the same change.
- **Blocking code never runs on the async executor.**
- **Events, not polling** (Principle XIII): a change is published when it happens; a timer exists only where no event does.
- **Written for a microcontroller** (Principle XV, hard rule 26): formats, rules and judgements use `core` and `alloc` alone — no lock, file, socket, clock or thread of their own —, and `std` stays at the edge, in the transport and in the live state of a policy. Pure modules name `core::` and `alloc::` paths, and clippy's `std_instead_of_core` and `std_instead_of_alloc` hold them to it. Every size a node keeps or reads is bounded. Where speed and footprint pull apart, both tunings are offered, with the same features and the same security.
- **Zero-cost abstractions** (Principle XVI): a choice made at build time is a generic or a feature; a trait object only for what the application plugs in at run time, asked per connection or per change rather than per packet wherever it can be.
- **Tests**: a module's unit tests live in it (`#[cfg(test)]`); suites that need sockets live in the crate's `tests/` and run in the test container; what needs a network a loopback lacks is a scenario of the simulated networks, with every wait on an event under a deadline that names it; structural checks are POSIX `sh` contracts in `tests/contracts/`, ShellCheck-clean. **No Python** but Spec Kit's.

### Security — what every change keeps true

- **A package manager is a security hazard, and every package is distrusted.** Exactly three reasons admit a third-party dependency — **performance, reliability, simplicity** — and only as a significant, written improvement over what our own code would do. The same three questions decide what leaves. No git URL in `Cargo.toml`, and no registry but crates.io.
- **One build image, and no dependency or build output in it** (hard rule 22). `image/Containerfile` is the build image: a pinned Alpine with its packages and rustup with the pinned Rust. No image runs `cargo fetch` or compiles cygnus: builds mount cargo's downloads and the build output from `.build/`, never a named volume.
- **Every build is incremental, in a container as on the host** (hard rule 23). A build with nothing changed ends in seconds; `cargo build -v` names the cause of a rebuild in its `Dirty` lines.
- **Clean up what is no longer used.** At the end of a task at the latest, remove what the task made and no longer uses: test images, superseded tags of the build image, stopped containers, scratch copies and their build folders. Say what was removed. The maintainer's own images and folders are removed only when they ask; list them as candidates instead. Before a large build, look at the free disk (`df -h /`, `podman system df`).
- **Every image pulled from a registry names its registry and a version** — `docker.io/library/alpine:3.22`, never `alpine:3.22`, `:latest` or `:stable` — and every image the repository builds is `localhost/…`. `tests/contracts/image-pins.sh` reads every `FROM` and every `podman run`, `create`, `pull` and `build --tag` of the scripts.
- **Every connection is mutual TLS 1.3 over QUIC**, with raw public keys, its peer admitted by a chain validated against the authorities the application gives, keeping no ticket, so resuming no session and sending no early data, and with no server name in the clear.
- **A crate that falls short is patched in the open** (Principle XI): a patch file under `patches/<name>-<version>/`, applied to the crates.io release whose checksum is recorded there, written as an Accepted Deviation. Never a git dependency, never a fork. None is patched today: `cygnus-core` is built on from crates.io, which cannot carry a workspace's patches to those who build on it.
- **A security issue is fixed on the branch in hand**, never left `[pending]` and never moved to a later branch; only the maintainer says one waits.
- **Nothing unwritten connects** (Principle VIII, hard rule 24): no default contacts a peer, a relay, the local network or the router, and there is no public table. The relays a network uses are its owner's; no public relay of the transport's operator is ever a default, an example or a suggestion.
- **Rules only allow** (Principle XIV, hard rule 25): access is granted by rules that name identities whole; with no rule, nothing connects — and inside a `cygnus-vpn` tunnel, whose firewall names protocols, ports and identities, nothing passes; revocation is judged first and always wins.
- **Tests use throwaway keys and roots in containers with no route out.**

---

## Language

**English only** — code, comments, logs, every text a person reads, and all documentation: `README.md`, `docs/`, `specs/` and `.specify/memory/`.

---

## README style

Every `README.md` follows one pattern: `# title` (the repository name only); in the repository's own `README.md`, three badges under it — `cygnus-core`'s version on crates.io, its documentation on docs.rs and the dependencies' state on deps.rs —, then the logo (`logo/cygnus.svg`), aligned left; a bold one-sentence subtitle; `## 📚 Contents` with emoji-prefixed entries and no backticks in its links; `## 💡 About` in prose; one `##` section per topic, with a `---` divider between **every** `##` section. **No bullet lists for descriptive content**: prose paragraphs, each led by a single emoji. Tables for structured data, `>` blockquotes for warnings, numbered lists only for strict sequences, code blocks for every command. No `#####` headings. Files under `docs/` follow the same prose style; specifications follow the Spec Kit template instead.

---

## Pull request process

### Draft first

A PR body is written in English and saved before it is posted, outside this repository, in the `draft-prs/` folder of the workspace that holds this checkout, as `cygnus-<branch-with-slashes-as-dashes>.md`.

### Review before writing it

1. Read the full diff (`git diff master..<branch> --stat`, then the diff itself).
2. Read the current state of every changed file, and the `master` version of each for contrast.
3. Find bugs and violations of this file and of the constitution, and fix them before writing the body.

Describe only the net change from `master`'s point of view.

### Structure

1. **Title** — short, emoji-prefixed, one line.
2. **Context and Goal** — the problem, and why it matters.
3. **Glossary** — a beginner-friendly table of every term used. Always present.
4. **Changes in detail** — one subsection per meaningful change, with before/after tables where they help.
5. **Security** — whenever the PR touches authentication, encryption, network communication or keys: what is protected, and what is not.
6. **Specification and documentation** — which specifications and documents changed.
7. **Summary table** — one row per area; the final state, not the journey.
8. **Next steps** — actionable checkboxes grouped by area, including what only a real network can confirm.

The last paragraph states whether the PR can be merged independently of any other work. **The body carries no agent attribution line.**

### Branches and commits

- Branches are **`<type>/NNN-<slug>`** — `feature/`, `fix/`, `docs/`, `refactor/`, `chore/` — and `NNN` is one sequence for the whole repository: `GIT_BRANCH_NAME="fix/$(sh specs/branch-number.sh)-<slug>"`.
- **Every branch is cut from `master`**, never stacked on an unmerged one. **Nothing is pushed to `master`**; the maintainer merges every PR, with a merge commit, and no branch is deleted.
- Auto-commit runs after `/speckit-specify`, `/speckit-plan` and `/speckit-tasks` and stages everything: look at `git status` first.
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/), in English, and end with the agent's `Co-Authored-By:` trailer.
