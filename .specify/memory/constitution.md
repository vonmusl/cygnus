# cygnus Constitution

cygnus is built from the top down, and every layer answers to the one above it. The **philosophy** is
the root: what cygnus believes. The **goals** follow from it: what cygnus sets out to do. The **core
principles** follow from both: the constraints cygnus imposes on itself to reach its goals without
betraying its beliefs. The specifications under `specs/` follow from the principles, and the code from
the specifications. Every goal names the tenets that motivate it, and every principle the tenets and
goals it serves; a principle that serves none has no place here. Every specification, every plan and
every line of code is checked against what is written here; where a document in `docs/`, a code
comment or a local rule says something else, this constitution prevails.

Standards and references are cited by their identifier in [`specs/standards.md`](../../specs/standards.md).

## Philosophy

What cygnus believes. The README tells it in prose; these are its tenets.

- **T1 — Your computers are yours to reach.** Anyone should be able to reach any computer they own,
  from anywhere, directly — not by a detour through someone else's.
- **T2 — No trusted third party.** Nothing that its owner does not control stands between two
  machines, and what proves who a machine is, is mathematics, never someone else's database — as
  Satoshi Nakamoto's peer-to-peer cash did away with the institution between two parties.
- **T3 — The network belongs to its owner.** Digital sovereignty: whoever holds a network's root
  decides who joins it and who leaves it, and keeps their secrets and their data on their own ground —
  the cloud in reverse, and the high ground taken back, as hyground put it.
- **T4 — Free as in freedom.** The software is free to run, study, change and share, as GNU defines
  free software, under the Mozilla Public License 2.0, and it stays so: a change to one of its files
  stays under that license, while anyone may build on it, in the open or not, linked statically or
  not, on a server or in firmware; and whoever uses it is free to leave, for there is no account to
  close.
- **T5 — No center, no hierarchy.** No registry, no gatekeeper but the network's own owner, no
  central point to fail, leak or be switched off, and no server to ask; every node makes its own
  identity, as Yggdrasil showed a network can ([LIT-YGGDRASIL]). A network is its owner's, sized to
  them — many networks, each with its own root, not one global mesh.
- **T6 — Every machine its own address.** IPv6 as it was meant to be: an address for every machine,
  reachable end to end, not hidden behind a translation — and an address that comes from the
  machine's own key.
- **T7 — Direct and simple.** The shortest path between two computers is a straight line; simple
  things stay simple; the core holds the mechanisms, and the choices are left to whoever uses them.
- **T8 — Secure without compromise, and honest.** Every connection proven and encrypted with the
  strongest means available: encrypted end to end, so that what passes is uninspectable by anyone in
  between, and between cryptographic identities, so that neither end can be forged — the strongest
  guard a user's digital sovereignty has; as little as possible about anyone leaking; and whatever is
  not protected said out loud, never hidden.

## Goals

What cygnus sets out to do, each because of the tenets it names.

- **G1 — Every machine, one address away.** A stable IPv6 address from each machine's own key,
  through which a machine reaches any other its network allows, wherever both are — the VPN's layer,
  `cygnus-vpn`'s alone, over a `cygnus-core` that names every machine by its key. *From T1, T5, T6.*
- **G2 — Straight to the other end.** Connections that go directly between two machines, encrypted end
  to end, with no server needed; a relay, where one is needed, carries ciphertext and nothing else.
  *From T1, T2, T7, T8.*
- **G3 — Networks their owners run.** Admission by a chain of keys to the owner's root, judged by a
  policy the owner chooses — by default, rules that allow only what they name —, revocable at any
  moment; and the relays a network uses are its owner's too. *From T2, T3, T8.*
- **G4 — Found with no server to ask.** Any member of a network found from its key — and, in
  `cygnus-vpn`, from its address alone — by what its members tell each other, signed, with no server to
  ask — up to the size its owner runs, every bound written down. *From T1, T5, T6.*
- **G5 — A foundation, not a product.** The building block of efficient distributed systems of every
  kind and at every level of computing — peer-to-peer data exchange, VPNs, complex meshes of IoT
  devices —, from a server down to a microcontroller: a library of mechanisms with pluggable policies,
  free software, on which anyone builds what they need. It is one of three building blocks, beside the
  overlay egregora and the store merkv ([LIT-EGREGORA], [LIT-MERKV]), each usable on its own; the VPN,
  `cygnus-vpn`, is one composition of the three, the relay, `cygnus-relay`, another, and any
  application may be one more. *From T4, T7.*
- **G6 — The middleman retired.** The everyday needs that today go through a company's computers —
  reaching one's own machines, keeping one's own files — met by one's own machines, directly.
  *From T1, T2, T3.*
- **G7 — Secure and private by default.** The strongest cryptography — recommended by cygnus, chosen
  by its own applications, and never lowered by it in anyone's —, the least metadata, every limit
  written down. *From T8.*

## The Map

Each tenet, the goals it motivates, and the principles that carry it into the specifications.

| Tenet | Goals | Principles |
|---|---|---|
| T1 Your computers are yours to reach | G1, G2, G4, G6 | III, VII, VIII, XV |
| T2 No trusted third party | G2, G3, G6 | III, V, VI, VIII, XIV |
| T3 The network belongs to its owner | G3, G6 | I, V, VIII, XIV |
| T4 Free as in freedom | G5 | I, III, IX |
| T5 No center, no hierarchy | G1, G4 | VII, VIII, XV |
| T6 Every machine its own address | G1, G4 | VII |
| T7 Direct and simple | G2, G5 | I, III, VIII, IX, XI, XIII, XV, XVI |
| T8 Secure without compromise, and honest | G2, G3, G7 | II, III, IV, V, VI, VIII, X, XI, XII, XIV, XV, XVI |

## Core Principles

### I. Transfer Only

cygnus is a **transfer layer**: it proves who a peer is, admits or refuses it, carries bytes and
packets between peers under one end-to-end cipher, names every peer by its Ed25519 key, and finds a
member of its network from its key, in the records the members sign and share. It does nothing else.
`cygnus-vpn`, an application above it, presents each key as an IPv6 address (Principle VII).

- **cygnus persists nothing.** The library writes no file, keeps no key store, seals nothing at rest
  and reads no configuration from the environment. Where state and secrets live, whether they are
  encrypted at rest, and how configuration arrives — a file, an encrypted store, a request at run
  time — are the application's decisions.
- **Configuration is typed.** cygnus defines its configuration as structures and receives them filled
  in. It offers a parser from TOML into those structures, as the suggested format for configuration
  kept in files; an application is free to build the structures any other way.
- **`cygnus-core` generates no key pair and signs no link for an identity.** It validates a presented
  chain of keys against an authority, under the format it predefines. Roots, anchors, leaves, their
  keys and the links that sign them are made **outside it**, with any tool — `cygnus-chain`, a crate of
  this repository an application may take, among them (Principle V).
- **Members tell each other where they are, and carry no traffic.** What members share — the records
  each signs about itself and the network's revocation lists — travels among them by a replication the
  application plugs in, over connections admission accepted, and nothing else travels with it.
  `cygnus-core` judges every record and list before it is kept or passed on, bounds the table its
  lookups read, and judges again, when the node starts, every record the table already holds. The
  table lives in a store of `cygnus-core`'s own, in memory, by default, or in one the application plugs
  in through the interface `cygnus-core` declares, chosen when the application is built (Principle
  XVI) — where it keeps the records is then the application's, and `cygnus-core` still writes nothing.
  It keeps no links, replicates nothing of its own, and depends on no overlay and no replicated store.
  `cygnus-vpn` plugs in merkv over egregora ([LIT-MERKV], [LIT-EGREGORA]), its table a merkv
  collection held in memory. A packet
  between two nodes always travels on a connection between them, direct or through a relay the
  configuration names; no node carries traffic between two others but such a relay, and the relay
  carries only their end-to-end cipher (Principle III). A member of two networks — an **introducer** —
  may introduce a member of one to a member of the other: it tells the one whom to expect and at which
  relay, and the other which network to ask for; what the two then say goes between them, never
  through it.
- **Mechanisms in the library, policies plugged in.** `cygnus-core` is a meta-protocol, not a closed
  program: it holds the mechanisms — proving a key, checking a chain's links, carrying bytes, finding
  a node — and takes each policy as an interface the application implements, or as a default cygnus
  ships. Whom to admit is the first such policy: the revocations and the access rules are its default
  implementation (Principle XIV), never the only one.
- An application built on cygnus — `cygnus-vpn` and `cygnus-relay` in this repository among them —
  may read files, keep state and offer tooling; those are its own, and never reach into the library.
  `cygnus-vpn` is one composition of `cygnus-core`'s mechanisms and defaults, not the shape every
  application must take.
- **`cygnus-vpn` follows Nebula** ([LIT-NEBULA]) wherever this constitution does not ask otherwise:
  its firewall over the identities a chain proves, the addresses and routes a network grants its
  members, its tunnel device and how packets cross it — inside QUIC, for cygnus keeps iroh's protocol
  on the wire (Principle VIII). What is written here wins where the two differ: keys and chains rather
  than Nebula's certificates, the records the members share rather than a lighthouse to ask, no
  expiry. Code taken from Nebula keeps Nebula's MIT notice beside it.
- **`cygnus-core` is the peer's, and what peers and relays share.** It holds only what a peer does —
  its use of relays among it — and what a peer and a relay both need: keys, chains and their roles,
  the rules and the revocations, the TLS toward a relay. The relay is `cygnus-relay`'s alone: the relay
  daemon a network's owner runs, an application of its own over `cygnus-core`, egregora and merkv, as
  `cygnus-vpn` is. It speaks of keys alone, never of addresses, and its owner configures it, so that
  one relay serves `cygnus-vpn`'s networks and those of any other application built on the three
  blocks. No line of it lives in `cygnus-core`, so that a peer that serves no relay carries none of its
  code.

**Why:** a transfer layer that also stores, configures and issues grows three more attack surfaces
and forces one answer on every application. Each application knows best how to keep its secrets, and
whom to trust.

**From the philosophy** — T3, T4, T7; G2, G3, G5: a library that stores nothing and makes no key leaves
every secret and every byte of data with its owner, on the owner's ground (T3); keeping the mechanisms
in the library and the policies with the application keeps cygnus a foundation anyone may build on,
change, or leave (T4, G5), and keeps each part small enough to stay simple (T7). The members' links
carry records and never traffic because the shortest path between two machines is a straight line
(T7, G2).

### II. Fail Closed

Facing an ambiguity, the most restrictive default applies. A value that could not be read NEVER
becomes a default value. A peer that does not prove who it is exchanges no byte of application data.
A configuration that does not validate is refused whole, saying what is wrong; it is never completed
with a guess, and a reload that does not validate leaves the configuration in force untouched. A chain
that cannot be checked in full — a link that does not verify, an issuer that may not issue — grants
nothing.

**Why:** the silent error is the most expensive one. A value invented in one place becomes a wrong
decision in another.

**From the philosophy** — T8; G7: security without compromise means an ambiguity never turns into
access, and honesty means an error says so instead of being covered by a guess.

### III. The Cryptography Is the Application's

cygnus **implements no cryptography, and hardcodes none, but the identity's**. Every cryptographic
primitive it uses — the key exchanges and cipher suites of the handshake, the hashes of their key
schedules, the cipher of QUIC's Initial packets, the check of a server's certificate, the random bytes
— comes from a **cryptographic backend** the application chooses, builds and plugs in from outside,
through interfaces cygnus declares. `cygnus-core` ships no backend and no default: there is no endpoint
without the backend its application gave it. What cygnus fixes is the protocol, and the one
implementation every name rests on, the identity's:

| What | Fixed by cygnus | Reference |
|---|---|---|
| The version | TLS 1.3 inside QUIC version 1; no RSA and no TLS before 1.3, ever | [RFC-8446] · [RFC-9001] |
| The proof of identity, the links of a chain, the records a node signs | Ed25519 — the algorithm, never a choice, and its implementation, `cygnus-core`'s own: ed25519-dalek, which builds with no standard library, down to a microcontroller | [DJB-ED25519] · [RFC-8032] |
| QUIC's Initial packets | AES-128-GCM, as QUIC fixes it, from the backend | [RFC-9001] |
| Everything else | the backend's: the key exchanges, the cipher suites, the hashes, the random bytes | — |

- **No implementation in the library but the identity's.** `cygnus-core` compiles no implementation
  of a key exchange, a cipher, a hash of a key schedule or a random generator; the one it compiles is
  Ed25519's — and the hash Ed25519 itself is made of —, since every key, chain, record and proof rests
  on it and none of it is anyone's choice. Its tests take a backend as a development dependency, never
  shipped: AWS-LC through aws-lc-rs, with X25519MLKEM768 ([LIT-AWS-LC]).
- **The one construction this repository writes is a crate of its own.** cygnus's sntrup761 + X25519
  hybrid ([NTRU-PRIME] · [SNTRUP-SSH]) lives in `cygnus-sntrup761`, a key exchange any backend may
  take through `cygnus-core`'s interface, or leave; `cygnus-core` never depends on it, and its
  unaudited parts are Accepted Deviations of the specification that offers it (Principle IV).
- **A backend an application may take, in a crate of its own.** `cygnus-aws-lc` puts AWS-LC
  ([LIT-AWS-LC]) behind `cygnus-core`'s interfaces, with what this principle recommends and nothing
  else — X25519MLKEM768 and X25519, ChaCha20-Poly1305 and AES-256-GCM, and the AES-128-GCM of QUIC's
  Initial packets —, and one profile in that order, which an application names to take it; or the
  application lists its own from those. It writes no primitive and no construction of its own, and is
  never a default: `cygnus-core` never depends on it, and an application that writes its own backend
  never compiles it.
- **A backend of Rust alone, in a crate of its own.** `cygnus-rustcrypto` puts RustCrypto's ML-KEM,
  X25519, ChaCha20-Poly1305, AES-GCM and SHA-2 with its HMAC and HKDF ([LIT-RUSTCRYPTO]) behind
  `cygnus-core`'s interfaces, with the same picks and the same profile as `cygnus-aws-lc`. It ships no generator: it takes every secret from the one the
  application hands it, builds with no standard library (Principle XV), and is never a default. Its one
  construction — X25519MLKEM768's shares and secrets laid side by side as [TLS-MLKEM] fixes them — and
  its parts without a public audit are Accepted Deviations of the specification that offers it
  (Principle IV).
- **The maker of chains, in a crate of its own.** `cygnus-chain` signs links and revocation lists with
  the identity's implementation, ed25519-dalek, and takes every random byte it needs — a new key's
  seed, a link's identifier — from the application's backend; it compiles no other primitive
  (Principle V).
- **One generator, handed to every exchange.** cygnus hands the backend's generator to every key
  exchange it starts, so that a key exchange draws its secrets from the application's generator by
  the interface itself, not by a backend's care alone.
- **The application's choice, kept as given.** An endpoint offers exactly the key exchanges and cipher
  suites its backend gives, in that order, and TLS 1.3 agrees the first both ends support, in the
  dialing end's order — a choice its signed transcript keeps anyone in between from lowering. An
  accepting end agrees nothing its own lists leave out. cygnus adds, drops and reorders nothing, but
  for what QUIC fixes: the Initial packets' AES-128-GCM, which the application may keep to those
  packets alone, never agreed for a session.
- **What cygnus recommends, and its own applications follow.** The strongest first: post-quantum key
  exchanges before classical ones, always beside a classical half, and ciphers of 256-bit keys.
  Bernstein's primitives where the choice is free — a generator designed by the NSA and standardized by
  NIST carried a back door ([LIT-DUAL-EC]), and NIST's curves grow from seeds never explained
  ([LIT-SAFECURVES]) —, and a post-quantum construction trusted for what can be checked in public,
  never for the institution that standardized it. Implementations with a public audit first
  (Principle IV). For a program with no standard library, RustCrypto's implementations
  ([LIT-RUSTCRYPTO]) — one family, written in the language alone, which the transport already
  compiles in part —, so that a program on cygnus carries one set of them, not two
  (the maintainer, 2026-12-31). `cygnus-vpn` and `cygnus-relay` choose their backends by this, and cygnus's
  documentation says it; the library imposes none of it.
- **The transport's servers are checked by their own standard.** The TLS cygnus speaks to the servers
  of its transport's ecosystem — relays, their address discovery, DNS over HTTPS — carries what two
  peers have already encrypted end to end, or questions that are public anyway. It offers the backend's
  key exchanges and suites — the transport takes one set for both —, so a relay that speaks none of
  them is not reached. A relay the configuration declares by its Ed25519 key, or the network announces,
  is checked by that key alone: its certificate's key must be it and must sign the handshake, and
  nothing else the certificate says is read — its names, its issuer, its dates —, since cygnus reads no
  clock and a key is the name. Any other relay is checked under the Web PKI by the backend's verifier,
  and not reached without one.
- **What a protocol fixes is accepted, and only that.** The hash a reused protocol fixes is accepted
  as part of it — SHA-256 or SHA-384 in the key schedule of the TLS 1.3 suite agreed ([RFC-8446]) —,
  and so is AES-128-GCM on QUIC's Initial and Retry packets, under keys derived from public values
  ([RFC-9001] §5.2, §5.8), which carry only what the TLS handshake already sends without secrecy.
- **The transport's own cryptography is written.** Until cygnus's own implementation of iroh's
  protocol (Principle XV), the transport as released signs the handshake with the node's key through
  its own copy of the identity's Ed25519, and draws its connection identifiers, tokens, path probes and reset
  keys from its own generator and primitives; each is an Accepted Deviation of the transport's
  specification, as is any draw or implementation that does not come from the backend. The transport's
  generator is seeded through the one hook its random-number library offers a program, set when the
  program is built: cygnus shows an application how to feed it from its own generator, and proves it.
- **One cipher on traffic.** Traffic between two peers carries only the end-to-end cipher between
  them. A hop of the path — a relay — authenticates whoever arrives by its key and takes the request;
  what passes it afterwards goes through untouched: the hop does not decrypt, check or encrypt it
  again. The one exception is the relay's own outer TLS, which carries already-encrypted packets
  where the network refuses UDP, written in the specification that adds relays.
- **One place per interface.** Each cryptographic interface lives in one module of `cygnus-core`;
  replacing the backend behind it is the application's change, and no other module names a
  cryptographic crate ([ETSI-303-645] §5.5-3).

**Why:** the cryptography is what separates a peer's traffic from whoever should not have it, and
whoever ships a program answers for every primitive in it. That one may be held to a closed list of
primitives, may run where a given library cannot be built — a microcontroller (Principle XV) —, or may
trust its own code over anyone's. A library that hardcodes a backend makes that choice for everyone
who builds on it, and compiles the backend into their program whether they want it or not.

**From the philosophy** — T2, T3, T4, T7, T8; G2, G5, G7: the trust placed in an implementation is its
owner's to give, not a library's to impose — a backend chosen by someone else would be a third party
inside every program (T2, T3); the core holds the mechanisms while the choices are left to whoever
builds on it, free to plug in any construction they trust and to build it as they need (T4, T7, G5);
and the strongest means available, ranked first and lowered by no one in between, is what cygnus
recommends and its own applications follow, while what is not protected is named, not hidden (T8,
G7) — except the protocol and the proof of identity, which everything else rests on, and which cygnus
fixes.

### IV. Audited First

Every cryptographic implementation prefers one with a **public security audit**. `cygnus-core` ships
none (Principle III), so the backend an application plugs in is the application's, and so is its
audit. What this repository does choose — the backend of `cygnus-vpn` and `cygnus-relay`, the one the
tests take, and the transport — prefers an audited implementation; one without an audit enters only
by the maintainer's explicit decision, and is recorded as an entry in the *Accepted Deviations* of the
specification that uses it, naming the component, what is unaudited, the safeguard, and the migration
path to an audited implementation.

- No agent and no contributor adds or replaces a cryptographic implementation, a TLS stack or a QUIC
  stack without asking the maintainer first, with its audit status.
- A pinned version of a cryptographic crate changes only by the maintainer's decision, with the
  reason.
- The move to an audited implementation is a decision the maintainer takes on its own schedule; until
  then the accepted deviations stand, each one written.

**Why:** cryptography that has not been reviewed by someone other than its authors has failed
nobody's scrutiny yet. Saying so, component by component, is the honest substitute for an audit.

**From the philosophy** — T8; G7: honesty about what is not protected — an implementation nobody
else has reviewed is named, with its safeguard and its way out, rather than passed off as sound.

### V. Independent Authorities, Bounded Delegation

- **Chains are made outside the code that validates them.** A network's root, the anchors and leaves
  beneath it, their keys and the links that sign each key with its parent's are made by whatever tool
  the operator chooses — never by `cygnus-core`, so that their origin does not depend on the validator
  being right — and kept by the operator. A chain is a sequence of links, each a statement the key
  above signs about the key below it — the key, the roles and groups it holds, and what it may grant in
  turn —, in the one format cygnus predefines from public standards (spec 002); every key and every
  signature in it is Ed25519, as the transport's identities are. `cygnus-core` never generates a root,
  an anchor, a leaf or the key of an identity, and never signs a link; it only validates a chain under
  its predefined format. Since the format is cygnus's own, this repository also offers its makers, each
  proven against the other: `scripts/chain.sh`, on openssl, for operators and the tests; and
  `cygnus-chain`, a crate an application may take, which shares no code with `cygnus-core`'s validator,
  refuses to make a link or a list `cygnus-core` would refuse, and makes, for the same key, identifier
  and claims, the bytes the script makes. `cygnus-core` never depends on it. An implementor is free to
  use any tool that signs the same bytes.
- **The root's key never enters cygnus.** cygnus holds only the root's public key, the point every chain
  it validates ends at. A chain is validated against the authorities it is given and no other: no
  trust store of the operating system is ever consulted.
- **Delegation is bounded by the chain itself.** Below a root, authority is delegated through
  anchors, one per use. Only a key whose own link grants it the issuer role signs a link below it,
  and nothing a key grants — roles, groups, depth — exceeds what it holds, so that a member
  cannot mint members. Which authorities a node trusts, and for what, is its admission policy's to say
  (Principles VI and XIV).
- **Trust ends by revocation, never by age.** A link states no time: it grants what it states until a
  revocation names its key or the link itself (Principle XIII). A time of validity would have to
  outlast every connection and every renewal — a year or more —, which protects little, and would make
  every node depend on a clock it may not have.
- **Roles are the owner's to combine.** A link grants its key one role or several — member, relay,
  issuer, lists —, and the owner decides which. One key per purpose ([NIST-800-57] §5.2) — a node's
  key proving the node, a list key signing lists — is the practice cygnus's tooling and documentation
  recommend, never a limit cygnus imposes. Each format a key signs is signed under a type of its own —
  a link, a revocation list, a record —, so a signature made for one never passes as another, whatever
  roles the key holds.
- **Keys in memory are wiped.** Every secret cygnus holds is zeroed in memory when it ceases to exist.
- **What cygnus cannot protect is said.** A key the application hands cygnus is exactly as safe as the
  application keeps it; cygnus states this, and never pretends to protect what it does not hold.

**Why:** a root made outside the validator is not weakened by a bug in it, and a chain checked by
code that did not make it has a fault of the maker caught, not repeated. A key kept to one purpose, where
the owner can, limits the damage of a leak to that purpose; a type for every format keeps a key of
several roles from having one role's signature taken for another's. A chain that states its own
limits — who may issue, and how deep — keeps a member from issuing beyond them by construction, not by
the operator's discipline: the mistake X.509's missing issuer constraints let happen is not possible
here.

**From the philosophy** — T2, T3, T8; G3: the root is made with the owner's own tool and held by the
owner alone, so no one — not even cygnus — stands between owners and their networks (T2), and whom to
trust is theirs to say (T3, G3); keys kept to their purpose, signatures kept to their type, and
delegation bounded by the chain, keep a leak or a careless issuer from becoming a loss of everything
(T8).

### VI. Every Wire Encrypted and Mutually Authenticated

Every connection is **QUIC whose handshake is mutual TLS 1.3 with raw public keys** ([RFC-7250]):
each end proves its Ed25519 key. The cipher suite and the key exchange are those of the backend the
application plugs in (Principle III; [RFC-8446] §4.2.7, §4.3.2). Every use names its
application protocol and its version; a node keeps no ticket, so it resumes no session and sends no
early data, and what the transport's accepting end still hands out is an Accepted Deviation of the
transport's specification; neither a server name nor a network's name travels in the clear.

- **Identity is the handshake's, and only its.** Who the other end is comes from the key the
  handshake proved, and from nothing else; no protocol running on top carries an identity, proof or
  signature of its own about the sender. There is no clear path and no "debug mode" that opens one.
  A statement signed for nodes beyond the signer's neighbours to check — a member's record of itself,
  a network's revocation list — is data about its signer or its network, checked against the key that
  signed it and the chain that key presents; it never tells a receiver who handed it on.
- **Admission comes before the application.** Right after the handshake, before any application
  data, each end presents its chain of keys to the other on the connection, and names the network it
  asks to be admitted to — inside the encrypted connection, never in the handshake's protocol name,
  which anyone on the path can read. Each checks that every link of the other's verifies and that its
  leaf is the key the handshake proved — a chain grants authority to the proven key, never an identity
  of its own —, then hands the proven key, the chain, the network and which end dialed to the admission
  policy the application plugs in, which admits the peer into a group or refuses it, and may revoke it
  later. The revocations and the access rules are the default policy (Principle XIV); with no policy,
  no peer is admitted. A peer that is not admitted is closed before the application learns of it.
- **Everything is bounded.** A message has a maximum size, the handshake and silence have deadlines,
  the opening of a connection has a deadline, and the number of connections is capped; what exceeds a
  bound ends the connection ([NIST-800-53] SC-5).
- **Every input is validated before it is read.** A peer's bytes — even an authenticated peer's —
  are decoded with bounds, whole, and refused when they do not form a value of the expected type
  ([ETSI-303-645] §5.13-1B, [NIST-800-53] SI-10).
- **Every connection states its protocol version** in the application protocol it names during the
  handshake ([RFC-7301]), and an unknown version finds no protocol and is refused before any
  message.
- **A hop admits, the ends encrypt** (Principle III, *One cipher on traffic*).

**Why:** no network is trusted. Authenticating both ends and bounding everything is what stops a peer
from exhausting another or posing as it.

**From the philosophy** — T2, T8; G2, G3, G7: on every connection, who the other end is comes from
mathematics — the key the handshake proved —, never from a claim or an authority on the wire, so no
end can be forged (T2, T8); everything is encrypted from one end to the other and bounded, so what
passes is uninspectable by anyone in between (T8, G7) — together, the strongest guard of the users'
digital sovereignty; and nothing reaches the application before the owner's policy has admitted it
(G3), whatever the path the bytes took (G2).

### VII. The Key Is the Name, and the Address Is the VPN's

To `cygnus-core`, and to every application built on it, a node **is** its Ed25519 public key
([RFC-8032]): 32 bytes, held, compared and carried as those bytes, and nothing else. `cygnus-core`
derives no other name from a key, keeps no address for one and maps no key to an IP address: every
peer, member, record, list, rule, event and error names its keys whole, and a key is written as text
only where a person reads or writes it.

An IPv6 address for each key is an application's layer above `cygnus-core`, and lives in `cygnus-vpn`
alone. There, a node's names carry the key's own leading bits, as Yggdrasil's addresses do
([LIT-YGGDRASIL]). Its **identifier** is 120 bits taken from the key: a zero bit, the count of the
key's leading zero bits in seven bits, then the 112 bits that follow its first one bit, inverted. Its
**IPv6 address** is a prefix octet — `fd`, the Unique Local range ([RFC-4193]), unless the
configuration names another — followed by the identifier; its **subnet** is the /64 that the same
octet opens with the next bit set, followed by the count and the next 48 bits; its **UUID** is a
version 8 UUID carrying the identifier's bits ([RFC-9562]). The identifier, the address and the UUID
convert into one another without loss, and each gives back the key's leading bits — a partial key —
that only the whole key completes.

- A peer is dialed, admitted, judged and found by its key ([LIT-IROH]); where it is reached — its
  locators, a relay, the underlay networks a rule asks for — is the transport's, and never names it.
- One key in two networks is the same key in both, and the two can tell: where that matters, a machine
  takes one identity per network.
- In `cygnus-vpn`, an address is a name, never a proof: it is checked against the key the handshake
  proved, on every connection, and every tunnelled packet's source address must be one of its sender's
  addresses — the one its key gives, or one its network grants it —, or lie in its subnet or in a
  route its network grants it.
- **A network may grant more names, signed.** Besides the address its key gives, which every member
  keeps, a network may grant a member addresses of its own choosing — IPv6 or IPv4 — and routes to the
  networks behind it, as Nebula's certificates carry them ([LIT-NEBULA]). A grant is signed by a key on
  the member's chain, within what that key was itself granted (Principle V); `cygnus-core` reads no
  address in it, wherever it travels.
- In `cygnus-vpn`, an address leads to a key, and never stands for it: the rest of the key comes from
  the network's membership records, and a key found is taken only when it gives back the same address.
- A key whose first 128 bits are all zero gives no address: `cygnus-vpn` refuses it as a peer.

**Why:** a key is the one name that proves itself. Naming nodes by their keys alone keeps
`cygnus-core` to what every application on it needs — a VPN, an overlay, a store, a mesh of devices
that never sees an IP address — and leaves each free to name its nodes its own way, at no cost to those
that need no other name. In `cygnus-vpn`, an address derived from the key needs no registry, and taking
another's address takes a key that matches it in every bit the address carries — about 2^113 key
generations at the least; carrying the key's own bits, rather than a hash of them, lets a network find
a key from an address alone, in the records its members share, and keeps Yggdrasil's own addresses one
octet away. A granted address serves what a derived one cannot — software that speaks only IPv4, an
address plan an operator lays out, the networks behind a member —, and is signed as a group is, so
taking one still takes the network's signature.

**From the philosophy** — T1, T5, T6; G1, G4, G5: a key needs no registry to hand it out (T5) and is
the foundation's one name, which any application builds on (G5); in the VPN, an address that comes
from the key gives every machine an address of its own (T6), and carries enough of the key that an
address alone finds its machine (T1, G1, G4).

### VIII. P2P First

A direct path between two peers is always preferred. A relay carries traffic only when no direct
path can be opened, and then carries only the end-to-end cipher (Principle III); where the
configuration names a relay, a connection never waits on the search for a direct path — its first
packets go through the relay at once, and move to the direct path when it opens. Discovery is a hint:
it can lead to a connection, never stand in for the proof the handshake gives.

- **Nothing unwritten connects.** cygnus opens no socket, dials no address and accepts no connection
  the configuration does not name — peers, relays, discovery on the local network and the router's
  port mapping alike: each stays off until the configuration turns it on. cygnus sends no telemetry and
  asks no one for updates. A node that takes introductions goes to a relay only when one of its
  introducers introduces a peer to it, only to a relay its configuration names for that, and only
  while the introduction holds; while it is there, it admits through a relay, and from outside its
  network, only the keys introduced to it.
- **No central server, and no public table.** A node is found by the records its network's members
  share, with no server at all. It tells where it is to its own network and to no one else: it
  publishes nothing in a public table, and looks no one up in one.
- **Relays are the owner's.** Rendezvous and relaying are roles a member takes: any member with a
  public address runs the relay daemon, `cygnus-relay`, and the network's owner declares it. A
  network is meant to run on its owner's own relays; no server of a third party — the transport's
  operator's public relays among them — is ever a default, an example or a suggestion of cygnus's, and
  any relay is used only when the configuration names it.
- **Stock iroh on the wire.** cygnus's network layer is iroh's protocol, unchanged: any application on
  `cygnus-core` — on egregora and merkv too — speaks to any stock iroh relay, and takes one as a hop
  when its configuration names it, transparently, losing nothing but that relay's lack of rules.
  `cygnus-relay` is iroh's stock relay underneath, with an application layer above it —
  `cygnus-core`'s access control, egregora's spreading, merkv's stores, the members' table among them —
  and changes nothing on the wire: a stock iroh endpoint speaks to it as to any iroh relay. An
  implementation of iroh's protocol of cygnus's own, when it comes, stays as compatible.

**Why:** a direct path is the fastest, the cheapest and the one with the fewest parties in it; a
network that needs one operator's server stops when that server does; and every contact the
configuration did not ask for tells someone that the node exists, where, and when.

**From the philosophy** — T1, T2, T3, T5, T7, T8; G2, G4, G6, G7: the direct path is the straight line
(T7), the one with no third party in it (T2) and no server to depend on (T5) — the path by which owners
reach their own machines (T1), and by which the middleman is retired (G6); the relays where it cannot
be direct are the owner's own (T3); and a node that contacts nothing unwritten leaks nothing unasked
(T8, G7).

### IX. An Opaque Library, a Typed Protocol

- **`cygnus-core` is the library; applications build on it.** Every third-party crate whose use is
  complex — the peer-to-peer transport and its QUIC stack, the TLS stack, the identity's Ed25519, the
  chain validator and the decoder of a chain's encoding — is wrapped inside one module of
  `cygnus-core`, and no public signature exposes it: replacing it is a change inside `cygnus-core`
  alone. The backend's interfaces speak `cygnus-core`'s own types, never the TLS stack's
  (Principle III); a crate of the workspace made to wrap a construction or a backend an application may
  put in its own names what it wraps, and nothing else.
- **Every message on the wire is a value of a type declared in `cygnus-core`**, with its version; no
  message is assembled by hand.
- **A wire that stays: the stable profile `cygnus-stable-v1`.** The bytes cygnus itself writes — the
  protocol's name and version in the ALPN, the admission message and its verdict, the codes a
  connection is closed with, a stream's framing, the links and chains, the members' records, the
  revocation lists, the introduction protocol's messages — and the fixed bit set on every packet, its grease never announced, make the
  stable profile `cygnus-stable-v1`. Every later release accepts it, cygnus's own client included; a
  change comes as a new version beside it — a new version in the ALPN, a new kind of message, a new
  type of signed object, a new profile —, never in its place. cygnus publishes the profile's bytes as
  vectors in `cygnus-core`'s package, made from fixed keys: every release reads, validates and writes
  them back unchanged, and `cygnus-chain` makes them anew (Principle V). QUIC v1 and TLS 1.3 are the
  standards' own; the cryptography on the wire is the backend's the application chooses (Principle
  III); and what the transport adds beneath cygnus's bytes — its paths, its frames, its relay
  protocol — enters a profile only with cygnus's own client, as a new profile beside this one.
- **Configuration is a set of types `cygnus-core` declares** (Principle I).

**Why:** the machinery behind a transfer changes; whoever uses it should not have to change with it.
One typed protocol in one place keeps two ends from disagreeing on what a byte means; and only the
owner of the wire can promise that a node away for years still speaks with one built long after it.

**From the philosophy** — T4, T7; G5: a foundation others build on must not shift under them: what
is complex is wrapped where it can be replaced without anyone noticing, and what crosses the wire is
typed once, so that whoever builds on cygnus stays free to (T4, G5), and the parts stay simple (T7).

### X. Explicit Errors

Every error of cygnus is a variant of its module's error type, and says **what operation failed, on
what, why, and the limit or value involved** — the cause always travels with it, as its source. An
application may add context to cygnus's errors without losing them. An error reaches only the
application or an authenticated peer, never an unauthenticated one ([NIST-800-53] SI-11).

**Why:** a vague message such as "connection failed" costs a day; one that says "message of 4 194 330
bytes over the limit of 4 194 304 from peer fd12:…" costs nothing.

**From the philosophy** — T8; G7: honesty, applied to failure: an error says exactly what went
wrong, where, and by how much.

### XI. Distrust of Packages

cygnus is its own code on established open-source dependencies. **Every package from a package manager
is received with distrust** ([NIST-800-218] PW.4.1): the list of direct dependencies is closed, the
number of locked packages has a ceiling, and lowering that number is a security goal. **Three reasons
admit a dependency, and only these: performance, reliability and simplicity** — a significant gain,
justified in writing, over what our own code would do. The same yardstick decides what leaves. No
dependency comes from a git URL or a registry other than crates.io.

- **A dependency that falls short is patched in the repository, in the open.** Where a crate stops
  cygnus from meeting this constitution, cygnus may change it: each change is a patch file under
  `patches/`, applied to the crates.io release whose checksum the repository records, small and
  reviewed, written as an Accepted Deviation of the specification that needs it, and dropped once
  the crate carries an equivalent change. A patch never adds a dependency.

**Why:** hundreds of third-party packages cannot be audited by anyone. Each one fewer is attack
surface fewer.

**From the philosophy** — T7, T8; G7: every package fewer is one thing fewer to understand (T7) and
one thing fewer to attack or to trust blindly (T8).

### XII. The Standards Are Complied With

cygnus is anchored in standards and complies with them. Each clause that governs a domain is checked
against the code: it complies, and the requirement says `[implemented]` with its **Standard** line;
it departs, and the code is corrected or the requirement stays `[pending]`. A departure from a
standard is never accepted by whoever writes the specification or the code: it goes to the
maintainer with the evidence, and only what the maintainer accepts enters *Accepted Deviations*,
with concept, reason, goal, means and safeguard.

**Why:** a standard is other people's experience, written. Ignoring it without deciding repeats the
mistakes it records.

**From the philosophy** — T8; G7: honesty about departures — a standard is followed, or the
departure is written and decided by the maintainer, never slipped in.

### XIII. Event-Driven, Publish and Subscribe First

cygnus is designed **event-driven**, with a preference for **publish and subscribe** wherever it
applies. A change — a peer connected, a path changed, a peer revoked, a packet arrived — is published
when it happens; whoever needs it subscribes, and every state an application reads is offered as a
subscription that delivers the whole picture first and then each change. A timer stays only where no
event exists — keeping a path alive, expiring what aged, retrying — and never to ask periodically
what an event would say. Blocking work never runs on the asynchronous executor.

**Why:** a system that polls spends work when nothing changed and arrives late when something did;
one that reacts to the event works at the moment, and only then.

**From the philosophy** — T7; G5: work only when something happens, and the whole picture at once —
the simple design, and the one a foundation can be built on without waste.

### XIV. Deny by Default, Allow by Rule

Access is granted only by rules that name identities — a root, an authority and a depth, a group a
chain grants, a whole key — and, for routed traffic, IP routes, and inside a `cygnus-vpn` tunnel,
protocols and ports; with no rule, nothing connects, and nothing passes.

- **Rules only allow.** No rule denies, and the order rules are written in never changes a verdict:
  the rules given in any number of places are judged as one union.
- **Revocation lives in admission, and always wins.** A revoked key, or a path that holds a revoked
  key or link, is refused before any rule is read; narrowing what a member may do is done by issuing it
  another chain, not by a rule.
- **Keys are named whole.** A rule names a key by all its bits, never by a prefix that grinding keys
  could match; a rule that allows any root or anyone says so in words, and the tooling warns of it.
- **Directions say who opens.** A rule says who may open a tunnel to a node, to whom the node may open
  one, who may hold the connections that carry the network's records, who may ask it for an
  introduction or make one to it, and which announced relays the node accepts; once a tunnel is open, its packets flow both ways.
- **`cygnus-core`'s rules stop at layer 3.** They speak of identities — keys — and of the underlay's
  IP networks, never of protocols or ports: whom a node lets open a tunnel is the transport's
  question, and what passes inside one is the application's.
- **`cygnus-vpn` filters every packet, as Nebula does** ([LIT-NEBULA]). Its firewall only allows too:
  a packet passes into or out of a tunnel when a rule names its protocol, its port and the identity
  behind it — a key, a root, an authority, a group, or several groups at once, as the chain proves
  them —, or when it belongs to a flow a rule allowed; with no rule, nothing passes. The identity is
  read from the connection the packet travels on, never from an address taken on trust, and every
  flow it tracks is judged again when its rules, the revocations or a peer's chain change.

**Why:** an allow-list is the only list whose mistakes fail closed: a rule forgotten denies, a rule
mistyped matches nothing. A deny rule forgotten, mistyped or placed in the wrong order lets in whom it
was written to keep out. A tunnel that opened every port to an allowed peer would leave the host's
firewall to tell peers apart by their addresses; the VPN knows, for every packet, the key that sent it
and what its chain grants, so that is where packets are filtered — by who sent them.

**From the philosophy** — T2, T3, T8; G3, G7: whom a network lets in is its owner's to write (T3, G3),
judged by mathematics — a chain to a root, a whole key — and not by anyone's database (T2); and what is
not written stays shut, the strictest default security asks (T8, G7).

### XV. Ready for a Microcontroller

cygnus is written to run, one day, wherever a network's members are — down to a microcontroller such
as an ESP32 — **with no loss of features and no loss of security**: the whole stack — cygnus, the
overlay egregora and the store merkv ([LIT-EGREGORA], [LIT-MERKV]) — usable by an application that has
no operating system's standard library. It stands beside Principle XIII: what runs on such a device
reacts to events, and spends nothing while nothing happens.

- **`std` is a feature, on by default.** Turned off, what is left builds on `core` and `alloc` alone;
  until that day, every crate is written for it.
- **Pure logic is pure.** Identity, chains and their encoding, the rules, the revocations, the
  records — every format and every judgement — use `core` and `alloc` alone: no lock, no file, no
  socket, no clock and no thread of their own. What needs an operating system — the transport, the
  executor, locks, time — stays at the edge, in modules of its own.
- **Every bound written, every size known.** What a node keeps and what it reads is bounded in the
  specification, so the memory a deployment needs is counted before it runs.
- **Nothing traded for size.** A build for a microcontroller offers what the others offer, with the
  same cryptography and the same checks; what cannot run there yet is said, never quietly left out.
- **Tuned both ways.** Where speed and footprint pull apart — a cache, an index, a table kept in
  memory, a buffer —, cygnus offers both: a tuning for speed and fast in-memory access on a host with
  room, and one for a device short of memory or of processor; the same features and the same security
  under either, the choice the application's — a feature when it is made at build time, an option when
  at run time (Principle XVI).
- **The transport stays iroh's until every core feature runs on it.** Then cygnus becomes its own
  implementation of iroh's protocol — leaner, stricter, with fewer dependencies, and still speaking to
  iroh's relays —, and lets an application hold several home relays at once when it chooses to, which
  iroh as released does not; until then iroh stays wrapped as Principle IX says, so that the change
  stays inside one module.

**Why:** a network is only as owned as the smallest device in it: a sensor that cannot join on the
terms a server joins on either joins on weaker ones, or through a gateway that speaks for it.

**From the philosophy** — T1, T5, T7, T8; G1, G5, G7: every machine its own address and its own reach,
the smallest included (T1, G1); no gateway standing between a device and its network (T5); the same
protection on every device (T8, G7); and a foundation that fits wherever someone builds on it (G5),
which only small, pure parts allow (T7).

### XVI. Zero-Cost Abstractions

cygnus highly favours **zero-cost abstractions**, across the whole system: an abstraction costs nothing
at run time beyond the code it stands for. It stands beside Principles XIII and XV.

- **Static first.** Where a choice is made when the program is built — an implementation, a backend, a
  feature —, it is a generic or a feature the compiler resolves, not a lookup at run time.
- **Dynamic only where the choice comes at run time.** What an application plugs in while it runs — an
  admission policy, a key exchange or a cipher suite of its own — may be a trait object: asked once per
  connection or per change where it can be, and on the hot path only where the layer under it already
  dispatches the same way.
- **The hot path adds nothing.** On every path a packet or a message takes, an abstraction adds no
  allocation, no copy, no lock and no indirection that hand-written code would not have; a type that
  only names a value — a key, which is its 32 bytes, an address, a group — is that value.
- **Measured, not assumed.** Where a cost is in doubt, it is measured on the slowest host cygnus is
  tested on, and the measure is written beside the decision; an abstraction that costs at run time
  where none could is justified in the plan that adds it.

**Why:** a library pays for its abstractions in every program built on it, on every packet; and on a
microcontroller (Principle XV), what an abstraction costs is what the device has no more of.

**From the philosophy** — T7, T8; G2, G5, G7: simple at run time as in the source (T7); the strongest
protection affordable on the smallest device, because nothing else spends what it needs (T8, G7); a
direct path as fast as a straight line (G2); and a foundation anyone builds on without paying for its
abstractions (G5).

## Hard Rules

They admit no exception, and every plan is checked against each one.

1. **No cryptography implemented or hardcoded in `cygnus-core`, but the identity's Ed25519**
   (Principle III). Every other primitive comes from the backend the application plugs in; cygnus
   fixes only the protocol — TLS 1.3 in QUIC version 1, Ed25519 for identity, AES-128-GCM on the
   Initial packets. What the
   transport as released does with its own cryptography is written in *Accepted Deviations* until
   cygnus's own implementation replaces it.
2. **No cryptographic implementation without a public audit enters without the maintainer's
   decision** (Principle IV), and none is replaced without asking.
3. **cygnus persists nothing and generates no identity** (Principles I and V): no file written by
   `cygnus-core`, no key pair made and no link signed by it.
4. **Every input from outside has a bound.** Length, message size, connection, handshake and silence
   deadlines, number of connections: none is unbounded.
5. **No private function calls a public function of the same module.** The public interface is a
   thin layer over the private logic, and the private logic does not depend on it.
6. **A function appears after everything it calls.** A file reads top to bottom, from the simple
   pieces to those that assemble them; it is not grouped by visibility nor with divider comments.
7. **Shared state changes through one function.** Every path that produces a new value converges on
   a single point that stores it; finding a value and storing it are separate functions.
8. **Loop state lives in the loop.** Counters, rate-limit stamps and the like are local variables
   of the loop, passed by reference, not global statics.
9. **Every function has a `///` comment stating its intent** — the problem it solves, how it relates
   to its neighbours, and the reason for a choice that is not obvious. A comment that describes
   behaviour that no longer exists is fixed in the same change.
10. **English everywhere.** Code, comments, logs, every text a person reads, and all documentation —
    specifications included — are English.
11. **No Python, except Spec Kit's.** Scripts are POSIX `sh`/`awk`, with no ShellCheck warning at any
    severity; a `disable=` carries its reason on the same line. Running Spec Kit, and writing and
    versioning Python that serves it, is allowed; no other Python.
12. **Tests use throwaway keys and roots, in a container with no route out.**
13. **A security problem is fixed now, on the branch at hand.** It never stays `[pending]` nor moves
    to a later branch; only the maintainer says one waits.
14. **A branch is cut from `master`, and only the maintainer merges**, with a merge commit. Nothing is
    pushed directly to `master`, and no branch is deleted.
15. **A standard's text never enters the repository.** It is read from `CYGNUS_STANDARDS_DIR`. Only a
    reference in `specs/standards.md` is cited, and a clause not checked against the full text carries
    the mark `(clause not verified)`.
16. **The specification is alive and has no past.** Each domain's specification says what the system
    does and must do now, in the present tense, edited in place. The past belongs to git.
17. **A crate's specification deviations come first.** A crate's rows in `specs/deviations.md` MUST
    all be closed before any new feature of that crate, and before any specification is extended for
    it; another crate's open rows do not hold it back. The whole rule is in the Development Workflow,
    below.
18. **Specifications are the *what*; documents are the *how* and the *why*.** Everything fundamental
    is in `specs/`, in full. No requirement sends its reader to a document to learn what is required.
    Where the two disagree, the specification prevails, and the document is corrected in the same
    change.
19. **All development is specification-driven, with Spec Kit — and only so.** No change starts in the
    code, not even a one-line one: it starts in the specification and runs one of the paths of the
    Development Workflow.
20. **Development does not depend on an agent, and no agent advertises itself.** The repository keeps
    nothing that belongs to one agent, nor what Spec Kit generates for it; that exists only in the
    environment of whoever uses it. No tracked file, commit or PR description carries an agent's
    advertisement line; an agent ends its commits with its own `Co-Authored-By:` trailer, and nothing
    more.
21. **One cipher on traffic** (Principle III).
22. **No container image holds a downloaded dependency or build output.** cygnus has **one build
    image** (`image/Containerfile`), with a pinned Rust; builds run in a container of it, with the
    downloads and the build output mounted from a folder of the repository that git ignores — never a
    named volume. Every image pulled from a registry names its registry and a version.
23. **Every build is incremental, in a container as on the host.** A build with nothing changed ends in
    seconds, and a change rebuilds only what depends on it.
24. **Nothing unwritten connects** (Principle VIII). No default contacts a peer, a relay, the local
    network or the router; each is reached only when the configuration names it. There is no public
    table.
25. **Rules only allow** (Principle XIV). There is no deny rule, and with no rule nothing connects —
    nor, inside a `cygnus-vpn` tunnel, passes.
26. **Pure logic on `core` and `alloc`** (Principle XV). Formats, rules and judgements hold no lock,
    open no file or socket, read no clock and start no thread of their own; `std` stays at the edge.

## Development Workflow

### Only through specification, and only through Spec Kit

cygnus is developed **only** through Spec-Driven Development (SDD), with
[Spec Kit](https://github.com/github/spec-kit) (Rule 19). It is the most recommended path and the one
that gives the best results: what is asked for is written before it is built, what was built is
checked against what was asked, and nothing the system does is left unwritten.

- **It is said, every time.** Every agent given a request for work says, before starting, that cygnus
  is developed only through SDD with Spec Kit, and which of the paths below the request takes.
- **A request that goes around it gets a warning before anything else.** Code before the
  specification, a feature with no requirement, a change of behaviour that leaves the specification
  for later, work done outside Spec Kit's commands: the agent warns that **the repository clearly
  documents that this is not done**; that doing it **may create untracked specification deviations**;
  and that **SDD is the most recommended path and gives the best results**. It then offers the Spec
  Kit path that serves the request.
- **The environment is prepared before the work.** A fresh checkout has no Spec Kit. An agent that
  does not find Spec Kit's commands prepares the checkout for itself — `mise run agent-setup --
  <agent>` — before anything else; if it cannot, it says so and stops.

**All development starts by reading.** Before any change, **this constitution, in full** — its
philosophy and its goals first, for everything after them derives from them —, is read, then the
**specification of the domain the code belongs to**; when the change touches more than one domain, each
one's.

**No commit leaves the specification and the code disagreeing without it being written.** Whoever
changes behaviour changes the specification in the same change.

### Specification deviations come first

A **specification deviation** is a requirement the specification demands and the code does not meet.
It is written in two places that move together: the requirement carries the `[pending]` state in its
domain's specification, and gets a row in [`specs/deviations.md`](../../specs/deviations.md) — **one
deviation per row**, with the crate whose code must meet it, what the specification requires and what
the code does today. (Not to be confused with a *standards deviation*, Principle XII.)

- **Every deviation belongs to one crate**: the crate whose code must meet the requirement. A domain
  may hold requirements of several crates — the relays' domain holds what a peer does, `cygnus-core`'s,
  and what the relay daemon does, `cygnus-relay`'s —, so the row names its crate, and only a crate this
  constitution names.
- **A crate's deviations MUST all be closed before any new feature of that crate** — and before any
  extension or update of a specification for it. The crate's code first catches up with what is
  already written for it. Each crate is built, published and built on by itself, so another crate's
  open rows do not hold it back; a feature that reaches into several crates waits for each one's rows.
- **A deviation closes in one of two ways, and only these.** Either the code is fixed until it meets
  the requirement; or the maintainer changes the requirement that deviates — and the code is brought to
  meet the new text **immediately, in the same task and on the same branch**.
- **The row leaves in the same commit in which the requirement's state changes.** There is no
  `[pending]` requirement without a row, nor a row without a `[pending]` requirement.
- **Code that breaks an `[implemented]` requirement is a deviation found:** the requirement goes back
  to `[pending]`, gets its row, and is fixed before anything else.
- **A new feature is born and closes on the same branch.** Its requirements enter as `[pending]` and
  leave `[implemented]` or `[field validation]` before the merge.
- **Only the maintainer opens a deviation on purpose.** Writing down a requirement to implement later
  is the maintainer's decision, stated by the maintainer.

### The paths

All work runs one of these paths, through Spec Kit's commands. There is no change, however small,
outside them.

- **A new feature** runs the whole path: specify → clarify → plan → tasks → analyze → implement →
  converge (`/speckit-specify` → `/speckit-clarify` → `/speckit-plan` → `/speckit-tasks` →
  `/speckit-analyze` → `/speckit-implement` → `/speckit-converge`). The plan starts only after the
  maintainer answers the design questions.
- **Closing a deviation** starts at the plan and follows the same path: plan → tasks → analyze →
  implement → converge.
- **A fix** runs assess → fix → test (`/speckit-bug-assess` → `/speckit-bug-fix` →
  `/speckit-bug-test`). The domain's specification is read first, and corrected in the same change
  when the fix makes it false.
- **A refactor** runs plan → tasks → implement, against the specification the domain already has.
- **An idea not yet known to be worth specifying** goes first through assessment
  (`/speckit-assess-intake` → `-research` → `-define` → `-shape` → `-decide`).

### What every specification carries

- **Every specification carries the *what*, in full.** The *how* and the *why* live in `docs/`.
- **Every specification has the shape of Spec Kit's template** — its sections, in its order — and the
  quality checklist in `checklists/requirements.md`. The template in use is the one in
  `.specify/templates/overrides/`.
- **A specification says what, not with what.** Technology stays in a specification only where
  naming it is the clearest way to state the rule — the protocol or format that crosses the system's
  boundary, the security parameter, the cryptographic primitive, the word a person types —, and each
  domain's quality checklist lists those places. **That list is meant to shrink.**
- **Every functional requirement carries a state** — `[implemented]`, `[pending]` or
  `[field validation]` — and the trace to the standard, the code and the test. What only a real
  network confirms goes in the domain's `checklists/field.md`.
- **The plan, the tasks and the reports are kept**, as Spec Kit leaves them; in the PR that closes the
  work, the plan and the tasks move to `specs/NNN-domain/features/<number>-<name>/`.
- **Before every commit that touches code:** `mise run test`, `mise run lint` and `mise run clippy`.

## Governance

This constitution prevails over any other practice of cygnus. Only the maintainer amends it, and an
amendment goes through the same review path as code.

**Everything derives from the philosophy.** No principle enters this constitution without its
reasoning from the philosophy: the tenets and the goals it serves, named, and why it serves them,
written beside it. No goal enters without the tenets that motivate it. A principle whose reasoning no
longer holds is changed or removed; and when a tenet changes, every goal and principle that cites it is
reviewed in the same amendment. Every plan says which goals its feature serves, and through which
tenets.

The version follows semantic versioning: **MAJOR** when a tenet, a goal, a principle or a rule is
removed or redefined incompatibly; **MINOR** when a tenet, a goal, a principle, a rule or a section is
added or expanded; **PATCH** for clarification and wording.

Every plan carries the *Constitution Check* and the list of *Open Specification Deviations*, and a
violation passes only when justified in *Complexity Tracking* and accepted by the maintainer. The
day-to-day working rules — commands, code conventions, the PR process — are in
[`AGENTS.md`](../../AGENTS.md), which is subordinate to this document.

**Version**: 13.6.0 | **Ratified**: 2026-11-30 | **Last Amended**: 2027-01-01
