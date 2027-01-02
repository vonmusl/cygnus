#!/bin/sh
#
# cygnus — a dependency is a decision, and the list of them is closed.
#
# Constitution, principle XI: every package from a package manager is received
# with distrust. The direct dependencies of each manifest are a closed list, one
# per section, written below by name: adding one fails this contract until its
# name is added here on purpose, in a diff a reviewer reads, and a name left
# here after its dependency went fails it too. A dependency comes from
# crates.io with a version: never from git, another registry or a path — but the
# workspace's own crates, named by path and by version both, so that the manifest
# still says what crates.io gives —, never under another name — but the
# earlier releases of the workspace's own crates that the suite across releases
# runs against, each held to its exact version —, and no manifest
# patches or replaces a package: cygnus-core is built on from crates.io, which
# carries no workspace's patches. A crate held
# to the exact version that was checked keeps that pin. No random-number crate
# is a dependency: every random byte comes from the randomness interface, which
# the application's cryptographic backend implements, cygnus shipping none.
# The locked packages have a ceiling, and the transport's crates a floor, the
# releases reviewed. iroh's relay server is a test's alone: it never enters
# cygnus-core's own dependencies, so no crate built on cygnus-core carries it.
# Nor does any cryptographic backend (constitution, Principle III; spec 004,
# SC-004): AWS-LC and ring are the tests' alone, in no manifest's own
# dependencies and turned on by no feature outside them, and a crate whose
# default features would turn one on is taken without its defaults — but in
# cygnus-aws-lc's own, the crate made to put AWS-LC behind cygnus-core's
# interfaces for an application that takes it (spec 004, FR-043), where ring
# and the tests' other crates stay refused.
#
# Before it reads the repository it proves itself on tests/fixtures/cargo-deps/:
# good/ passes, bad/ is refused on exactly the lines and rules bad.expect lists,
# each offence as <manifest>:<line>:<rule>, backend/ on exactly those
# backend.expect lists, aws-lc/ on exactly those aws-lc.expect lists, and releases/
# on exactly those releases.expect lists.
#
#   sh tests/contracts/cargo-deps.sh
#
# One line per check; exits non-zero when any check fails.

set -eu

repo="$(cd "$(dirname "$0")/../.." && pwd)"
fixtures="$repo/tests/fixtures/cargo-deps"
failures=0

# The closed lists of crates/cygnus-core/Cargo.toml, one per section; each name's
# reason is beside it in the manifest, and its audit status in the plan.
core_dependencies="
	iroh rustls bytes
	ed25519-dalek zeroize subtle tokio
	thiserror toml serde futures-util"
core_build=""
core_dev="tokio aws-lc-rs rustls iroh-relay patchbay"

# The closed lists of crates/cygnus-sntrup761/Cargo.toml.
hybrid_dependencies="cygnus-core sntrup761 curve25519-dalek zeroize"
hybrid_build=""
hybrid_dev="aws-lc-rs rustls tokio"

# The closed lists of crates/cygnus-aws-lc/Cargo.toml.
aws_lc_dependencies="cygnus-core aws-lc-rs rustls zeroize"
aws_lc_build=""
aws_lc_dev="tokio"

# The closed lists of crates/cygnus-rustcrypto/Cargo.toml: RustCrypto's implementations alone; its
# tests take AWS-LC's backend as the other end, and getrandom only to name the type of the hook a
# program defines (spec 004, FR-046).
rustcrypto_dependencies="cygnus-core ml-kem curve25519-dalek chacha20poly1305 aes-gcm chacha20 sha2 hmac hkdf zeroize"
rustcrypto_build=""
rustcrypto_dev="tokio cygnus-aws-lc getrandom"

# The closed lists of crates/cygnus-chain/Cargo.toml.
chain_dependencies="cygnus-core ed25519-dalek zeroize thiserror"
chain_build=""
chain_dev=""
# The closed lists of crates/cygnus-releases/Cargo.toml: this release and the ones before it, each
# earlier one under a name of its own (spec 004, FR-050).
releases_dependencies=""
releases_build=""
releases_dev="cygnus-core cygnus-aws-lc cygnus-core-0-5 cygnus-aws-lc-0-4 cygnus-core-0-4 cygnus-aws-lc-0-3 tokio"
releases_renamed="cygnus-core-0-5 cygnus-aws-lc-0-4 cygnus-core-0-4 cygnus-aws-lc-0-3"
# The closed lists of crates/cygnus-vpn/Cargo.toml.
vpn_dependencies="cygnus-core thiserror"
vpn_build=""
vpn_dev=""

# The workspace's own crates: the paths a manifest may name, and only beside a version.
own="cygnus-core cygnus-aws-lc"

# The workspace's own manifest declares no dependency.
workspace_dependencies=""

# Held to the exact version that passed its check, taken anew only after the
# same check: sntrup761 against NTRU Prime's known answers.
pins="sntrup761@=0.4.0"

# Random-number crates, refused wherever they appear.
random="rand rand_core rand_chacha rand_xorshift fastrand oorandom"

# The locked packages: today's count is the ceiling, raised only on purpose. 454 since chore 047,
# whose five more are the workspace's own cygnus-releases and the earlier releases it runs against —
# cygnus-core 0.5.0 and 0.4.0, cygnus-aws-lc 0.4.0 and 0.3.0 —, built of what the workspace already
# locks; cygnus-core's own build keeps 233. 449 since feature 037,
# whose five more are the workspace's own cygnus-rustcrypto and four RustCrypto crates it takes beside
# those the transport already locks (chacha20poly1305 and poly1305 under it, hmac, hkdf); cygnus-core's
# own build keeps 233. 444 since feature 032,
# whose one more package is the workspace's own cygnus-chain, built of what cygnus-core already locked.
# 443 since feature 028,
# whose one more package is the workspace's own cygnus-aws-lc, built of what the tests already locked;
# cygnus-core's own build keeps 233. 442 since feature 026,
# whose one more package is the workspace's own cygnus-sntrup761; cygnus-core's own build goes from
# 250 crates to 233, AWS-LC, sntrup761 and the crates that build AWS-LC's C sources leaving it — the
# tests alone build a backend. 441 since refactor 025,
# the transport's 1.7.0 release, whose seven more are the tests' relay server's (ml-kem, sha3 and
# theirs, for ring's post-quantum group; tempfile under tokio-rustls-acme) and noq's newer AES-GCM
# family; cygnus-core's own build goes from 251 crates to 250. 434 since feature 023,
# whose 5 more are the test-only simulated networks' (patchbay, and anyhow, rustix, linux-raw-sys
# and num_threads under it); cygnus-core's own build keeps 382. 429 since feature 022,
# whose 47 more are the test-only relay server's (iroh-relay's feature `server`: clap, dashmap, rcgen,
# x509-parser, tokio-rustls-acme and theirs); cygnus-core's own build keeps 382. 382 since feature 021,
# whose one more package is the workspace's own cygnus-vpn. 381 since feature 017,
# which took out the public table and its six crates (iroh-mainline-address-lookup, n0-mainline,
# serde_bencode, crc, crc-catalog, dyn-clone); AWS-LC, the backend the maintainer chose (aws-lc-rs,
# aws-lc-sys), and the five crates that build its C sources (cmake, dunce, fs_extra, jobserver,
# pkg-config) came with feature 011.
ceiling=454

# What only the tests may use, refused in every manifest's own dependencies: iroh's relay server, the
# simulated networks' lab and the tests' cryptographic backend, crates of their own, and the features
# that bring one along: iroh-relay's `server`, iroh's `test-utils`, which turns it on, and every
# feature that turns on AWS-LC or ring. A crate whose default features turn one on is taken without
# its defaults.
test_crates="iroh-relay patchbay aws-lc-rs aws-lc-sys ring"
test_only="server test-utils aws_lc_rs aws-lc-rs ring tls-aws-lc-rs tls-ring tls-ring-ml-kem prefer-post-quantum"

# The same for cygnus-aws-lc's own dependencies, AWS-LC and the features that turn it on let in.
aws_lc_test_crates="iroh-relay patchbay ring"
aws_lc_test_only="server test-utils ring tls-ring tls-ring-ml-kem"
defaulted="iroh iroh-relay rustls"

# The transport's floors: the releases reviewed.
floors="iroh@1.7.0 iroh-relay@1.7.0 noq@1.7.0 noq-proto@1.7.0 rustls@0.23.46"

check() {
	if [ "$2" = ok ]; then
		printf '  ok  %s\n' "$1"
	else
		printf 'FAIL  %s — %s\n' "$1" "$2"
		failures=$((failures + 1))
	fi
}

# Every offence of the manifest $1/$2 against the closed lists $3 (dependencies),
# $4 (build-dependencies) and $5 (dev-dependencies), as <manifest>:<line>:<rule>; the
# names of $6 may take another name, each an earlier release of the workspace's own
# crates, from crates.io, at its exact version.
offences() {
	awk -v file="$2" -v deps="$3" -v build="$4" -v dev="$5" -v renamed="${6:-}" -v pins="$pins" -v random="$random" -v own="$own" '
		function listed(name, list) { return index(" " list " ", " " name " ") > 0 }
		function report(rule) { print file ":" NR ":" rule }
		BEGIN {
			gsub(/[[:space:]]+/, " ", deps); gsub(/[[:space:]]+/, " ", build); gsub(/[[:space:]]+/, " ", dev)
			n = split(pins, pinned, " ")
			for (k = 1; k <= n; k++) { split(pinned[k], part, "@"); pin[part[1]] = part[2] }
		}
		/^[[:space:]]*#/ { next }
		/^[[:space:]]*\[/ {
			section = $0
			gsub(/[[:space:]]/, "", section)
			list = ""; table = ""
			if (section ~ /^\[(patch|replace)/) { report("patch"); section = "" }
			else if (section ~ /^\[(target\..*\.)?dependencies\]$/ || section == "[workspace.dependencies]") list = deps
			else if (section ~ /^\[(target\..*\.)?build-dependencies\]$/) list = build
			else if (section ~ /^\[(target\..*\.)?dev-dependencies\]$/) list = dev
			else if (match(section, /^\[(target\..*\.)?(dependencies|build-dependencies|dev-dependencies)\.[A-Za-z0-9_-]+\]$/)) {
				table = section; sub(/\]$/, "", table); sub(/^.*\./, "", table)
				kind = section
				list = (kind ~ /build-dependencies/) ? build : (kind ~ /dev-dependencies/) ? dev : deps
				judge(table, "")
			}
			inlist = (list != "" || section ~ /dependencies/) && table == ""
			next
		}
		inlist && /^[[:space:]]*[A-Za-z0-9_-]+[[:space:]]*=/ {
			name = $0; sub(/^[[:space:]]*/, "", name); sub(/[[:space:]]*=.*/, "", name)
			value = $0; sub(/^[^=]*=[[:space:]]*/, "", value)
			judge(name, value)
		}
		function judge(name, value) {
			if (listed(name, random)) report("random")
			else if (!listed(name, list)) report("unlisted")
			seen[name] = 1
			if (value ~ /(^|[{,[:space:]])(git|branch|rev|tag|registry)[[:space:]]*=/) report("source")
			if (value ~ /(^|[{,[:space:]])path[[:space:]]*=/ && !(listed(name, own) && value ~ /(^|[{,[:space:]])version[[:space:]]*=/)) report("path")
			if (value ~ /(^|[{,[:space:]])package[[:space:]]*=/) {
				package = value; sub(/.*package[[:space:]]*=[[:space:]]*"/, "", package); sub(/".*/, "", package)
				release = value; sub(/.*version[[:space:]]*=[[:space:]]*"/, "", release); sub(/".*/, "", release)
				earlier = listed(name, renamed) && listed(package, own) && release ~ /^=[0-9]+\.[0-9]+\.[0-9]+$/ && value !~ /(^|[{,[:space:]])path[[:space:]]*=/
				if (!earlier) report("rename")
			}
			if (name in pin) {
				version = value
				if (version ~ /version[[:space:]]*=/) { sub(/.*version[[:space:]]*=[[:space:]]*"/, "", version) } else { sub(/^"/, "", version) }
				sub(/".*/, "", version)
				if (version != pin[name]) report("pin")
			}
		}
	' "$1/$2"
}

# Every name a closed list holds that no section of the manifest $1/$2 declares.
stale() {
	for name in $3; do
		grep -Eq "^[[:space:]]*${name}[[:space:]]*=|\\.${name}\\]" "$1/$2" || printf '%s:%s:stale\n' "$2" "$name"
	done
}

# Every line of the manifest $1 outside its dev-dependencies that names a crate of $2, or turns on
# a feature of $3, as <manifest>:<line>:test-only; and every one that takes a crate of $defaulted
# with its default features, as <manifest>:<line>:defaults.
test_only_offences() {
	awk -v file="$1" -v crates="$2" -v features="$3" -v defaulted="$defaulted" '
		BEGIN {
			n = split(crates, names, " "); for (k = 1; k <= n; k++) crate[names[k]] = 1
			n = split(defaulted, names, " "); for (k = 1; k <= n; k++) bare[names[k]] = 1
		}
		/^[[:space:]]*#/ { next }
		/^[[:space:]]*\[/ { dev = ($0 ~ /dev-dependencies/); next }
		dev { next }
		/^[[:space:]]*[A-Za-z0-9_-]+[[:space:]]*=/ {
			name = $0; sub(/^[[:space:]]*/, "", name); sub(/[[:space:]]*=.*/, "", name)
			if (name in crate) { print file ":" NR ":test-only"; next }
			if ((name in bare) && $0 !~ /default-features[[:space:]]*=[[:space:]]*false/) { print file ":" NR ":defaults"; next }
		}
		/features[[:space:]]*=/ {
			n = split(features, list, " ")
			for (k = 1; k <= n; k++) if (index($0, "\"" list[k] "\"") > 0) { print file ":" NR ":test-only"; next }
		}
	' "$repo/$1"
}

# The lock's packages under their floors, and the count against the ceiling.
lock_offences() {
	awk -v floors="$floors" -v ceiling="$ceiling" '
		function newer(a, b,    x, y, n, k) {
			n = split(a, x, "."); split(b, y, ".")
			for (k = 1; k <= 3; k++) { if (x[k] + 0 > y[k] + 0) return 1; if (x[k] + 0 < y[k] + 0) return 0 }
			return 1
		}
		BEGIN { n = split(floors, list, " "); for (k = 1; k <= n; k++) { split(list[k], part, "@"); floor[part[1]] = part[2] } }
		/^\[\[package\]\]/ { count++ }
		/^name = / { name = $3; gsub(/"/, "", name) }
		/^version = / { version = $3; gsub(/"/, "", version); if ((name in floor) && !newer(version, floor[name])) print "Cargo.lock:" name "@" version ":floor" }
		END { if (count > ceiling) print "Cargo.lock:" count ":ceiling" }
	' "$1"
}

# First the check itself.
found="$(offences "$fixtures/good" Cargo.toml "quinn sntrup761 tokio cygnus-core" "" "tokio" | tr '\n' ' ')"
if [ -z "$found" ]; then check "the fixture good/ passes" ok; else check "the fixture good/ passes" "refused on: $found"; fi

found="$(offences "$fixtures/bad" Cargo.toml "quinn sntrup761 tokio serde cygnus-core" "" "tokio" | tr '\n' ' ')"
expected="$(tr '\n' ' ' <"$fixtures/bad.expect")"
if [ "$found" = "$expected" ]; then
	check "the fixture bad/ is refused on the lines and rules bad.expect lists" ok
else
	check "the fixture bad/ is refused on the lines and rules bad.expect lists" "refused on: $found; expected: $expected"
fi

found="$(test_only_offences tests/fixtures/cargo-deps/backend/Cargo.toml "$test_crates" "$test_only" | tr '\n' ' ')"
expected="$(tr '\n' ' ' <"$fixtures/backend.expect")"
if [ "$found" = "$expected" ]; then
	check "the fixture backend/ is refused on the lines and rules backend.expect lists" ok
else
	check "the fixture backend/ is refused on the lines and rules backend.expect lists" "refused on: $found; expected: $expected"
fi

found="$(offences "$fixtures/releases" Cargo.toml "" "" "cygnus-core cygnus-core-0-1 cygnus-core-0-2 cygnus-core-0-3 other-0-1 serde-0-1" "cygnus-core-0-1 cygnus-core-0-2 cygnus-core-0-3 other-0-1" | tr '\n' ' ')"
expected="$(tr '\n' ' ' <"$fixtures/releases.expect")"
if [ "$found" = "$expected" ]; then
	check "the fixture releases/ is refused on the lines and rules releases.expect lists" ok
else
	check "the fixture releases/ is refused on the lines and rules releases.expect lists" "refused on: $found; expected: $expected"
fi

found="$(test_only_offences tests/fixtures/cargo-deps/aws-lc/Cargo.toml "$aws_lc_test_crates" "$aws_lc_test_only" | tr '\n' ' ')"
expected="$(tr '\n' ' ' <"$fixtures/aws-lc.expect")"
if [ "$found" = "$expected" ]; then
	check "the fixture aws-lc/ is refused on the lines and rules aws-lc.expect lists" ok
else
	check "the fixture aws-lc/ is refused on the lines and rules aws-lc.expect lists" "refused on: $found; expected: $expected"
fi

# Then the repository.
manifest="crates/cygnus-core/Cargo.toml"
found="$( { offences "$repo" "$manifest" "$core_dependencies" "$core_build" "$core_dev"; stale "$repo" "$manifest" "$core_dependencies $core_build $core_dev"; } | tr '\n' ' ')"
if [ -z "$found" ]; then check "every dependency of cygnus-core is on its closed list, from crates.io, pinned where it must be" ok; else check "every dependency of cygnus-core is on its closed list, from crates.io, pinned where it must be" "$found"; fi

manifest="crates/cygnus-releases/Cargo.toml"
found="$( { offences "$repo" "$manifest" "$releases_dependencies" "$releases_build" "$releases_dev" "$releases_renamed"; stale "$repo" "$manifest" "$releases_dependencies $releases_build $releases_dev"; } | tr '\n' ' ')"
if [ -z "$found" ]; then check "every dependency of cygnus-releases is on its closed list, the earlier releases at their exact versions under names of their own" ok; else check "every dependency of cygnus-releases is on its closed list, the earlier releases at their exact versions under names of their own" "$found"; fi

manifest="crates/cygnus-vpn/Cargo.toml"
found="$( { offences "$repo" "$manifest" "$vpn_dependencies" "$vpn_build" "$vpn_dev"; stale "$repo" "$manifest" "$vpn_dependencies $vpn_build $vpn_dev"; } | tr '\n' ' ')"
if [ -z "$found" ]; then check "every dependency of cygnus-vpn is on its closed list, from crates.io or the workspace's own by path and version" ok; else check "every dependency of cygnus-vpn is on its closed list, from crates.io or the workspace's own by path and version" "$found"; fi

manifest="crates/cygnus-chain/Cargo.toml"
found="$( { offences "$repo" "$manifest" "$chain_dependencies" "$chain_build" "$chain_dev"; stale "$repo" "$manifest" "$chain_dependencies $chain_build $chain_dev"; } | tr '\n' ' ')"
if [ -z "$found" ]; then check "every dependency of cygnus-chain is on its closed list, from crates.io or the workspace's own by path and version" ok; else check "every dependency of cygnus-chain is on its closed list, from crates.io or the workspace's own by path and version" "$found"; fi

manifest="crates/cygnus-sntrup761/Cargo.toml"
found="$( { offences "$repo" "$manifest" "$hybrid_dependencies" "$hybrid_build" "$hybrid_dev"; stale "$repo" "$manifest" "$hybrid_dependencies $hybrid_build $hybrid_dev"; } | tr '\n' ' ')"
if [ -z "$found" ]; then check "every dependency of cygnus-sntrup761 is on its closed list, from crates.io or the workspace's own by path and version, pinned where it must be" ok; else check "every dependency of cygnus-sntrup761 is on its closed list, from crates.io or the workspace's own by path and version, pinned where it must be" "$found"; fi

manifest="crates/cygnus-rustcrypto/Cargo.toml"
found="$( { offences "$repo" "$manifest" "$rustcrypto_dependencies" "$rustcrypto_build" "$rustcrypto_dev"; stale "$repo" "$manifest" "$rustcrypto_dependencies $rustcrypto_build $rustcrypto_dev"; } | tr '\n' ' ')"
if [ -z "$found" ]; then check "every dependency of cygnus-rustcrypto is on its closed list, from crates.io or the workspace's own by path and version" ok; else check "every dependency of cygnus-rustcrypto is on its closed list, from crates.io or the workspace's own by path and version" "$found"; fi

manifest="crates/cygnus-aws-lc/Cargo.toml"
found="$( { offences "$repo" "$manifest" "$aws_lc_dependencies" "$aws_lc_build" "$aws_lc_dev"; stale "$repo" "$manifest" "$aws_lc_dependencies $aws_lc_build $aws_lc_dev"; test_only_offences "$manifest" "$aws_lc_test_crates" "$aws_lc_test_only"; } | tr '\n' ' ')"
if [ -z "$found" ]; then check "every dependency of cygnus-aws-lc is on its closed list, from crates.io or the workspace's own by path and version, AWS-LC its one backend" ok; else check "every dependency of cygnus-aws-lc is on its closed list, from crates.io or the workspace's own by path and version, AWS-LC its one backend" "$found"; fi

found="$(for manifest in crates/cygnus-core/Cargo.toml crates/cygnus-chain/Cargo.toml crates/cygnus-releases/Cargo.toml crates/cygnus-rustcrypto/Cargo.toml crates/cygnus-sntrup761/Cargo.toml crates/cygnus-vpn/Cargo.toml; do test_only_offences "$manifest" "$test_crates" "$test_only"; done | tr '\n' ' ')"
if [ -z "$found" ]; then check "iroh's relay server, the simulated networks' lab and every cryptographic backend are the tests' alone, in no manifest's own dependencies" ok; else check "iroh's relay server, the simulated networks' lab and every cryptographic backend are the tests' alone, in no manifest's own dependencies" "$found"; fi

found="$(offences "$repo" Cargo.toml "$workspace_dependencies" "" "" | tr '\n' ' ')"
if [ -z "$found" ]; then check "the workspace's manifest declares no dependency and patches nothing" ok; else check "the workspace's manifest declares no dependency and patches nothing" "$found"; fi

found="$(lock_offences "$repo/Cargo.lock" | tr '\n' ' ')"
if [ -z "$found" ]; then check "the lock keeps under its ceiling of $ceiling packages, and the transport's crates at or above their floors" ok; else check "the lock keeps under its ceiling of $ceiling packages, and the transport's crates at or above their floors" "$found"; fi

[ "$failures" -eq 0 ] || exit 1
printf 'all checks passed\n'
