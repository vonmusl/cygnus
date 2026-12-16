#!/bin/sh
#
# cygnus — a dependency is a decision, and the list of them is closed.
#
# Constitution, principle XI: every package from a package manager is received
# with distrust. The direct dependencies of each manifest are a closed list, one
# per section, written below by name: adding one fails this contract until its
# name is added here on purpose, in a diff a reviewer reads, and a name left
# here after its dependency went fails it too. A dependency comes from
# crates.io with a version: never from git, another registry or a path, never
# under another name, and no manifest patches or replaces a package — but the
# workspace's, whose [patch.crates-io] points each crate cygnus patches in the open
# (patches/<name>-<version>/, constitution Principle XI) at the folder
# scripts/patched.sh prepares from its crates.io release, and nothing else. A crate held
# to the exact version that was checked keeps that pin. No random-number crate
# is a dependency: every random byte comes from the randomness interface, whose
# one shipped implementation is the operating system's generator (getrandom).
# The locked packages have a ceiling, and the transport's crates a floor, the
# releases reviewed.
#
# Before it reads the repository it proves itself on tests/fixtures/cargo-deps/:
# good/ passes, and bad/ is refused on exactly the lines and rules bad.expect
# lists, each offence as <manifest>:<line>:<rule>.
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
	iroh iroh-mainline-address-lookup n0-mainline rustls
	sntrup761 curve25519-dalek ed25519-dalek blake3 zeroize subtle tokio
	thiserror getrandom toml serde futures-util"
core_build=""
core_dev="tokio"

# The workspace's own manifest declares no dependency.
workspace_dependencies=""

# Held to the exact version that passed its check, taken anew only after the
# same check: sntrup761 against NTRU Prime's known answers.
pins="sntrup761@=0.4.0"

# Random-number crates, refused wherever they appear.
random="rand rand_core rand_chacha rand_xorshift fastrand oorandom"

# The locked packages: today's count is the ceiling, raised only on purpose. 387 since feature 011:
# AWS-LC, the backend the maintainer chose (aws-lc-rs, aws-lc-sys), and the five crates that build
# its C sources (cmake, dunce, fs_extra, jobserver, pkg-config).
ceiling=387

# The transport's floors: the releases reviewed, patches included.
floors="iroh@1.5.0 iroh-relay@1.5.0 noq@1.5.0 noq-proto@1.5.0 rustls@0.23.46"

# The crates cygnus patches: every folder under patches/ that records its release.
patched="$(for dir in "$repo"/patches/*/; do [ -f "$dir/SHA256" ] && basename "$dir"; done | tr '\n' ' ')"

check() {
	if [ "$2" = ok ]; then
		printf '  ok  %s\n' "$1"
	else
		printf 'FAIL  %s — %s\n' "$1" "$2"
		failures=$((failures + 1))
	fi
}

# Every offence of the manifest $1/$2 against the closed lists $3 (dependencies),
# $4 (build-dependencies) and $5 (dev-dependencies), as <manifest>:<line>:<rule>;
# $6, when given, the crates whose [patch.crates-io] entries the manifest may hold.
offences() {
	awk -v file="$2" -v deps="$3" -v build="$4" -v dev="$5" -v pins="$pins" -v random="$random" -v patched="${6:-}" '
		function listed(name, list) { return index(" " list " ", " " name " ") > 0 }
		function patch_entry(name, value,    n, k, crate) {
			n = split(patched, crates, " ")
			for (k = 1; k <= n; k++) {
				crate = crates[k]
				if (index(crate, name "-") == 1 && substr(crate, length(name) + 2) ~ /^[0-9][0-9.]*$/ && value == "{ path = \".build/patched/" crate "\" }") return 1
			}
			return 0
		}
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
			list = ""; table = ""; inpatch = 0
			if (section == "[patch.crates-io]" && patched != "") { inpatch = 1; inlist = 0; next }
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
		inpatch && /^[[:space:]]*[A-Za-z0-9_-]+[[:space:]]*=/ {
			name = $0; sub(/^[[:space:]]*/, "", name); sub(/[[:space:]]*=.*/, "", name)
			value = $0; sub(/^[^=]*=[[:space:]]*/, "", value); sub(/[[:space:]]+$/, "", value)
			if (!patch_entry(name, value)) report("patch")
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
			if (value ~ /(^|[{,[:space:]])path[[:space:]]*=/) report("path")
			if (value ~ /(^|[{,[:space:]])package[[:space:]]*=/) report("rename")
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
found="$(offences "$fixtures/good" Cargo.toml "quinn sntrup761 tokio" "" "tokio" | tr '\n' ' ')"
if [ -z "$found" ]; then check "the fixture good/ passes" ok; else check "the fixture good/ passes" "refused on: $found"; fi

found="$(offences "$fixtures/bad" Cargo.toml "quinn sntrup761 tokio serde" "" "tokio" | tr '\n' ' ')"
expected="$(tr '\n' ' ' <"$fixtures/bad.expect")"
if [ "$found" = "$expected" ]; then
	check "the fixture bad/ is refused on the lines and rules bad.expect lists" ok
else
	check "the fixture bad/ is refused on the lines and rules bad.expect lists" "refused on: $found; expected: $expected"
fi

# Then the repository.
manifest="crates/cygnus-core/Cargo.toml"
found="$( { offences "$repo" "$manifest" "$core_dependencies" "$core_build" "$core_dev"; stale "$repo" "$manifest" "$core_dependencies $core_build $core_dev"; } | tr '\n' ' ')"
if [ -z "$found" ]; then check "every dependency of cygnus-core is on its closed list, from crates.io, pinned where it must be" ok; else check "every dependency of cygnus-core is on its closed list, from crates.io, pinned where it must be" "$found"; fi

found="$( { offences "$repo" Cargo.toml "$workspace_dependencies" "" "" "$patched"
	for crate in $patched; do grep -q "= { path = \".build/patched/$crate\" }" "$repo/Cargo.toml" || printf 'Cargo.toml:%s:unpatched\n' "$crate"; done; } | tr '\n' ' ')"
if [ -z "$found" ]; then check "the workspace's manifest declares no dependency, and patches exactly the crates under patches/" ok; else check "the workspace's manifest declares no dependency, and patches exactly the crates under patches/" "$found"; fi

found="$(lock_offences "$repo/Cargo.lock" | tr '\n' ' ')"
if [ -z "$found" ]; then check "the lock keeps under its ceiling of $ceiling packages, and the transport's crates at or above their floors" ok; else check "the lock keeps under its ceiling of $ceiling packages, and the transport's crates at or above their floors" "$found"; fi

[ "$failures" -eq 0 ] || exit 1
printf 'all checks passed\n'
