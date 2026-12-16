#!/bin/sh
#
# cygnus — every complex third-party crate is named in its own module, and only there.
#
# Constitution, principle IX: the peer-to-peer transport and its QUIC stack, the
# TLS stack, the post-quantum and curve implementations are each wrapped inside one module
# of the library, so that replacing one is a change to that module alone; the
# same holds for the crates of the optional features. No other crate of the
# workspace names any of them: an application talks to cygnus, never to its
# machinery. A crate counts as named where code uses it — `name::` or
# `use name` —, not where a comment mentions it.
#
# Before it reads the repository it proves itself on
# tests/fixtures/wrapped-libraries/: good/ passes, and bad/ is refused on exactly
# the lines bad.expect lists, each as <file>:<line>:<crate>.
#
#   sh tests/contracts/wrapped-libraries.sh
#
# One line per check; exits non-zero when any check fails.

set -eu

repo="$(cd "$(dirname "$0")/../.." && pwd)"
fixtures="$repo/tests/fixtures/wrapped-libraries"
failures=0

# The library crate, relative to the repository.
library="crates/cygnus-core"

# Each wrapped crate and the paths, under the library's src/, where it may be
# named: a folder ends in /, a file is named whole.
rules="
	iroh=transport/
	iroh_mainline_address_lookup=transport/table.rs
	n0_mainline=transport/table.rs
	rustls=tls/
	sntrup761=tls/kx.rs,tls/kx/
	curve25519_dalek=tls/kx.rs
	ed25519_dalek=identity/key.rs
	getrandom=random/
	toml=config/
	serde=config/
	futures_util=transport/mod.rs,transport/found.rs"

check() {
	if [ "$2" = ok ]; then
		printf '  ok  %s\n' "$1"
	else
		printf 'FAIL  %s — %s\n' "$1" "$2"
		failures=$((failures + 1))
	fi
}

# Whether the file `$1` (relative to src/) may name the crate whose places are `$2`.
allowed() {
	for place in $(printf '%s\n' "$2" | tr ',' ' '); do
		case "$place" in
		*/) case "$1" in "$place"*) return 0 ;; esac ;;
		*) [ "$1" = "$place" ] && return 0 ;;
		esac
	done
	return 1
}

# Every line of the Rust files under `$1` (whose paths are reported relative to
# `$1`) that names a wrapped crate where it may not, as <file>:<line>:<crate>.
# With `$2` = any, every naming is an offence: the tree is not the library's.
offences() {
	(cd "$1" && find . -name '*.rs' | sed 's|^\./||' | sort) | while read -r file; do
		for rule in $rules; do
			crate="${rule%%=*}"
			places="${rule#*=}"
			if [ "${2:-}" != any ] && allowed "$file" "$places"; then
				continue
			fi
			awk -v crate="$crate" -v file="$file" '
				/^[[:space:]]*\/\// { next }
				{
					if (match($0, "(^|[^A-Za-z0-9_:])" crate "::") || match($0, "use[[:space:]]+(::)?" crate "([[:space:]]*;|::|[[:space:]]+as)"))
						print file ":" FNR ":" crate
				}
			' "$1/$file"
		done
	done
}

# First the check itself.
found="$(offences "$fixtures/good/src" | tr '\n' ' ')"
if [ -z "$found" ]; then check "the fixture good/ passes" ok; else check "the fixture good/ passes" "refused on: $found"; fi

found="$(offences "$fixtures/bad/src" | tr '\n' ' ')"
expected="$(tr '\n' ' ' <"$fixtures/bad.expect")"
if [ "$found" = "$expected" ]; then
	check "the fixture bad/ is refused on the lines bad.expect lists" ok
else
	check "the fixture bad/ is refused on the lines bad.expect lists" "refused on: $found; expected: $expected"
fi

# Then the library, and every other crate of the workspace.
found="$(offences "$repo/$library/src" | tr '\n' ' ')"
if [ -z "$found" ]; then check "the library names each wrapped crate in its own module only" ok; else check "the library names each wrapped crate in its own module only" "$found"; fi

others=""
for crate in "$repo"/crates/*/; do
	[ "${crate%/}" = "$repo/$library" ] && continue
	[ -d "$crate/src" ] || continue
	others="$others$(offences "$crate/src" any | sed "s|^|$(basename "$crate")/|" | tr '\n' ' ')"
done
if [ -z "$others" ]; then check "no other crate of the workspace names a wrapped crate" ok; else check "no other crate of the workspace names a wrapped crate" "$others"; fi

[ "$failures" -eq 0 ] || exit 1
printf 'all checks passed\n'
