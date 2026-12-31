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
# named: a folder ends in /, a file is named whole, and - is nowhere — the
# library names no key exchange's implementation, no generator and no
# cryptographic backend: those are the application's (Principle III).
rules="
	iroh=transport/
	iroh_relay=transport/relayed.rs
	rustls=tls/
	sntrup761=-
	curve25519_dalek=-
	ed25519_dalek=identity/key.rs
	getrandom=-
	aws_lc_rs=-
	ring=-
	ml_kem=-
	chacha20poly1305=-
	aes_gcm=-
	chacha20=-
	toml=config/
	serde=config/
	futures_util=transport/mod.rs
	bytes=transport/"
# The workspace's crates made to wrap a construction, a backend or the identity's
# signatures, and the crates each may name: cygnus-sntrup761, the hybrid key
# exchange an application may put in its backend, is made of sntrup761 and
# curve25519-dalek; cygnus-aws-lc, a backend an application may take, of AWS-LC
# and rustls's key exchanges over it; cygnus-rustcrypto, a backend in Rust alone, of
# RustCrypto's ML-KEM, curve, AEADs and ciphers — its hashes, HMAC and HKDF too, whose
# crates' names are also modules of the TLS stack and of AWS-LC's, so not listed here —; cygnus-chain, the
# maker of chains, of the identity's ed25519-dalek; none names anything else.
wrapping="cygnus-sntrup761:sntrup761,curve25519_dalek cygnus-aws-lc:aws_lc_rs,rustls cygnus-rustcrypto:ml_kem,curve25519_dalek,chacha20poly1305,aes_gcm,chacha20 cygnus-chain:ed25519_dalek"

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
# With `$2` = any, every naming is an offence — the tree is not the library's —
# but of the crates `$3` names, which that crate exists to wrap.
offences() {
	(cd "$1" && find . -name '*.rs' | sed 's|^\./||' | sort) | while read -r file; do
		for rule in $rules; do
			crate="${rule%%=*}"
			places="${rule#*=}"
			if [ "${2:-}" != any ] && allowed "$file" "$places"; then
				continue
			fi
			case ",${3:-}," in *",$crate,"*) continue ;; esac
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
	name="$(basename "$crate")"
	wraps=""
	for entry in $wrapping; do
		[ "${entry%%:*}" = "$name" ] && wraps="${entry#*:}"
	done
	others="$others$(offences "$crate/src" any "$wraps" | sed "s|^|$name/|" | tr '\n' ' ')"
done
if [ -z "$others" ]; then check "no other crate of the workspace names a wrapped crate, but what a crate of its own wraps" ok; else check "no other crate of the workspace names a wrapped crate, but what a crate of its own wraps" "$others"; fi

[ "$failures" -eq 0 ] || exit 1
printf 'all checks passed\n'
