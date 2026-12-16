#!/bin/sh
#
# cygnus — the crates cygnus builds with its own patches, prepared from their crates.io releases.
#
# A dependency that falls short of the constitution is patched in the open (constitution, Principle
# XI): patches/<name>-<version>/ holds the release's SHA-256, as crates.io's index records it, and the
# patches, applied in the order of their names. This script downloads each release from crates.io,
# refuses one whose checksum differs, unpacks it into <out>/<name>-<version> and applies the patches,
# refusing one that does not apply. The workspace's [patch.crates-io] points at those folders, so this
# runs before any cargo command: tests/native.sh runs it in its networked step.
#
# A folder already prepared from the same release and the same patches is kept as it is; any change
# to either prepares it again from the download.
#
#   sh scripts/patched.sh [<out>]      prepare every crate under patches/ (default <out>: .build/patched)
#
# Exit status: 0 done; 1 a download, a checksum or a patch failed; 2 wrong usage.

set -eu

name="patched"

deps() { printf '%s\n' wget sha256sum tar git cat cut mkdir mktemp mv rm basename; }

die() { printf '%s: %s\n' "$name" "$1" >&2; exit "${2:-1}"; }

repo="$(cd "$(dirname "$0")/.." && pwd)"

case "${1:-}" in
-q) deps; exit 0 ;;
-*) die "usage: sh scripts/patched.sh [<out>]" 2 ;;
esac
[ "$#" -le 1 ] || die "usage: sh scripts/patched.sh [<out>]" 2
out="${1:-$repo/.build/patched}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"

# The fingerprint of a crate's inputs: its recorded checksum and every patch, in order.
fingerprint() {
	cat "$1/SHA256" "$1"/*.patch | sha256sum | cut -c1-64
}

# Prepares one crate from its folder under patches/, unless the same inputs were prepared before.
prepare() {
	dir="$1"
	crate="$(basename "$dir")"
	stamp="$(fingerprint "$dir")"
	if [ -f "$out/$crate/.cygnus-patched" ] && [ "$(cat "$out/$crate/.cygnus-patched")" = "$stamp" ]; then
		printf '%s: %s is ready\n' "$name" "$crate"
		return 0
	fi

	package="${crate%-*}"
	work="$(mktemp -d "$out/.work.XXXXXX")"
	wget -q -O "$work/$crate.crate" "https://static.crates.io/crates/$package/$crate.crate" ||
		{ rm -rf "$work"; die "$crate: the download from crates.io failed"; }
	(cd "$work" && sha256sum -c "$dir/SHA256" >/dev/null 2>&1) ||
		{ rm -rf "$work"; die "$crate: the release's checksum is not the one patches/$crate/SHA256 records"; }
	tar -xzf "$work/$crate.crate" -C "$work" ||
		{ rm -rf "$work"; die "$crate: the release does not unpack"; }
	count=0
	for patch in "$dir"/*.patch; do
		# Inside another repository's tree (.build/ is inside cygnus's), git apply would skip every
		# path silently: the ceiling stops its search for a repository at the output folder.
		(cd "$work/$crate" && GIT_CEILING_DIRECTORIES="$out" git apply "$patch") ||
			{ rm -rf "$work"; die "$crate: $(basename "$patch") does not apply"; }
		count=$((count + 1))
	done
	printf '%s\n' "$stamp" > "$work/$crate/.cygnus-patched"

	rm -rf "${out:?}/$crate"
	mv "$work/$crate" "$out/$crate"
	rm -rf "$work"
	printf '%s: %s prepared, %s patch(es)\n' "$name" "$crate" "$count"
}

for dir in "$repo"/patches/*/; do
	[ -f "$dir/SHA256" ] || continue
	prepare "${dir%/}"
done
