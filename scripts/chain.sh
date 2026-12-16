#!/bin/sh
#
# cygnus — make a network's keys and chains with openssl, outside cygnus's code.
#
# cygnus makes no key and signs no link: it validates the chains it is given (specs/002-chains). This
# script is the repository's own way to make them — an operator may use any tool that signs the same
# bytes. Every key is Ed25519, the private half in PKCS #8 PEM, readable only by its owner. A link is a
# key, the key above it, and the signature of the key above over `cygnus-chain-v1`, a zero byte, the key
# above and the key; its text is the 128 bytes as 256 hexadecimal digits. No file that exists is ever
# overwritten.
#
#   sh scripts/chain.sh root    <out>                   a root: <out>.key.pem, <out>.pub.pem, <out>.pub
#   sh scripts/chain.sh issue   <issuer> <out>          a new key for <out>, signed by <issuer>: the
#                                                       files of root, and <out>.link, <out>.chain
#   sh scripts/chain.sh sign    <issuer> <pub.pem> <out>  a key made elsewhere (its public PEM), signed
#                                                       by <issuer>: <out>.link, <out>.chain
#   sh scripts/chain.sh inspect <file>                  a key's (.key.pem, .pub.pem) or a link's (.link)
#                                                       keys, in hexadecimal
#   sh scripts/chain.sh testset <dir>                   the throwaway keys and chains the tests read
#
# <issuer> and <out> are paths without extension. <out>.pub is the key as 64 hexadecimal digits —
# what a whitelist's authority and a blacklist hold —; <out>.chain is what a node presents: its link,
# then the issuer's chain when the issuer has one, one link per line, leaf first.
#
# Exit status: 0 done; 1 openssl failed; 2 wrong usage or a file that would be overwritten.

set -eu

name="chain"

deps() { printf '%s\n' openssl mktemp cat od tr tail rm; }

die() { printf '%s: %s\n' "$name" "$1" >&2; exit "${2:-1}"; }

usage() {
	sed -n '/^#   sh scripts/p' "$0" | sed 's/^#   //' >&2
	exit 2
}

# The context a link's signature begins with, before its zero byte.
context="cygnus-chain-v1"

# The files a new identity or link writes must not exist yet.
fresh() {
	for file in "$@"; do
		[ ! -e "$file" ] || die "$file exists; it is never overwritten" 2
	done
}

# Bytes on standard input as lowercase hexadecimal digits, on one line.
hex() {
	od -An -tx1 -v | tr -d ' \n'
	printf '\n'
}

# The 32 raw bytes of the public key of the private key $1, into $2.
raw_of_private() {
	openssl pkey -in "$1" -pubout -outform DER | tail -c 32 >"$2" || die "reading the key $1 failed"
}

# The 32 raw bytes of the public key in the PEM file $1, into $2.
raw_of_public() {
	openssl pkey -pubin -in "$1" -outform DER | tail -c 32 >"$2" || die "reading the public key $1 failed"
}

# A new key pair at $1: the private half, its public PEM and its hexadecimal text.
new_key() {
	fresh "$1.key.pem" "$1.pub.pem" "$1.pub"
	(umask 077 && openssl genpkey -algorithm ed25519 -out "$1.key.pem") || die "making the key $1 failed"
	openssl pkey -in "$1.key.pem" -pubout -out "$1.pub.pem" || die "writing the public key of $1 failed"
	nk_work="$(mktemp -d)"
	raw_of_private "$1.key.pem" "$nk_work/key"
	hex <"$nk_work/key" >"$1.pub"
	rm -r "$nk_work"
}

# The text of the link of the raw key $3 under the raw key above $2, signed by the private key $1
# over the context $4 — the context differs from cygnus's only in the test set's broken variants.
link_text() {
	lt_work="$(mktemp -d)"
	{ printf '%s\000' "$4"; cat "$2" "$3"; } >"$lt_work/signed"
	if ! openssl pkeyutl -sign -inkey "$1" -rawin -in "$lt_work/signed" -out "$lt_work/signature"; then
		rm -r "$lt_work"
		die "signing with $1 failed"
	fi
	cat "$3" "$2" "$lt_work/signature" | hex
	rm -r "$lt_work"
}

# The link of the raw key $3 at <out> $2, signed by the issuer $1, and the chain it heads.
write_link() {
	issuer="$1" out="$2" key="$3"
	fresh "$out.link" "$out.chain"
	wl_work="$(mktemp -d)"
	raw_of_private "$issuer.key.pem" "$wl_work/above"
	link_text "$issuer.key.pem" "$wl_work/above" "$key" "$context" >"$out.link"
	rm -r "$wl_work"
	if [ -r "$issuer.chain" ]; then
		cat "$out.link" "$issuer.chain" >"$out.chain"
	else
		cat "$out.link" >"$out.chain"
	fi
}

make_root() {
	new_key "$1"
}

make_issued() {
	[ -r "$1.key.pem" ] || die "the issuer's key $1.key.pem must exist" 2
	new_key "$2"
	work_key="$(mktemp -d)"
	raw_of_private "$2.key.pem" "$work_key/key"
	write_link "$1" "$2" "$work_key/key"
	rm -r "$work_key"
}

make_signed() {
	[ -r "$1.key.pem" ] || die "the issuer's key $1.key.pem must exist" 2
	[ -r "$2" ] || die "cannot read the public key $2" 2
	work_key="$(mktemp -d)"
	raw_of_public "$2" "$work_key/key"
	write_link "$1" "$3" "$work_key/key"
	rm -r "$work_key"
}

inspect() {
	[ -r "$1" ] || die "cannot read $1" 2
	case "$1" in
	*.key.pem) printf 'Ed25519 public key: '; openssl pkey -in "$1" -pubout -outform DER | tail -c 32 | hex ;;
	*.pub.pem) printf 'Ed25519 public key: '; openssl pkey -pubin -in "$1" -outform DER | tail -c 32 | hex ;;
	*.link)
		text="$(cat "$1")"
		printf 'key:       %s\n' "$(printf '%s' "$text" | cut -c1-64)"
		printf 'key above: %s\n' "$(printf '%s' "$text" | cut -c65-128)"
		;;
	*) die "inspect reads a .key.pem, a .pub.pem or a .link" 2 ;;
	esac
}

# The keys and chains the native suites read: good ones, and one broken variant per refusal of the
# specifications (002, 003). Run inside the test container; every key is throwaway.
testset() {
	dir="$1"
	mkdir -p "$dir"
	make_root "$dir/root"
	make_issued "$dir/root" "$dir/anchor"
	make_issued "$dir/anchor" "$dir/node-a"
	make_issued "$dir/anchor" "$dir/node-b"
	make_issued "$dir/root" "$dir/direct"
	make_issued "$dir/root" "$dir/anchor2"
	make_issued "$dir/anchor2" "$dir/node-c"
	# The nodes of a lookup's trees (spec 007): eight more under the anchor.
	for ts_net in 0 1 2 3 4 5 6 7; do
		make_issued "$dir/anchor" "$dir/net-$ts_net"
	done
	make_root "$dir/admin-root"
	make_issued "$dir/admin-root" "$dir/admin"
	make_root "$dir/other-root"
	make_issued "$dir/other-root" "$dir/other-anchor"
	make_issued "$dir/other-anchor" "$dir/stranger"
	# Deeper than a group of depth 2 under the root: root → anchor → sub-anchor → leaf.
	make_issued "$dir/root" "$dir/deep-anchor"
	make_issued "$dir/deep-anchor" "$dir/deep-sub"
	make_issued "$dir/deep-sub" "$dir/deep-leaf"
	# Too long: five links under one root.
	make_root "$dir/long-root"
	make_issued "$dir/long-root" "$dir/long-1"
	make_issued "$dir/long-1" "$dir/long-2"
	make_issued "$dir/long-2" "$dir/long-3"
	make_issued "$dir/long-3" "$dir/long-4"
	make_issued "$dir/long-4" "$dir/long-leaf"
	# The broken links, each a variant of node-a's: forged — naming the anchor above it, signed by
	# another key; another context; moved — the anchor's signature, naming anchor2 above it; above
	# itself — the root's key under the root's own key.
	ts_work="$(mktemp -d)"
	raw_of_private "$dir/node-a.key.pem" "$ts_work/node-a"
	raw_of_private "$dir/anchor.key.pem" "$ts_work/anchor"
	raw_of_private "$dir/anchor2.key.pem" "$ts_work/anchor2"
	raw_of_private "$dir/root.key.pem" "$ts_work/root"
	link_text "$dir/other-anchor.key.pem" "$ts_work/anchor" "$ts_work/node-a" "$context" >"$dir/forged.link"
	link_text "$dir/anchor.key.pem" "$ts_work/anchor" "$ts_work/node-a" "cygnus-chain-v0" >"$dir/other-context.link"
	cut -c1-64 "$dir/node-a.link" | tr -d '\n' >"$dir/moved.link"
	hex <"$ts_work/anchor2" | tr -d '\n' >>"$dir/moved.link"
	cut -c129-256 "$dir/node-a.link" >>"$dir/moved.link"
	link_text "$dir/root.key.pem" "$ts_work/root" "$ts_work/root" "$context" >"$dir/above-itself.link"
	rm -r "$ts_work"
}

[ "${1:-}" = "-q" ] && { deps; exit 0; }
[ $# -ge 1 ] || usage

command="$1"
shift

case "$command" in
root) [ $# -eq 1 ] || usage; make_root "$1" ;;
issue) [ $# -eq 2 ] || usage; make_issued "$1" "$2" ;;
sign) [ $# -eq 3 ] || usage; make_signed "$1" "$2" "$3" ;;
inspect) [ $# -eq 1 ] || usage; inspect "$1" ;;
testset) [ $# -eq 1 ] || usage; testset "$1" ;;
*) usage ;;
esac
