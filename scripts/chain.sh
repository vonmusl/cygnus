#!/bin/sh
#
# cygnus — make a network's keys and chains with openssl, outside cygnus's code.
#
# cygnus makes no key and signs no link: it validates the chains it is given (specs/002-chains). This
# script is the repository's own way to make them — an operator may use any tool that signs the same
# bytes. Every key is Ed25519, the private half in PKCS #8 PEM, readable only by its owner.
#
# A link is a COSE_Sign1 message (RFC 9052): a protected header naming EdDSA and the type
# cygnus-link-v2, an empty unprotected header, the claims as the payload — the link's identifier, the
# subject's key, the issuer's key, the roles and groups the subject holds, for an issuer its depth and
# what it may grant, and a claim of the application's own —, and the issuer's Ed25519 signature over COSE's signature structure. A
# revocation list is one too (specs/003-membership), of the type cygnus-revocations-v1: the network's
# root key, the order its signer gives it, the keys and links it revokes, and the signer's chain, signed
# by a key that holds the role lists. The script writes the CBOR itself, in its deterministic form, as
# hexadecimal text that printf turns into bytes; openssl signs. No file that exists is ever overwritten.
#
#   sh scripts/chain.sh root    <out>                     a root: <out>.key.pem, <out>.pub.pem, <out>.pub
#   sh scripts/chain.sh issue   <issuer> <out> [options]  a new key for <out>, signed by <issuer>: the
#                                                         files of root, and <out>.link, <out>.chain
#   sh scripts/chain.sh sign    <issuer> <pub.pem> <out> [options]
#                                                         a key made elsewhere (its public PEM), signed
#                                                         by <issuer>: <out>.link, <out>.chain
#   sh scripts/chain.sh inspect <file>                    a key's (.key.pem, .pub.pem) or a link's (.link)
#                                                         keys and identifier, in hexadecimal
#   sh scripts/chain.sh revoke  <signer> <network.pub> <epoch> <count> <out> [--keys k,…] [--links l,…]
#                                                         a revocation list signed by <signer> — its key
#                                                         and its chain — for the network whose root key
#                                                         <network.pub> holds, of the order <epoch>,
#                                                         <count>, revoking the keys (64 hexadecimal
#                                                         digits each) and links (their identifiers, 32)
#                                                         named: <out>.revocations, its bytes in
#                                                         hexadecimal
#   sh scripts/chain.sh cert    <key> <host>              a self-signed certificate over <key>.key.pem, for
#                                                         a relay that proves that key at <host>:
#                                                         <key>.crt.pem; cygnus reads only its key
#   sh scripts/chain.sh testset <dir>                     the throwaway keys and chains the tests read
#
#   options: --roles r,…        the roles the key holds, of member, relay, issuer, lists (member)
#            --groups g,…       the groups it holds, each 1 to 64 bytes, no comma
#            --depth n          how many links may follow below it, 1 to 3 (an issuer's)
#            --grant-roles r,…  the roles it may grant below it (an issuer's)
#            --grant-groups g,… the groups it may grant below it (an issuer's)
#            --app hex          the application's claim, its bytes in lowercase hexadecimal; cygnus
#                               carries it and never reads it
#
# <issuer> and <out> are paths without extension. <out>.pub is the key as 64 hexadecimal digits —
# what a whitelist's authority and a blacklist hold —; <out>.link is the link's bytes in hexadecimal;
# <out>.chain is what a node presents: the text armour of its link, then the issuer's chain's links,
# leaf first. An empty option (--roles '') leaves its claim out, so an empty claim of the application's
# is one this script cannot write. A list's order is two numbers of 0 to 2^63 - 1, compared first by
# first: cygnus keeps a signer's list only when its order is greater than the one it holds. The script
# checks no rule of validation: a chain or a list it makes may be one cygnus refuses.
#
# Exit status: 0 done; 1 openssl failed; 2 wrong usage or a file that would be overwritten.

set -eu

name="chain"

deps() { printf '%s\n' openssl mktemp cat od tr sed sort awk cut tail rm; }

die() { printf '%s: %s\n' "$name" "$1" >&2; exit "${2:-1}"; }

usage() {
	sed -n 's/^#   //p' "$0" >&2
	exit 2
}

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

# The bytes of the hexadecimal text $1, on standard output: awk writes each byte as an octal escape,
# which printf, given them as its format, turns into the byte.
unhex() {
	uh_octal="$(printf '%s\n' "$1" | awk '{
		for (i = 1; i < length($0); i += 2)
			printf "\\%03o", (index("0123456789abcdef", substr($0, i, 1)) - 1) * 16 + index("0123456789abcdef", substr($0, i + 1, 1)) - 1
	}')"
	# shellcheck disable=SC2059 # the format is the bytes, written as octal escapes
	printf "$uh_octal"
}

# The head of a CBOR item of major type $1 and argument $2, the shortest that holds it, in hexadecimal.
cb_head() {
	if [ "$2" -lt 24 ]; then
		printf '%02x' $(($1 * 32 + $2))
	elif [ "$2" -lt 256 ]; then
		printf '%02x%02x' $(($1 * 32 + 24)) "$2"
	elif [ "$2" -lt 65536 ]; then
		printf '%02x%04x' $(($1 * 32 + 25)) "$2"
	elif [ "$2" -lt 4294967296 ]; then
		printf '%02x%08x' $(($1 * 32 + 26)) "$2"
	else
		printf '%02x%016x' $(($1 * 32 + 27)) "$2"
	fi
}

# The unsigned integer $1, in CBOR.
cb_uint() { cb_head 0 "$1"; }

# The negative integer $1, in CBOR: −1 − n holds n.
cb_neg() { cb_head 1 $((-1 - $1)); }

# The bytes of the hexadecimal text $1, as a CBOR byte string.
cb_bytes() {
	cb_head 2 $((${#1} / 2))
	printf '%s' "$1"
}

# The text $1, as a CBOR text string; its length is counted in bytes.
cb_text() {
	ct_hex="$(printf '%s' "$1" | hex)"
	cb_head 3 $((${#ct_hex} / 2))
	printf '%s' "$ct_hex"
}

# The CBOR map of the entries given as key and value pairs, each already in CBOR, its keys sorted in
# the bytewise order of their encodings, as the deterministic encoding wants. No key's encoding is a
# prefix of another's, so sorting the lines of hexadecimal text sorts the bytes.
cb_map() {
	cb_head 5 $(($# / 2))
	while [ $# -ge 2 ]; do
		printf '%s %s\n' "$1" "$2"
		shift 2
	done | LC_ALL=C sort | tr -d ' \n'
}

# The items of the comma-separated list $2, each written by the function $1 (cb_text, cb_bytes), as a
# CBOR array, in the order given.
cb_list() {
	cl_items=""
	cl_count=0
	cl_rest="$2,"
	while [ -n "$cl_rest" ]; do
		cl_items="$cl_items$("$1" "${cl_rest%%,*}")"
		cl_rest="${cl_rest#*,}"
		cl_count=$((cl_count + 1))
	done
	cb_head 4 "$cl_count"
	printf '%s' "$cl_items"
}

# The 32 raw bytes of the public key of the private key $1, in hexadecimal.
pub_of_private() {
	openssl pkey -in "$1" -pubout -outform DER | tail -c 32 | hex
}

# The 32 raw bytes of the public key in the PEM file $1, in hexadecimal.
pub_of_public() {
	openssl pkey -pubin -in "$1" -outform DER | tail -c 32 | hex
}

# A new key pair at $1: the private half, its public PEM and its hexadecimal text.
new_key() {
	fresh "$1.key.pem" "$1.pub.pem" "$1.pub"
	(umask 077 && openssl genpkey -algorithm ed25519 -out "$1.key.pem") || die "making the key $1 failed"
	openssl pkey -in "$1.key.pem" -pubout -out "$1.pub.pem" || die "writing the public key of $1 failed"
	pub_of_private "$1.key.pem" >"$1.pub" || die "reading the key $1 failed"
}

# The Ed25519 signature of the private key $1 over the bytes of the hexadecimal text $2, in
# hexadecimal.
sign_hex() {
	sh_work="$(mktemp -d)"
	unhex "$2" >"$sh_work/message"
	if ! openssl pkeyutl -sign -inkey "$1" -rawin -in "$sh_work/message" -out "$sh_work/signature"; then
		rm -r "$sh_work"
		die "signing with $1 failed"
	fi
	hex <"$sh_work/signature"
	rm -r "$sh_work"
}

# The protected header of the algorithm $1 and the type $2: cygnus's is -8 (EdDSA) and cygnus-link-v2.
protected_of() {
	cb_map "$(cb_uint 1)" "$(cb_neg "$1")" "$(cb_uint 16)" "$(cb_text "$2")"
}

# The signature structure of the protected header $1 and the payload $2 (RFC 9052, §4.4).
structure_of() {
	printf '84%s%s40%s' "$(cb_text Signature1)" "$(cb_bytes "$1")" "$(cb_bytes "$2")"
}

# A link, in hexadecimal: the protected header $2, the unprotected header $3 and the payload $4, all in
# hexadecimal, and the signature of the private key $1 over the bytes $5 — the signature structure,
# unless a broken variant of the test set signs something else.
link_of() {
	lo_signature="$(sign_hex "$1" "$5")"
	printf 'd284%s%s%s%s\n' "$(cb_bytes "$2")" "$3" "$(cb_bytes "$4")" "$(cb_bytes "$lo_signature")"
}

# A link of cygnus's form, in hexadecimal: the payload $2 signed by the private key $1.
link_signed() {
	ls_protected="$(protected_of -8 cygnus-link-v2)"
	link_of "$1" "$ls_protected" a0 "$2" "$(structure_of "$ls_protected" "$2")"
}

# The options of issue and sign, as set before the claims are written.
reset_options() {
	opt_roles="member"
	opt_groups=""
	opt_depth=""
	opt_grant_roles=""
	opt_grant_groups=""
	opt_app=""
	opt_extra_key=""
	opt_extra_value=""
}

# The options of issue and sign, read from the arguments.
options() {
	while [ $# -gt 0 ]; do
		[ $# -ge 2 ] || usage
		case "$1" in
		--roles) opt_roles="$2" ;;
		--groups) opt_groups="$2" ;;
		--depth) opt_depth="$2" ;;
		--grant-roles) opt_grant_roles="$2" ;;
		--grant-groups) opt_grant_groups="$2" ;;
		--app) opt_app="$2" ;;
		*) usage ;;
		esac
		shift 2
	done
	case "$opt_app" in
	*[!0-9a-f]*) die "--app takes lowercase hexadecimal digits" 2 ;;
	esac
	[ $((${#opt_app} % 2)) -eq 0 ] || die "--app takes an even count of hexadecimal digits" 2
}

# The grants of the options, as a CBOR map: roles, groups, or both.
grants_of() {
	if [ -n "$opt_grant_roles" ] && [ -n "$opt_grant_groups" ]; then
		cb_map "$(cb_text roles)" "$(cb_list cb_text "$opt_grant_roles")" "$(cb_text groups)" "$(cb_list cb_text "$opt_grant_groups")"
	elif [ -n "$opt_grant_roles" ]; then
		cb_map "$(cb_text roles)" "$(cb_list cb_text "$opt_grant_roles")"
	else
		cb_map "$(cb_text groups)" "$(cb_list cb_text "$opt_grant_groups")"
	fi
}

# The claims of a link, as a CBOR map in hexadecimal: the identifier $1, the subject's key $2 and the
# issuer's key $3, all in hexadecimal, and what the options set.
claims_of() {
	co_key="$(cb_map "$(cb_uint 1)" "$(cb_uint 1)" "$(cb_neg -1)" "$(cb_uint 6)" "$(cb_neg -2)" "$(cb_bytes "$2")")"
	set -- "$(cb_uint 7)" "$(cb_bytes "$1")" "$(cb_uint 8)" "$(cb_map "$(cb_uint 1)" "$co_key")" "$(cb_text cy-issuer)" "$(cb_bytes "$3")"
	[ -z "$opt_roles" ] || set -- "$@" "$(cb_text cy-roles)" "$(cb_list cb_text "$opt_roles")"
	[ -z "$opt_groups" ] || set -- "$@" "$(cb_text cy-groups)" "$(cb_list cb_text "$opt_groups")"
	[ -z "$opt_depth" ] || set -- "$@" "$(cb_text cy-depth)" "$(cb_uint "$opt_depth")"
	[ -z "$opt_grant_roles$opt_grant_groups" ] || set -- "$@" "$(cb_text cy-grants)" "$(grants_of)"
	[ -z "$opt_app" ] || set -- "$@" "$(cb_text cy-app)" "$(cb_bytes "$opt_app")"
	[ -z "$opt_extra_key" ] || set -- "$@" "$opt_extra_key" "$opt_extra_value"
	cb_map "$@"
}

# The number of links of the chain in the armour file $1.
count_of() {
	co_head="$(sed '/^-----/d' "$1" | openssl base64 -d | hex | cut -c1-2)"
	printf '%s\n' $((0x$co_head - 128))
}

# The links of the chain in the armour file $1, in hexadecimal, without the array's head.
links_of() {
	sed '/^-----/d' "$1" | openssl base64 -d | hex | cut -c3-
}

# The text armour of the chain of $1 links whose bytes, in hexadecimal, are $2.
armour() {
	printf '%s\n' '-----BEGIN CYGNUS CHAIN-----'
	unhex "$(cb_head 4 "$1")$2" | openssl base64
	printf '%s\n' '-----END CYGNUS CHAIN-----'
}

# The link $3 (hexadecimal) at <out> $2, and the chain it heads: it, then the chain of the issuer $1
# when the issuer has one.
write_chain() {
	fresh "$2.link" "$2.chain"
	printf '%s\n' "$3" >"$2.link"
	if [ -r "$1.chain" ]; then
		armour "$(($(count_of "$1.chain") + 1))" "$3$(links_of "$1.chain")" >"$2.chain"
	else
		armour 1 "$3" >"$2.chain"
	fi
}

# The link of the key $3 (hexadecimal) at <out> $2, signed by the issuer $1 with the options' claims,
# and the chain it heads.
write_link() {
	wl_payload="$(claims_of "$(openssl rand -hex 16)" "$3" "$(pub_of_private "$1.key.pem")")"
	write_chain "$1" "$2" "$(link_signed "$1.key.pem" "$wl_payload")"
}

make_root() {
	new_key "$1"
}

make_issued() {
	[ -r "$1.key.pem" ] || die "the issuer's key $1.key.pem must exist" 2
	new_key "$2"
	write_link "$1" "$2" "$(cat "$2.pub")"
}

make_signed() {
	[ -r "$1.key.pem" ] || die "the issuer's key $1.key.pem must exist" 2
	[ -r "$2" ] || die "cannot read the public key $2" 2
	write_link "$1" "$3" "$(pub_of_public "$2")"
}

# Where the payload of the link in the hexadecimal text $1 begins, counted in characters from 1: after
# the envelope and the protected header, the payload's head, of one length byte or two.
payload_at() {
	case "$1" in
	d28453*a058*) printf '51\n' ;;
	d28453*a059*) printf '53\n' ;;
	*) return 1 ;;
	esac
}

# The identifier of the link in the file $1, in hexadecimal: the payload's first claim.
id_of() {
	io_text="$(cat "$1")"
	io_start="$(payload_at "$io_text")" || die "$1 is not a link this script writes" 2
	printf '%s' "$io_text" | cut -c$((io_start + 6))-$((io_start + 37))
}

inspect() {
	[ -r "$1" ] || die "cannot read $1" 2
	case "$1" in
	*.key.pem) printf 'Ed25519 public key: %s\n' "$(pub_of_private "$1")" ;;
	*.pub.pem) printf 'Ed25519 public key: %s\n' "$(pub_of_public "$1")" ;;
	*.link)
		# In the payload, the identifier, then the confirmation's key; the issuer's key last, before
		# the signature.
		text="$(cat "$1")"
		start="$(payload_at "$text")" || die "$1 is not a link this script writes" 2
		end=$((${#text} - 132))
		printf 'identifier: %s\n' "$(id_of "$1")"
		printf 'subject:    %s\n' "$(printf '%s' "$text" | cut -c$((start + 60))-$((start + 123)))"
		printf 'issuer:     %s\n' "$(printf '%s' "$text" | cut -c$((end - 63))-$((end)))"
		;;
	*) die "inspect reads a .key.pem, a .pub.pem or a .link" 2 ;;
	esac
}

# The bytes of the chain of the signer $1, in hexadecimal: its .chain's, or the empty chain's when it
# has none.
chain_bytes() {
	if [ -r "$1.chain" ]; then
		sed '/^-----/d' "$1.chain" | openssl base64 -d | hex
	else
		printf '80\n'
	fi
}

# The claims of a revocation list, as a CBOR map in hexadecimal: the network's root key $1, the order
# $2, $3 and the signer's chain $4, all in hexadecimal or numbers, and the keys and links the options
# of revoke name, each claim left out when it names none.
revocation_claims() {
	set -- "$(cb_text cy-network)" "$(cb_bytes "$1")" "$(cb_text cy-order)" "82$(cb_uint "$2")$(cb_uint "$3")" "$(cb_text cy-chain)" "$(cb_bytes "$4")"
	[ -z "$rv_keys" ] || set -- "$@" "$(cb_text cy-keys)" "$(cb_list cb_bytes "$rv_keys")"
	[ -z "$rv_links" ] || set -- "$@" "$(cb_text cy-links)" "$(cb_list cb_bytes "$rv_links")"
	cb_map "$@"
}

# The options of revoke, read from the arguments.
revoke_options() {
	rv_keys=""
	rv_links=""
	while [ $# -gt 0 ]; do
		[ $# -ge 2 ] || usage
		case "$1" in
		--keys) rv_keys="$2" ;;
		--links) rv_links="$2" ;;
		*) usage ;;
		esac
		shift 2
	done
}

# The revocation list of the signer $1 for the network whose root key the file $2 holds, of the order
# $3, $4, at <out> $5.revocations, revoking what the options after them name.
revocations() {
	rl_signer="$1" rl_network="$2" rl_epoch="$3" rl_count="$4" rl_out="$5"
	shift 5
	revoke_options "$@"
	[ -r "$rl_signer.key.pem" ] || die "the signer's key $rl_signer.key.pem must exist" 2
	[ -r "$rl_network" ] || die "cannot read the network's root key $rl_network" 2
	for rl_number in "$rl_epoch" "$rl_count"; do
		case "$rl_number" in
		'' | *[!0-9]*) die "an order is two numbers, 0 to 2^63 - 1" 2 ;;
		esac
	done
	fresh "$rl_out.revocations"
	rl_payload="$(revocation_claims "$(cat "$rl_network")" "$rl_epoch" "$rl_count" "$(chain_bytes "$rl_signer")")"
	rl_protected="$(protected_of -8 cygnus-revocations-v1)"
	link_of "$rl_signer.key.pem" "$rl_protected" a0 "$rl_payload" "$(structure_of "$rl_protected" "$rl_payload")" >"$rl_out.revocations"
}

# A link issued with the options given after the issuer $1 and <out> $2.
issued() {
	is_issuer="$1" is_out="$2"
	shift 2
	reset_options
	options "$@"
	make_issued "$is_issuer" "$is_out"
}

# A relay's certificate at $1.crt.pem, self-signed over the key $1.key.pem, for the host $2 (spec 013,
# FR-001): a relay pinned by its key proves it in TLS, and cygnus reads nothing of the certificate but
# that key. The name and the dates are what openssl asks for; cygnus reads neither.
make_cert() {
	fresh "$1.crt.pem"
	openssl req -x509 -new -key "$1.key.pem" -subj "/CN=$2" -days 36500 -out "$1.crt.pem" 2>/dev/null ||
		die "openssl could not make $1.crt.pem"
}

# A broken variant at $1.chain, alone in its chain: the link $2 (hexadecimal).
variant() {
	fresh "$1.chain"
	armour 1 "$2" >"$1.chain"
}

# The keys of each role and the revocation lists the native suites read (spec 003, FR-009, FR-010),
# under the test set's root, in the folder $1.
revocation_set() {
	rs_dir="$1"
	rs_net="$rs_dir/root.pub"
	# A key of each role: a relay, a member and relay — direct is a member.
	issued "$rs_dir/root" "$rs_dir/relay" --roles relay
	issued "$rs_dir/root" "$rs_dir/member-relay" --roles member,relay
	# Relays the transport's tests run, each proving its key at a loopback address (spec 013).
	issued "$rs_dir/root" "$rs_dir/relay-b" --roles relay
	make_cert "$rs_dir/relay" 127.0.0.1
	make_cert "$rs_dir/relay-b" 127.0.0.2
	make_cert "$rs_dir/member-relay" 127.0.0.3
	# Signers: two under the root, one under an issuer that grants the role lists.
	issued "$rs_dir/root" "$rs_dir/lists-1" --roles lists
	issued "$rs_dir/root" "$rs_dir/lists-2" --roles lists
	issued "$rs_dir/root" "$rs_dir/lists-anchor" --roles issuer --depth 1 --grant-roles lists
	issued "$rs_dir/lists-anchor" "$rs_dir/lists-3" --roles lists
	# Good lists: a link, a key, an older order, none at all, a second signer, a signer under an issuer.
	revocations "$rs_dir/lists-1" "$rs_net" 1 1 "$rs_dir/revoke-anchor" --links "$(id_of "$rs_dir/anchor.link")"
	revocations "$rs_dir/lists-1" "$rs_net" 1 2 "$rs_dir/revoke-node-b" --keys "$(cat "$rs_dir/node-b.pub")"
	revocations "$rs_dir/lists-1" "$rs_net" 0 9 "$rs_dir/revoke-older" --keys "$(cat "$rs_dir/node-c.pub")"
	revocations "$rs_dir/lists-1" "$rs_net" 2 0 "$rs_dir/revoke-nothing"
	revocations "$rs_dir/lists-2" "$rs_net" 7 1 "$rs_dir/revoke-node-c" --keys "$(cat "$rs_dir/node-c.pub")" --links "$(id_of "$rs_dir/deep-sub.link")"
	revocations "$rs_dir/lists-3" "$rs_net" 1 1 "$rs_dir/revoke-direct" --keys "$(cat "$rs_dir/direct.pub")"
	# Lists that revoke a signer: the issuer of lists-3; lists-2 and lists-1, each by the other.
	revocations "$rs_dir/lists-1" "$rs_net" 3 0 "$rs_dir/revoke-lists-anchor" --links "$(id_of "$rs_dir/lists-anchor.link")"
	revocations "$rs_dir/lists-1" "$rs_net" 4 0 "$rs_dir/revoke-lists-2" --keys "$(cat "$rs_dir/lists-2.pub")"
	revocations "$rs_dir/lists-2" "$rs_net" 8 0 "$rs_dir/revoke-lists-1" --keys "$(cat "$rs_dir/lists-1.pub")"
	# Refused: for another network; by a member; by the root, which has no chain; by the lists key of
	# another network; a signature over the bare claims.
	rs_victim="$(cat "$rs_dir/node-a.pub")"
	revocations "$rs_dir/lists-1" "$rs_dir/other-root.pub" 1 1 "$rs_dir/revoke-elsewhere" --keys "$rs_victim"
	revocations "$rs_dir/node-a" "$rs_net" 1 1 "$rs_dir/revoke-by-member" --keys "$rs_victim"
	revocations "$rs_dir/root" "$rs_net" 1 1 "$rs_dir/revoke-by-root" --keys "$rs_victim"
	revocations "$rs_dir/admin" "$rs_net" 1 1 "$rs_dir/revoke-by-stranger" --keys "$rs_victim"
	rv_keys="$rs_victim" rv_links=""
	rs_claims="$(revocation_claims "$(cat "$rs_net")" 1 1 "$(chain_bytes "$rs_dir/lists-1")")"
	rs_protected="$(protected_of -8 cygnus-revocations-v1)"
	fresh "$rs_dir/revoke-unsigned.revocations"
	link_of "$rs_dir/lists-1.key.pem" "$rs_protected" a0 "$rs_claims" "$rs_claims" >"$rs_dir/revoke-unsigned.revocations"
	# Seventeen signers, one more than a network keeps, each with an empty list; made side by side.
	rs_jobs=""
	for rs_n in 01 02 03 04 05 06 07 08 09 10 11 12 13 14 15 16 17; do
		(
			issued "$rs_dir/root" "$rs_dir/many-$rs_n" --roles lists
			revocations "$rs_dir/many-$rs_n" "$rs_net" 1 0 "$rs_dir/many-$rs_n"
		) >/dev/null &
		rs_jobs="$rs_jobs $!"
	done
	for rs_job in $rs_jobs; do
		wait "$rs_job" || die "making the seventeen signers failed"
	done
}

# The keys and chains the native suites read: good ones, and one broken variant per rule of the
# specifications (002, 003). Run inside the test container; every key is throwaway.
testset() {
	dir="$1"
	mkdir -p "$dir"
	make_root "$dir/root"
	issued "$dir/root" "$dir/anchor" --roles issuer --depth 2 --grant-roles member,issuer --grant-groups staff,lab
	issued "$dir/anchor" "$dir/node-a" --groups staff
	issued "$dir/anchor" "$dir/node-b" --groups lab
	issued "$dir/root" "$dir/direct"
	issued "$dir/root" "$dir/anchor2" --roles issuer --depth 1 --grant-roles member --grant-groups staff
	issued "$dir/anchor2" "$dir/node-c" --groups staff
	make_root "$dir/admin-root"
	issued "$dir/admin-root" "$dir/admin" --roles lists
	make_root "$dir/other-root"
	issued "$dir/other-root" "$dir/other-anchor" --roles issuer --depth 1 --grant-roles member
	issued "$dir/other-anchor" "$dir/stranger"
	# Deeper than a group of depth 2 under the root: root → anchor → sub-anchor → leaf.
	issued "$dir/root" "$dir/deep-anchor" --roles issuer --depth 2 --grant-roles member,issuer
	issued "$dir/deep-anchor" "$dir/deep-sub" --roles issuer --depth 1 --grant-roles member
	issued "$dir/deep-sub" "$dir/deep-leaf"
	# Four links, the most a chain holds; and five, under a sub-issuer the tool lets go too deep.
	make_root "$dir/long-root"
	issued "$dir/long-root" "$dir/long-1" --roles issuer --depth 3 --grant-roles member,issuer
	issued "$dir/long-1" "$dir/long-2" --roles issuer --depth 2 --grant-roles member,issuer
	issued "$dir/long-2" "$dir/long-3" --roles issuer --depth 1 --grant-roles member,issuer
	issued "$dir/long-3" "$dir/long-leaf"
	issued "$dir/long-3" "$dir/long-4" --roles issuer --depth 1 --grant-roles member
	issued "$dir/long-4" "$dir/five-leaf"
	# Rule 1: a member signs below it; an issuer of depth 1 with two links below it.
	issued "$dir/node-a" "$dir/minted"
	issued "$dir/root" "$dir/anchor3" --roles issuer --depth 1 --grant-roles member,issuer
	issued "$dir/anchor3" "$dir/mid" --roles issuer --depth 1 --grant-roles member
	issued "$dir/mid" "$dir/too-deep"
	# Rule 2: beyond the issuer's grants — a role, a group, a grant, a depth.
	issued "$dir/anchor2" "$dir/beyond-role" --roles relay
	issued "$dir/anchor2" "$dir/beyond-group" --groups lab
	issued "$dir/anchor" "$dir/granting" --roles issuer --depth 1 --grant-roles member,relay
	issued "$dir/granting" "$dir/beyond-grant"
	issued "$dir/anchor" "$dir/wide" --roles issuer --depth 2 --grant-roles member
	issued "$dir/wide" "$dir/beyond-depth"
	# The application's claim: an issuer granted an address range, and a member granted an address in
	# it, in the bytes of spec 014's table The grant — which cygnus carries and never reads.
	issued "$dir/root" "$dir/grant-anchor" --roles issuer --depth 1 --grant-roles member --app a1038182440a2a000010
	issued "$dir/grant-anchor" "$dir/grant-node" --app a1018182440a2a000110
	# The links read and refused, each alone in its chain, each signed as cygnus signs unless its
	# signature is what is broken: node-a's key under the anchor's, but for one part.
	reset_options
	opt_groups="staff"
	ts_id="$(openssl rand -hex 16)"
	ts_node="$(cat "$dir/node-a.pub")"
	ts_anchor="$(cat "$dir/anchor.pub")"
	ts_key="$dir/anchor.key.pem"
	ts_claims="$(claims_of "$ts_id" "$ts_node" "$ts_anchor")"
	ts_cygnus="$(protected_of -8 cygnus-link-v2)"
	# Rule 3: another algorithm, another type, an unprotected header that holds something.
	ts_other="$(protected_of -7 cygnus-link-v2)"
	variant "$dir/other-algorithm" "$(link_of "$ts_key" "$ts_other" a0 "$ts_claims" "$(structure_of "$ts_other" "$ts_claims")")"
	ts_other="$(protected_of -8 cygnus-revocations-v1)"
	variant "$dir/other-type" "$(link_of "$ts_key" "$ts_other" a0 "$ts_claims" "$(structure_of "$ts_other" "$ts_claims")")"
	variant "$dir/unprotected" "$(link_of "$ts_key" "$ts_cygnus" a1044100 "$ts_claims" "$(structure_of "$ts_cygnus" "$ts_claims")")"
	# Rule 6: a time of validity (exp, 4), a claim of no one's; the depth of a member; an issuer
	# without a depth.
	opt_extra_key="$(cb_uint 4)" opt_extra_value="$(cb_uint 1)"
	variant "$dir/exp-claim" "$(link_signed "$ts_key" "$(claims_of "$ts_id" "$ts_node" "$ts_anchor")")"
	opt_extra_key="$(cb_text cy-extra)"
	variant "$dir/unknown-claim" "$(link_signed "$ts_key" "$(claims_of "$ts_id" "$ts_node" "$ts_anchor")")"
	# FR-016: the application's claim, but a text, not a byte string.
	opt_extra_key="$(cb_text cy-app)" opt_extra_value="$(cb_text grant)"
	variant "$dir/app-not-bytes" "$(link_signed "$ts_key" "$(claims_of "$ts_id" "$ts_node" "$ts_anchor")")"
	opt_extra_key="" opt_extra_value="" opt_depth=1
	variant "$dir/member-depth" "$(link_signed "$ts_key" "$(claims_of "$ts_id" "$ts_node" "$ts_anchor")")"
	opt_depth="" opt_roles="issuer"
	variant "$dir/issuer-without-depth" "$(link_signed "$ts_key" "$(claims_of "$ts_id" "$ts_node" "$ts_anchor")")"
	opt_roles="member"
	# FR-011: a head longer than its value needs (the identifier's key, 7, in two bytes); keys out of
	# order (the identifier after the subject).
	variant "$dir/long-head" "$(link_signed "$ts_key" "$(printf '%s' "$ts_claims" | sed 's/^\(..\)07/\11807/')")"
	ts_key_map="$(cb_map "$(cb_uint 1)" "$(cb_uint 1)" "$(cb_neg -1)" "$(cb_uint 6)" "$(cb_neg -2)" "$(cb_bytes "$ts_node")")"
	ts_unsorted="a3$(cb_uint 8)$(cb_map "$(cb_uint 1)" "$ts_key_map")$(cb_uint 7)$(cb_bytes "$ts_id")$(cb_text cy-issuer)$(cb_bytes "$ts_anchor")"
	variant "$dir/unsorted" "$(link_signed "$ts_key" "$ts_unsorted")"
	# Rule 4 and FR-001: the issuer its own subject; a subject of small order (the identity point).
	ts_root="$(cat "$dir/root.pub")"
	variant "$dir/issuer-itself" "$(link_signed "$dir/root.key.pem" "$(claims_of "$ts_id" "$ts_root" "$ts_root")")"
	ts_small="0100000000000000000000000000000000000000000000000000000000000000"
	variant "$dir/small-order" "$(link_signed "$ts_key" "$(claims_of "$ts_id" "$ts_small" "$ts_anchor")")"
	# Rules 4 and 8, and FR-010: signed by another key than the issuer it names (forged); the anchor's
	# signature kept on a link that names anchor2 (moved); the anchor's signature over the bare claims,
	# not the signature structure (meant for anything else). Each heads the chain above its issuer.
	ts_forged="$(link_signed "$dir/other-anchor.key.pem" "$ts_claims")"
	armour 2 "$ts_forged$(links_of "$dir/anchor.chain")" >"$dir/forged.chain"
	ts_anchor2="$(cat "$dir/anchor2.pub")"
	ts_moved="$(sed "s/$ts_anchor/$ts_anchor2/" "$dir/node-a.link")"
	armour 2 "$ts_moved$(links_of "$dir/anchor2.chain")" >"$dir/moved.chain"
	ts_else="$(link_of "$ts_key" "$ts_cygnus" a0 "$ts_claims" "$ts_claims")"
	armour 2 "$ts_else$(links_of "$dir/anchor.chain")" >"$dir/meant-for-else.chain"
	# FR-004: links that do not follow on — node-a's link above anchor2's.
	armour 2 "$(cat "$dir/node-a.link")$(links_of "$dir/anchor2.chain")" >"$dir/broken.chain"
	revocation_set "$dir"
}

[ "${1:-}" = "-q" ] && { deps; exit 0; }
[ $# -ge 1 ] || usage

command="$1"
shift

case "$command" in
root) [ $# -eq 1 ] || usage; make_root "$1" ;;
issue)
	[ $# -ge 2 ] || usage
	issued "$@"
	;;
sign)
	[ $# -ge 3 ] || usage
	sg_issuer="$1" sg_pub="$2" sg_out="$3"
	shift 3
	reset_options
	options "$@"
	make_signed "$sg_issuer" "$sg_pub" "$sg_out"
	;;
inspect) [ $# -eq 1 ] || usage; inspect "$1" ;;
revoke)
	[ $# -ge 5 ] || usage
	revocations "$@"
	;;
cert) [ $# -eq 2 ] || usage; make_cert "$1" "$2" ;;
testset) [ $# -eq 1 ] || usage; testset "$1" ;;
*) usage ;;
esac
