#!/bin/sh
#
# cygnus — every test: the structural contracts, then the native suites.
#
#   sh tests/run.sh              everything
#   sh tests/run.sh contracts    the contracts alone (no podman needed)
#
# A contract is a POSIX sh script under tests/contracts/ that prints one line
# per check and exits non-zero when one fails. The native suites run in the
# test container (tests/native.sh), once the workspace has a Cargo.toml. Every
# suite runs even when one before it failed; the exit status says whether any
# did.

set -eu

repo="$(cd "$(dirname "$0")/.." && pwd)"
failed=""

for contract in "$repo"/tests/contracts/*.sh; do
	name="$(basename "$contract" .sh)"
	printf '\n== contract: %s\n' "$name"
	sh "$contract" || failed="$failed $name"
done

if [ "${1:-}" != contracts ]; then
	if [ -f "$repo/Cargo.toml" ]; then
		printf '\n== native suites\n'
		sh "$repo/tests/native.sh" test || failed="$failed native"
	else
		printf '\n== native suites: skipped, the workspace has no Cargo.toml yet\n'
	fi
fi

if [ -n "$failed" ]; then
	printf '\nFAILED:%s\n' "$failed"
	exit 1
fi
printf '\nall suites passed\n'
