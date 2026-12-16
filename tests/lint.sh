#!/bin/sh
#
# cygnus — ShellCheck over every shell script of the repository, at every
# severity, in a container on a pinned image. A `disable=` carries its reason
# on the same line.
#
#   sh tests/lint.sh

set -eu

repo="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo"

# Every script in the tree, the fixtures included, and nothing Cargo built.
scripts="$(find . -name '*.sh' -not -path './target/*' -not -path './.build/*' -not -path './.specify/*' | sort)"

# shellcheck disable=SC2086 # one argument per script path; the paths have no spaces
podman run --rm --network none \
	--volume "$repo:/mnt:ro" --workdir /mnt \
	docker.io/koalaman/shellcheck:v0.11.0 --severity=style $scripts

printf 'lint: %s script(s) clean\n' "$(printf '%s\n' "$scripts" | grep -c .)"
