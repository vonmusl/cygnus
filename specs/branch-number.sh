#!/bin/sh
#
# cygnus — the next branch number, counted across EVERY branch type.
#
# Branches are <type>/NNN-slug (feature/, fix/, docs/, refactor/, ...) and NNN
# is ONE sequence for the whole repository. The Spec Kit git extension numbers
# a branch by looking only at the branches that share its prefix
# (`branch_prefix: feature` in .specify/extensions/git/git-config.yml), so a
# fix/ or docs/ branch is invisible to it and the next feature would take the
# same number. This prints the number that no branch of any type, and no
# directory under specs/, has used yet.
#
#   sh specs/branch-number.sh                                   → 002
#   GIT_BRANCH_NAME="fix/$(sh specs/branch-number.sh)-<slug>"   the exact name
#
# It reads the refs this clone already has, local and remote-tracking, and does
# not fetch: run `git fetch --all --prune` first when somebody else may have
# pushed a branch since.

set -eu

repo="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo"

{
	git for-each-ref --format='%(refname:short)' refs/heads refs/remotes
	for dir in specs/*/; do
		if [ -d "$dir" ]; then basename "$dir"; fi
	done
} | awk '
	{
		# Only the last path segment carries the number: feature/019-x, and
		# origin/feature/019-x, both end in 019-x.
		count = split($0, parts, "/")
		name = parts[count]
		if (name ~ /^[0-9][0-9][0-9]+-/) {
			sub(/-.*$/, "", name)
			if (name + 0 > highest) highest = name + 0
		}
	}
	END { printf "%03d\n", highest + 1 }'
