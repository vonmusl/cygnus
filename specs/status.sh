#!/bin/sh
#
# cygnus — what the specification still asks for.
#
# Every functional requirement under specs/ carries a state: `[implemented]`,
# `[pending]` or `[field validation]`. This reads them all and prints, per
# domain, the count of each and every requirement that is not implemented yet,
# followed by how many field checks (checklists/field.md) are still open.
#
# A `[pending]` requirement is a SPECIFICATION DEVIATION: the code does not do
# what the specification says. Each one is also written out, with its crate and
# what the code does today, in specs/deviations.md — and a crate's rows have to
# be gone before any new feature of that crate starts (constitution,
# "Specification deviations come first").
#
# It is a view, computed on every run and stored nowhere — the specification is
# the only place a state is written. That is why there is no backlog file to
# keep in step with it.
#
#   mise run spec-status              every open requirement, by domain
#   mise run spec-status -- --summary the counts alone
#
# It always exits zero: an open requirement is not a failure. Whether the
# specification is WELL-FORMED is tests/contracts/spec-format.sh's question.

set -eu

repo="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo"

summary=0
case "${1:-}" in
"") ;;
--summary) summary=1 ;;
*)
	printf 'usage: %s [--summary]\n' "$0" >&2
	exit 2
	;;
esac

# The specifications, then the field checklists. A glob that matches nothing
# stays literal, so each name is tested before it is passed on.
set --
for file in specs/*/spec.md specs/*/checklists/field.md; do
	if [ -f "$file" ]; then set -- "$@" "$file"; fi
done

if [ "$#" -eq 0 ]; then
	printf 'no specification under specs/\n'
	exit 0
fi

awk -v summary="$summary" '
	FNR == 1 {
		split(FILENAME, parts, "/")
		domain = parts[2]
		if (!(domain in seen)) {
			seen[domain] = 1
			order[++domains] = domain
		}
		field = (FILENAME ~ /field\.md$/)
		fence = 0
		comment = 0
	}

	# An example inside a fenced block or an HTML comment is not a requirement.
	# A line that opens or closes either carries no requirement of its own.
	/^[[:space:]]*```/ { fence = !fence; next }
	fence { next }
	comment { if (index($0, "-->")) comment = 0; next }
	/<!--/ { if (!index($0, "-->")) comment = 1; next }

	# - **FR-012** `[pending]` — The system MUST ...
	!field && /^- \*\*FR-[0-9]+\*\* `\[[^]]+\]`/ {
		id = $2
		gsub(/\*/, "", id)

		state = $0
		sub(/^[^`]*`\[/, "", state)
		sub(/\]`.*$/, "", state)

		text = $0
		sub(/^[^`]*`[^`]*`/, "", text)
		sub(/^ (— )?/, "", text)

		total[domain]++
		count[domain, state]++
		if (state != "implemented")
			open[domain] = open[domain] sprintf("    %s  [%s]  %s\n", id, state, text)
	}

	field && /^- \[ \]/ { unchecked[domain]++ }

	END {
		for (i = 1; i <= domains; i++) {
			domain = order[i]
			done = count[domain, "implemented"] + 0
			pending = count[domain, "pending"] + 0
			infield = count[domain, "field validation"] + 0
			checks = unchecked[domain] + 0

			printf "%s — %d requirement(s): %d implemented · %d pending · %d field validation", \
				domain, total[domain] + 0, done, pending, infield
			if (checks > 0) printf " · %d open field check(s)", checks
			printf "\n"
			if (!summary && open[domain] != "") printf "%s", open[domain]

			all += total[domain]
			all_done += done
			all_pending += pending
			all_field += infield
			all_checks += checks
		}
		printf "\nTOTAL — %d requirement(s): %d implemented · %d pending · %d field validation · %d open field check(s)\n", \
			all, all_done, all_pending, all_field, all_checks

	}
' "$@"

# Every [pending] requirement is a specification deviation, and each has its
# row in specs/deviations.md, naming its crate (tests/contracts/spec-format.sh
# holds the two together). A crate's rows are gone before a new feature of
# that crate starts; another crate's rows do not hold it back.
if [ -f specs/deviations.md ]; then
	awk '
		/^[ \t]*```/ { fence = !fence; next }
		fence { next }
		index($0, "| `") == 1 {
			n = split($0, cell, "|")
			crate = cell[4]
			gsub(/[` \t]/, "", crate)
			if (!(crate in rows)) order[++crates] = crate
			rows[crate]++
			all++
		}
		END {
			if (all == 0) { printf "\nNo open specification deviation.\n"; exit }
			printf "\n%d open specification deviation(s) — specs/deviations.md:\n", all
			for (k = 1; k <= crates; k++) printf "  %-14s %d\n", order[k], rows[order[k]]
			printf "A crate with rows closes them before any new feature of its own; a crate not listed has none.\n"
		}
	' specs/deviations.md
fi
