#!/bin/sh
#
# cygnus — the specifications are in the format the workflow depends on.
#
# Every specification under specs/ is held to the shape of the Spec Kit
# template and to the traceability rules of the constitution:
#
#   - the title, the **Domain** line and the mandatory sections;
#   - every functional requirement as `- **FR-NNN** `[state]` — text`, with
#     one of the three states, in order, never repeated, never sending its
#     reader to a document;
#   - the three trace lines under it — **Standard**, **Code**, **Test** — with
#     standards from specs/standards.md, paths that exist, a Rust test path
#     that really holds a test — a test function, or the main of a test
#     binary with no harness —, and "—" only on a [pending] requirement;
#   - every [field validation] requirement with its item in
#     checklists/field.md;
#   - every [pending] requirement with its row in specs/deviations.md, and
#     every row with its [pending] requirement and the crate it belongs to,
#     one the constitution names;
#   - no metadata of a document with a past (dates, status, input).
#
# Before it reads the real specifications it proves itself on the fixtures in
# tests/fixtures/spec/: the well-formed tree passes, and each broken copy of
# it fails saying what is wrong. tests/spec_format.rs runs the same fixtures.
#
#   sh tests/contracts/spec-format.sh
#
# One line per check; exits non-zero when any check fails.

set -eu

repo="$(cd "$(dirname "$0")/../.." && pwd)"
fixtures="$repo/tests/fixtures/spec"
failures=0

check() {
	if [ "$2" = ok ]; then
		printf '  ok  %s\n' "$1"
	else
		printf 'FAIL  %s — %s\n' "$1" "$2"
		failures=$((failures + 1))
	fi
}

# The identifiers a catalogue declares: the first, back-ticked cell of every
# table row.
catalogue_ids() {
	# shellcheck disable=SC2016 # the back-ticks are Markdown, matched literally
	sed -n 's/^| `\([^`]*\)` |.*/\1/p' "$1"
}

# Every way one specification departs from the format, one problem per line.
# No output is a well-formed specification.
#
#   validate_spec <root> <domain> <catalogue ids, space-separated>
validate_spec() {
	spec="$1/specs/$2/spec.md"
	field="$1/specs/$2/checklists/field.md"
	[ -f "$field" ] || field=""
	awk -v root="$1" -v domain="$2" -v catalogue="$3" -v fieldfile="$field" '
		function problem(text) { print text }
		function at(i) { return "line " i }

		# A path quoted for the shell: inside single quotes, a quote closes,
		# escapes itself and reopens.
		function quoted(text) { gsub(/\047/, "\047\\\047\047", text); return "\047" text "\047" }
		function exists(path) { return system("test -e " quoted(root "/" path)) == 0 }
		# A test function, or the main of a test binary with no harness: a
		# file directly under a tests/ folder, which Cargo builds as a test.
		function holds_test(path) {
			if (system("grep -qE " quoted("#\\[(tokio::)?test") " " quoted(root "/" path)) == 0) return 1
			return path ~ /(^|\/)tests\/[^\/]+\.rs$/ && system("grep -qE " quoted("^fn main\\(") " " quoted(root "/" path)) == 0
		}

		# The standards a line cites, into cited[1..n]: [ID] outside inline
		# code, and not a Markdown link nor a link label.
		function citations(line,    bare, n, id, next_char) {
			bare = line
			gsub(/`[^`]*`/, "", bare)
			n = 0
			while (match(bare, /\[[A-Z0-9][A-Z0-9.-]*\]/)) {
				id = substr(bare, RSTART + 1, RLENGTH - 2)
				next_char = substr(bare, RSTART + RLENGTH, 1)
				if (next_char != "(" && next_char != ":" && id != "X") cited[++n] = id
				bare = substr(bare, RSTART + RLENGTH)
			}
			return n
		}

		# The back-ticked paths of a trace line, into found[1..n].
		function paths(value,    n) {
			n = 0
			while (match(value, /`[^`]+`/)) {
				found[++n] = substr(value, RSTART + 1, RLENGTH - 2)
				value = substr(value, RSTART + RLENGTH)
			}
			return n
		}

		# The trace line at an offset under a requirement, or "" (reported).
		function trace(i, offset, label, id,    prefix, next_line, value) {
			prefix = "  - **" label "**: "
			next_line = L[i + offset]
			value = substr(next_line, length(prefix) + 1)
			if (substr(next_line, 1, length(prefix)) != prefix || value ~ /^[ \t]*$/) {
				problem(at(i) ": " id " has no **" label "** on line " offset " below it")
				return ""
			}
			sub(/[ \t]+$/, "", value)
			return value
		}

		function check_paths(i, id, kind, value,    n, k, path) {
			n = paths(value)
			if (n == 0) { problem(at(i) ": " id " — **" kind "** names no path"); return }
			for (k = 1; k <= n; k++) {
				path = found[k]
				if (path ~ /^docs\//) {
					problem(at(i) ": " id " — `" path "` is a document, and a document is not the " (kind == "Code" ? "code" : "test") " of a requirement")
				} else if (!exists(path)) {
					problem(at(i) ": " id " — the " (kind == "Code" ? "code" : "test") " path `" path "` does not exist")
				} else if (kind == "Test" && path ~ /\.rs$/ && !holds_test(path)) {
					problem(at(i) ": " id " — `" path "` holds no test")
				}
			}
		}

		{ raw[NR] = $0 }

		END {
			n_states = split("implemented|pending|field validation", state_list, "|")
			for (k = 1; k <= n_states; k++) state_ok[state_list[k]] = 1
			n_cat = split(catalogue, ids, " ")
			for (k = 1; k <= n_cat; k++) known[ids[k]] = 1
			heading[1] = "## Purpose and Scope"
			heading[2] = "## Normative References"
			heading[3] = "## User Scenarios & Testing"
			heading[4] = "## Requirements"
			heading[5] = "### Functional Requirements"
			heading[6] = "## Success Criteria"
			if (fieldfile != "") {
				while ((getline field_line < fieldfile) > 0) field_text = field_text "\n" field_line
				close(fieldfile)
			}

			# Fenced blocks and HTML comments blanked, line for line: an
			# example inside either is never read as a requirement, and every
			# line number reported is still the real one.
			fence = 0; comment = 0
			for (i = 1; i <= NR; i++) {
				line = raw[i]
				if (comment) {
					e = index(line, "-->")
					if (!e) { L[i] = ""; continue }
					line = substr(line, e + 3); comment = 0
				}
				if (line ~ /^[ \t]*```/) { fence = !fence; L[i] = ""; continue }
				if (fence) { L[i] = ""; continue }
				while ((s = index(line, "<!--")) > 0) {
					rest = substr(line, s + 4); e = index(rest, "-->")
					if (!e) { line = substr(line, 1, s - 1); comment = 1; break }
					line = substr(line, 1, s - 1) substr(rest, e + 3)
				}
				L[i] = line
			}

			if (domain !~ /^[0-9][0-9][0-9]-[a-z0-9]+(-[a-z0-9]+)*$/)
				problem("the directory \"" domain "\" is not of the form NNN-domain-name")

			title = ""
			for (i = 1; i <= NR && title == ""; i++) if (L[i] !~ /^[ \t]*$/) title = L[i]
			if (title !~ /^# Specification: [^][]+$/)
				problem("the first line is not `# Specification: <domain name>`")

			domain_line = 0
			for (i = 1; i <= NR; i++) if (L[i] == "**Domain**: `" domain "`") domain_line = 1
			if (!domain_line) problem("missing the line **Domain**: `" domain "` (the name of its directory)")

			for (h = 1; h <= 6; h++) {
				has = 0
				for (i = 1; i <= NR; i++)
					if (L[i] == heading[h] || index(L[i], heading[h] " ") == 1) has = 1
				if (!has) problem("missing section \"" heading[h] "\"")
			}

			last = 0; requirements = 0; criteria = 0
			for (i = 1; i <= NR; i++) {
				line = L[i]
				if (line ~ /^\*\*(Created|Status|Feature Branch|Input|Date|Updated)\*\*/)
					problem(at(i) ": metadata of a document with a past — the living specification has no date, status nor input")
				if (index(line, "ACTION REQUIRED") || index(line, "[DOMAIN NAME]"))
					problem(at(i) ": a leftover of the template")
				n = citations(line)
				for (k = 1; k <= n; k++)
					if (!(cited[k] in known)) problem(at(i) ": the standard [" cited[k] "] is not in specs/standards.md")
				if (index(line, "not verified") && !index(line, "(clause not verified)"))
					problem(at(i) ": the mark of a clause not checked is exactly \"(clause not verified)\"")

				if (index(line, "- **SC-") == 1) {
					criteria++
					if (line !~ /^- \*\*SC-[0-9][0-9][0-9]\*\*: [^ ]/)
						problem(at(i) ": a success criterion outside the format `- **SC-NNN**: text`")
				}

				if (index(line, "- **FR-") != 1) continue
				requirements++
				if (line !~ /^- \*\*FR-[0-9][0-9][0-9]\*\* `\[[^]]+\]` — [^ ]/) {
					problem(at(i) ": a requirement outside the format `- **FR-NNN** `[state]` — text`")
					continue
				}
				id = substr(line, 5, 6)
				number = substr(id, 4) + 0
				state = line
				sub(/^[^`]*`\[/, "", state)
				sub(/\]`.*$/, "", state)
				text = line
				sub(/^[^`]*`[^`]*` — /, "", text)

				if (!(state in state_ok))
					problem(at(i) ": " id " has the state [" state "], which is not one of [implemented], [pending], [field validation]")
				if (id in seen) problem(at(i) ": " id " appears twice")
				seen[id] = 1
				if (number <= last) problem(at(i) ": " id " is out of order")
				if (number > last) last = number

				# What is required is written here, in full.
				if (text ~ /(^|[^A-Za-z0-9_\/])docs\//)
					problem(at(i) ": " id " sends the reader to a document — what is required is written in the specification, in full; docs/ is complementary")

				pending = (state == "pending")

				standard = trace(i, 1, "Standard", id)
				if (standard != "" && standard != "—" && citations(standard) == 0)
					problem(at(i) ": " id " — **Standard** cites no identifier of the catalogue, nor is it \"—\"")

				code = trace(i, 2, "Code", id)
				if (code == "—") {
					if (!pending) problem(at(i) ": " id " — **Code** is \"—\" only on a [pending] requirement")
				} else if (code != "") check_paths(i, id, "Code", code)

				test_line = trace(i, 3, "Test", id)
				if (test_line == "—") {
					if (!pending) problem(at(i) ": " id " — **Test** is \"—\" only on a [pending] requirement")
				} else if (test_line != "" && test_line != "no test") check_paths(i, id, "Test", test_line)

				if (state == "field validation") {
					listed = 0
					rest = field_text
					while (match(rest, /FR-[0-9][0-9][0-9]/)) {
						if (substr(rest, RSTART, RLENGTH) == id) listed = 1
						rest = substr(rest, RSTART + RLENGTH)
					}
					if (!listed) problem(at(i) ": " id " is [field validation] and has no item in checklists/field.md")
				}
			}
			if (requirements == 0) problem("no functional requirement (FR-NNN)")
			if (criteria == 0) problem("no success criterion (SC-NNN)")
		}
	' "$spec"
}

# The [pending] requirements of one specification, as "<domain> FR-NNN".
pending_of() {
	awk -v domain="$2" '
		/^[ \t]*```/ { fence = !fence; next }
		fence { next }
		/^- \*\*FR-[0-9][0-9][0-9]\*\* `\[pending\]`/ { print domain " " substr($0, 5, 6) }
	' "$1"
}

# Every way the deviation list and the [pending] requirements disagree. The
# two are one fact written twice, so each must have the other.
#
#   cross_check <root> <file of "<domain> FR-NNN" lines>
cross_check() {
	awk -v root="$1" -v pending_file="$2" '
		function quoted(text) { gsub(/\047/, "\047\\\047\047", text); return "\047" text "\047" }
		function exists(path) { return system("test -e " quoted(root "/" path)) == 0 }
		BEGIN {
			while ((getline row < pending_file) > 0) { pending[row] = 1; split(row, part, " "); domains[part[1]] = 1 }
			close(pending_file)
			# The crates a row may name: those the constitution names.
			constitution = root "/.specify/memory/constitution.md"
			while ((getline line < constitution) > 0) named = named line "\n"
			close(constitution)
		}
		/^[ \t]*```/ { fence = !fence; next }
		fence { next }
		index($0, "| `") == 1 {
			n = split($0, cell, "|")
			for (k = 2; k < n; k++) { c = cell[k]; sub(/^[ \t]+/, "", c); sub(/[ \t]+$/, "", c); cells[k - 1] = c }
			count = n - 2
			name = cells[1]; gsub(/`/, "", name)
			key = name " " cells[2]
			where = "specs/deviations.md line " FNR
			if (key in listed) print where ": " key " is listed twice"
			listed[key] = 1
			if (system("test -d " quoted(root "/specs/" name)) != 0)
				print where ": there is no specification specs/" name
			else if (!(key in pending))
				print where ": " key " is not a [pending] requirement — the row leaves when the requirement stops deviating"
			if (count != 6 || cells[3] == "" || cells[4] == "" || cells[5] == "" || cells[6] == "")
				print where ": " key " must name its crate, say what the specification requires, what the code does today and why it is open"
			else if (cells[3] !~ /^`[a-z0-9-]+`$/ || !index(named, cells[3]))
				print where ": " key " — " cells[3] " is not a crate the constitution names"
			today = cells[5]
			while (match(today, /`[^`]+`/)) {
				path = substr(today, RSTART + 1, RLENGTH - 2)
				if (path ~ /\// && !exists(path)) print where ": " key " — the path `" path "` does not exist"
				today = substr(today, RSTART + RLENGTH)
			}
		}
		END {
			for (row in pending) if (!(row in listed)) {
				split(row, part, " ")
				print "specs/" part[1] ": " part[2] " is [pending] and has no row in specs/deviations.md"
			}
		}
	' "$1/specs/deviations.md"
}

# Every problem of a whole tree — catalogue, specifications, deviation list —
# one per line. No output is a well-formed tree.
validate_tree() {
	root="$1"
	ids="$(catalogue_ids "$root/specs/standards.md" | tr '\n' ' ')"
	pending="$(mktemp)"
	for dir in "$root"/specs/[0-9][0-9][0-9]-*/; do
		[ -d "$dir" ] || continue
		domain="$(basename "$dir")"
		if [ ! -f "$dir/spec.md" ]; then
			printf 'specs/%s: has no spec.md\n' "$domain"
			continue
		fi
		validate_spec "$root" "$domain" "$ids" | sed "s|^|specs/$domain/spec.md: |"
		pending_of "$dir/spec.md" "$domain" >>"$pending"
	done
	if [ -f "$root/specs/deviations.md" ]; then
		cross_check "$root" "$pending"
	else
		printf 'missing specs/deviations.md\n'
	fi
	rm -f "$pending"
}

# ── The validator, proven on the fixtures ───────────────────────────────────

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT INT TERM

for case_dir in "$fixtures"/*/; do
	name="$(basename "$case_dir")"
	[ "$name" = good ] && continue
	rm -rf "$work/tree"
	mkdir -p "$work/tree"
	cp -R "$fixtures/good/." "$work/tree/"
	cp -R "$case_dir." "$work/tree/"
	expect="$(sed -n 1p "$work/tree/expect")"
	output="$(validate_tree "$work/tree")"
	if [ "$expect" = ok ]; then
		if [ -z "$output" ]; then check "fixture $name passes" ok; else check "fixture $name passes" "$output"; fi
	else
		case "$output" in
		*"$expect"*) check "fixture $name is refused: $expect" ok ;;
		*) check "fixture $name is refused: $expect" "${output:-no problem reported}" ;;
		esac
	fi
done

rm -rf "$work/tree"
mkdir -p "$work/tree"
cp -R "$fixtures/good/." "$work/tree/"
output="$(validate_tree "$work/tree")"
if [ -z "$output" ]; then check "the well-formed tree passes with no finding" ok; else check "the well-formed tree passes with no finding" "$output"; fi

# ── This repository ─────────────────────────────────────────────────────────

ids="$(catalogue_ids "$repo/specs/standards.md")"
count="$(printf '%s\n' "$ids" | grep -c . || true)"
if [ "$count" -gt 0 ]; then check "the standards catalogue declares identifiers ($count)" ok; else check "the standards catalogue declares identifiers" "none"; fi
repeated="$(printf '%s\n' "$ids" | sort | uniq -d | tr '\n' ' ')"
if [ -z "$repeated" ]; then check "no identifier of the catalogue repeats" ok; else check "no identifier of the catalogue repeats" "$repeated"; fi
malformed="$(printf '%s\n' "$ids" | grep -v '^[A-Z0-9][A-Z0-9.-]*$' | tr '\n' ' ' || true)"
if [ -z "$malformed" ]; then check "every identifier of the catalogue can be cited as [ID]" ok; else check "every identifier of the catalogue can be cited as [ID]" "$malformed"; fi

constitution="$repo/.specify/memory/constitution.md"
# shellcheck disable=SC2016 # the back-ticks are Markdown, matched literally
unknown="$(sed 's/`[^`]*`//g; s/$/ /' "$constitution" | grep -o '\[[A-Z0-9][A-Z0-9.-]*\][^(:]' | sed 's/^\[\([^]]*\)\].*/\1/' | sort -u | while read -r id; do
	printf '%s\n' "$ids" | grep -qxF "$id" || printf '%s ' "$id"
done)"
if [ -z "$unknown" ]; then check "the constitution cites only standards of the catalogue" ok; else check "the constitution cites only standards of the catalogue" "$unknown"; fi

template="$repo/.specify/templates/overrides/spec-template.md"
missing=""
for heading in "## Purpose and Scope" "## Normative References" "## User Scenarios & Testing" "## Requirements" "### Functional Requirements" "## Success Criteria"; do
	grep -q "^$heading" "$template" || missing="$missing \"$heading\""
done
if [ -z "$missing" ]; then check "the specification template has the sections this contract requires" ok; else check "the specification template has the sections this contract requires" "$missing"; fi

numbers="$(for dir in "$repo"/specs/[0-9][0-9][0-9]-*/; do [ -d "$dir" ] && basename "$dir" | cut -c1-3; done | sort | uniq -d | tr '\n' ' ')"
if [ -z "$numbers" ]; then check "no domain number repeats" ok; else check "no domain number repeats" "$numbers"; fi

for dir in "$repo"/specs/[0-9][0-9][0-9]-*/; do
	[ -d "$dir" ] || continue
	domain="$(basename "$dir")"
	problems="$(validate_spec "$repo" "$domain" "$(printf '%s\n' "$ids" | tr '\n' ' ')" 2>&1 || true)"
	if [ -z "$problems" ]; then check "specs/$domain/spec.md is in the format" ok; else check "specs/$domain/spec.md is in the format" "$problems"; fi
	if [ -f "$dir/checklists/requirements.md" ]; then check "specs/$domain has checklists/requirements.md" ok; else check "specs/$domain has checklists/requirements.md" "missing"; fi
done

all="$(validate_tree "$repo" | grep '^specs/deviations.md\|is \[pending\] and has no row\|^missing specs/deviations.md' || true)"
if [ -z "$all" ]; then check "the deviation list and the [pending] requirements move together" ok; else check "the deviation list and the [pending] requirements move together" "$all"; fi

if [ "$failures" -eq 0 ]; then
	printf '\nall checks passed\n'
else
	printf '\n%s check(s) FAILED\n' "$failures"
	exit 1
fi
