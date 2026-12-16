#!/bin/sh
#
# cygnus — every image the repository pulls names its registry and a version.
#
# A tag like `alpine:latest` or `:stable` is whatever the registry calls newest
# on the day of the build: the same checkout builds on different code next
# month, and nobody decided it. A short name (`alpine:3.22`) leaves the
# registry to the host's configuration. So every image pulled from a registry is
# fully qualified — a registry host, a path, and a tag that starts with a
# version number, or a sha256 digest — and every image the repository builds is
# named `localhost/…`, so it is never looked for in a registry.
#
# Read: every FROM of a Containerfile (a stage built earlier in the same file is
# allowed by name); the image of every `podman run`, `podman create` and
# `podman pull`, and the tag of every `podman build`, in the shell scripts and
# mise.toml. An image given through a variable is judged by the value the same
# script assigns it. An option the contract does not know to take a value is
# read as taking none, so its value is judged as the image and refused: add the
# option to the list below.
#
# Before it reads the repository it proves itself on tests/fixtures/image-pins/:
# good/ passes, and bad/ is refused on exactly the lines bad.expect lists.
#
#   sh tests/contracts/image-pins.sh
#
# One line per check; exits non-zero when any check fails.

set -eu

repo="$(cd "$(dirname "$0")/../.." && pwd)"
fixtures="$repo/tests/fixtures/image-pins"
failures=0

# The options of `podman run` and `podman create` that take a value as the next
# word, and those of `podman pull`.
run_values="
	-v --volume -e --env --env-file -w --workdir --network --net --name
	--timeout --entrypoint -u --user --mount --tmpfs --security-opt --cap-add
	--cap-drop -p --publish --platform --pull --label -l --hostname -h
	--userns --memory -m --cpus --device --add-host --dns --ulimit --pod
	--ipc --pid --uts --group-add --secret --annotation --arch --os --variant
	--stop-timeout --log-driver --log-opt"
pull_values="--platform --arch --os --variant --creds --authfile --retry --retry-delay"

check() {
	if [ "$2" = ok ]; then
		printf '  ok  %s\n' "$1"
	else
		printf 'FAIL  %s — %s\n' "$1" "$2"
		failures=$((failures + 1))
	fi
}

# The rule, shared by both readers: whether a reference is pulled and pinned,
# or built here.
rule='
	function listed(name, list) { return index(" " list " ", " " name " ") > 0 }
	function built(ref) { return ref ~ /^localhost\/[a-z0-9][a-z0-9._\/-]*(:[^[:space:]]+)?$/ }
	function pinned(ref,    at, digest, slash, rest, colon, tag) {
		if (built(ref)) return 1
		if (ref !~ /^[a-z0-9-]+(\.[a-z0-9-]+)+(:[0-9]+)?\/[a-z0-9]/) return 0
		at = index(ref, "@")
		if (at) {
			digest = substr(ref, at + 1)
			return digest ~ /^sha256:[0-9a-f]+$/ && length(digest) == 71
		}
		slash = ref
		while (index(slash, "/")) slash = substr(slash, index(slash, "/") + 1)
		colon = index(slash, ":")
		if (!colon) return 0
		tag = substr(slash, colon + 1)
		return tag ~ /^v?[0-9]+(\.[0-9]+)*([.-][A-Za-z0-9.]+)*$/
	}
'

# Every FROM of the Containerfile $1/$2 that names no pinned or built image, as $2:<line>.
from_offences() {
	awk -v file="$2" "$rule"'
		/^[[:space:]]*#/ { next }
		toupper($1) == "FROM" {
			i = 2
			while (i <= NF && $i ~ /^--/) i++
			image = $i
			if (!(image in stage) && !pinned(image)) print file ":" NR
			if (toupper($(i + 1)) == "AS") stage[$(i + 2)] = 1
		}
	' "$1/$2"
}

# Every podman command of the script $1/$2 whose image is not pinned (run,
# create, pull) or not built here (build), as $2:<line of the command>.
script_offences() {
	awk -v file="$2" -v run_values="$run_values" -v pull_values="$pull_values" "$rule"'
		BEGIN { gsub(/[[:space:]]+/, " ", run_values); gsub(/[[:space:]]+/, " ", pull_values) }
		function report() { print file ":" start }
		# The value of a variable reference, or the word itself.
		function resolved(word,    name) {
			if (word !~ /^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$/) return word
			name = word
			gsub(/[${}]/, "", name)
			return (name in value) ? value[name] : word
		}
		# The image after the options of a run, create or pull at word i.
		function image(i, values) {
			while (i <= count) {
				if (words[i] !~ /^-/) return words[i]
				if (index(words[i], "=") || !listed(words[i], values)) i++
				else i += 2
			}
			return ""
		}
		# Splits text into words as the shell does: blanks outside quotes
		# separate them, quotes are removed, a word starting with # ends the line.
		function split_words(text,    i, c, quote, word, started) {
			count = split("", words)
			for (i = 1; i <= length(text) + 1; i++) {
				c = (i <= length(text)) ? substr(text, i, 1) : " "
				if (quote != "") {
					if (c == quote) quote = ""
					else word = word c
				} else if (c == "\"" || c == "\047") {
					quote = c
					started = 1
				} else if (c ~ /[[:space:]]/) {
					if (started) words[++count] = word
					word = ""
					started = 0
				} else if (c == "#" && !started) {
					return
				} else {
					word = word c
					started = 1
				}
			}
		}
		function judge(text,    p, i, sub_) {
			split_words(text)
			for (p = 1; p < count && words[p] != "podman"; p++) ;
			if (words[p] != "podman") return
			sub_ = words[p + 1]
			if (sub_ == "run" || sub_ == "create") { if (!pinned(resolved(image(p + 2, run_values)))) report() }
			else if (sub_ == "pull") { if (!pinned(resolved(image(p + 2, pull_values)))) report() }
			else if (sub_ == "build") {
				for (i = p + 2; i <= count; i++) {
					if (words[i] == "--tag" || words[i] == "-t") { if (!built(resolved(words[i + 1]))) report() }
					else if (words[i] ~ /^--tag=/) { if (!built(resolved(substr(words[i], 7)))) report() }
				}
			}
		}
		{
			line = $0
			if (!pending) {
				if (line ~ /^[[:space:]]*#/) next
				if (match(line, /^[[:space:]]*[A-Za-z_][A-Za-z0-9_]*=/)) {
					name = substr(line, RSTART, RLENGTH - 1)
					sub(/^[[:space:]]*/, "", name)
					v = substr(line, RSTART + RLENGTH)
					if (v ~ /^"/) { v = substr(v, 2); sub(/".*/, "", v) }
					else if (v ~ /^\047/) { v = substr(v, 2); sub(/\047.*/, "", v) }
					else sub(/[[:space:]].*/, "", v)
					value[name] = v
				}
				start = NR
				statement = ""
			}
			pending = line ~ /\\[[:space:]]*$/
			sub(/\\[[:space:]]*$/, "", line)
			statement = statement " " line
			if (!pending) judge(statement)
		}
	' "$1/$2"
}

# Every offence under the tree $1: its Containerfiles, scripts and mise.toml,
# leaving out what Cargo built and the fixtures.
offences() {
	(cd "$1" && find . \( -name Containerfile -o -name '*.Containerfile' -o -name Dockerfile \) \
		-not -path './target/*' -not -path './.build/*' -not -path './tests/fixtures/*' | sort) | while read -r file; do
		from_offences "$1" "${file#./}"
	done
	(cd "$1" && find . \( -name '*.sh' -o -name mise.toml \) \
		-not -path './target/*' -not -path './.build/*' -not -path './tests/fixtures/*' | sort) | while read -r file; do
		script_offences "$1" "${file#./}"
	done
}

# First the check itself.
found="$(offences "$fixtures/good" | tr '\n' ' ')"
if [ -z "$found" ]; then check "the fixture good/ passes" ok; else check "the fixture good/ passes" "refused on: $found"; fi

found="$(offences "$fixtures/bad" | tr '\n' ' ')"
expected="$(tr '\n' ' ' <"$fixtures/bad.expect")"
if [ "$found" = "$expected" ]; then
	check "the fixture bad/ is refused on the lines bad.expect lists" ok
else
	check "the fixture bad/ is refused on the lines bad.expect lists" "refused on: $found; expected: $expected"
fi

# Then the repository.
found="$(offences "$repo" | tr '\n' ' ')"
if [ -z "$found" ]; then
	check "every image cygnus pulls names its registry and a version, and every image it builds is localhost/" ok
else
	check "every image cygnus pulls names its registry and a version, and every image it builds is localhost/" "refused on: $found"
fi

[ "$failures" -eq 0 ] || exit 1
printf 'all checks passed\n'
