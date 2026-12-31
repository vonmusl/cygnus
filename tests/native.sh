#!/bin/sh
#
# cygnus — the native suites of the workspace, inside the test container.
#
#   sh tests/native.sh            cargo test, every crate of the workspace, every feature on;
#                                 then the timed tests, which that run leaves out, one at a
#                                 time with nothing beside them, with their output; then the
#                                 hook's test (crates/cygnus-rustcrypto/tests/generator.rs),
#                                 built with getrandom's custom backend in a target of its own
#   sh tests/native.sh test <f>   the tests whose path holds <f>, timed ones included, one at a
#                                 time, with their output, killed after five minutes
#   sh tests/native.sh check      cargo check, every target with every feature on, and every
#                                 library with none — the quick compile loop
#   sh tests/native.sh clippy     cargo clippy, the same targets and features, warnings as
#                                 errors
#
# The suites run in the build image (image/Containerfile: the pinned Rust and
# the packages the workspace builds with), built on first use and tagged with
# the digest of that file, so a change to it builds a new one. The image holds
# no dependency and no build output (constitution, one build image): cargo's
# downloads and the build output live in .build of the repository, ignored by
# git, mounted into every run, so nothing is downloaded or compiled twice. The
# dependencies are fetched there once, with the network; the suites then run
# with no network at all. Before them, scripts/chain.sh makes a fresh set of throwaway keys and
# chains — good ones and one broken variant per refusal — into the build output's chains/ folder, and
# the tests read it through CYGNUS_TEST_CHAINS: chains are made outside cygnus, by the same openssl
# tooling an operator uses. On x86_64 the suites build with AVX2 on, so that
# sntrup761 runs its vector code here as it does in a shipped build; the host
# must have AVX2.
#
# Folders under .build, kept between runs:
#   test/cargo    cargo's downloads (CARGO_HOME)
#   test/target   the build output, and chains/: the throwaway keys and chains of the last run;
#                 hook/: the build output of the hook's test, whose flag changes every crate's
#                 build (spec 004, FR-046)

set -eu

repo="$(cd "$(dirname "$0")/.." && pwd)"
cargo="$repo/.build/test/cargo"
target="$repo/.build/test/target"

if [ ! -f "$repo/Cargo.toml" ]; then
	printf 'native: the workspace has no Cargo.toml yet\n' >&2
	exit 2
fi

mode="${1:-test}"
filter="${2:-}"
case "$filter" in
*[!a-z0-9_:]*)
	printf 'native: a test filter is a test path: letters, digits, _ and ::\n' >&2
	exit 2
	;;
esac

case "$mode" in
test)
	if [ -n "$filter" ]; then
		command="timeout -s KILL 300 cargo test --offline --workspace --all-features $filter -- --nocapture --test-threads=1 --include-ignored"
	else
		# A timed test measures a time a criterion bounds; beside a hundred others on a small
		# host it measures their load instead, so it is marked ignored and run alone after them.
		# The hook's test sets getrandom's custom backend, a flag that changes every crate's build:
		# it is built in a target of its own, once, and reused after, with no debug information, which
		# is most of a test's size and which no one reads there.
		command="cargo test --offline --workspace --all-features && cargo test --offline --workspace --all-features -- --ignored --nocapture --test-threads=1 && RUSTFLAGS='--cfg getrandom_backend=\"custom\"' CARGO_TARGET_DIR=/target/hook CARGO_PROFILE_DEV_DEBUG=false cargo test --offline -p cygnus-rustcrypto --all-features --test generator -- --nocapture"
	fi
	;;
check) command="cargo check --offline --workspace --all-targets --all-features && cargo check --offline --workspace --lib --no-default-features" ;;
clippy) command="cargo clippy --offline --workspace --all-targets --all-features -- -D warnings && cargo clippy --offline --workspace --lib --no-default-features -- -D warnings" ;;
*)
	printf 'usage: %s [test [filter]|check|clippy]\n' "$0" >&2
	exit 2
	;;
esac

digest="$(sha256sum "$repo/image/Containerfile" | cut -c1-12)"
image="localhost/cygnus-build:$digest"
if ! podman image exists "$image"; then
	printf 'native: building %s\n' "$image"
	podman build --quiet --tag "$image" --file "$repo/image/Containerfile" "$repo/image" >/dev/null
fi

mkdir -p "$cargo" "$target"

# The one step that needs the network: the dependencies, into their folder.
podman run --rm \
	--volume "$repo:/work" --workdir /work \
	--volume "$cargo:/cargo" \
	"$image" cargo fetch --quiet

# The suites, with no route out and a hard ceiling on their time: a hung test
# is killed with its container. NET_ADMIN reaches only the container's own
# namespace, which has the loopback interface alone: the silence test
# (crates/cygnus-core/tests/silence.rs) gives it a route over loopback, so that
# a packet to any host is counted as sent. /proc/sys is unmasked so that the
# simulated networks (crates/cygnus-core/tests/simulated.rs), each router and
# device a namespace inside a user namespace of their own, may set their own
# forwarding and NAT timeouts; the container's own settings stay read-only to it.
podman run --rm --network none --cap-add NET_ADMIN --security-opt unmask=/proc/sys --timeout 1800 \
	--volume "$repo:/work" --workdir /work \
	--volume "$cargo:/cargo" \
	--volume "$target:/target" --env CARGO_TARGET_DIR=/target \
	--env CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+avx2" \
	"$image" sh -c 'rm -rf /target/chains && sh scripts/chain.sh testset /target/chains >/dev/null && CYGNUS_TEST_CHAINS=/target/chains && export CYGNUS_TEST_CHAINS && '"$command"
