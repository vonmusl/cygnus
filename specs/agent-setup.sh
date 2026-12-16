#!/bin/sh
#
# cygnus — set this checkout up for ONE coding agent: Spec Kit, generated.
#
# Development here is agent-agnostic, and git tracks nothing that Spec Kit
# generates. Spec Kit renders its whole scaffold for the agent in use — the
# commands in the agent's folder, and also the scripts and templates under
# .specify/, which name the commands the way that agent invokes them — and it
# records that agent inside .specify/. So all of it is per-machine, and this
# script creates it.
#
# What git tracks of Spec Kit is only what this project wrote, in the places
# Spec Kit itself preserves when it regenerates:
#
#   .specify/memory/constitution.md           the constitution
#   .specify/templates/overrides/             the project's templates
#   .specify/extensions/git/git-config.yml    how branches and commits are made
#
#   mise run agent-setup -- claude     Claude Code
#   mise run agent-setup -- codex      Codex CLI
#   mise run agent-setup -- --list     every agent Spec Kit knows, by key
#
# Run it once in a fresh checkout, again to switch agents, and again after the
# pinned version below changes. It is safe to repeat and changes no tracked
# file. The agent set up last is the active one: the scripts under .specify/
# speak its dialect.
#
# Spec Kit itself is not installed. Its CLI runs one-off, at the version pinned
# here, fetched by `uv` — which `mise` provides. It needs the network.

set -eu

# The one place Spec Kit and the tool that fetches it are pinned. Changing
# them is an upgrade: review what the new templates and commands do before
# committing the change. Spec Kit is fetched by the commit its release tag
# names, never by the tag, which its owner can move; the extensions this
# workflow adds come inside that commit. uv is pinned to an exact version,
# and the packages Spec Kit needs are taken as they stood on PYPI_CUTOFF, a
# date on which this setup resolved: a package published after it is not
# fetched.
SPECKIT_VERSION="1.0.13"
SPECKIT_COMMIT="f1a548a39dba4e5e8600de1d2e0d3ff0c468d2a9"
UV_VERSION="0.12.21"
PYPI_CUTOFF="2026-10-02T00:00:00Z"

# The extensions this repository's workflow uses: branch and commit handling,
# the bug path, and the assessment of an idea (AGENTS.md, "The paths").
SPECKIT_EXTENSIONS="git bug assess"

repo="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo"

usage() {
	printf 'usage: mise run agent-setup -- <agent-key>\n' >&2
	printf '       mise run agent-setup -- --list    the keys Spec Kit knows\n' >&2
	exit 2
}

[ $# -eq 1 ] || usage

# The pinned CLI, one-off. Nothing of it stays in the repository.
specify() {
	mise x "uv@${UV_VERSION}" -- uvx --quiet \
		--exclude-newer "$PYPI_CUTOFF" \
		--from "git+https://github.com/github/spec-kit.git@${SPECKIT_COMMIT}" \
		specify "$@"
}

case "$1" in
--list)
	specify integration list
	exit 0
	;;
-*) usage ;;
esac

agent="$1"

printf 'agent-setup: Spec Kit %s for "%s"\n' "$SPECKIT_VERSION" "$agent"

# 1. The scaffold and the agent's own commands. `init --force` regenerates
#    what Spec Kit owns and keeps what the project wrote: an existing
#    constitution, the template overrides and an extension's configuration are
#    left as they are. It also makes this agent the active one.
specify init --here --force --integration "$agent" --script sh --ignore-agent-tools

# 2. The extensions that are not there yet. Adding one writes its commands for
#    the active agent and keeps a configuration file it finds.
for extension in $SPECKIT_EXTENSIONS; do
	if [ ! -f ".specify/extensions/${extension}/extension.yml" ]; then
		specify extension add "$extension"
	fi
done

# 3. Extensions that were already there wrote their commands for whichever
#    agent was active then. The upgrade of the active integration writes them
#    again for this one.
specify integration upgrade "$agent"

printf 'agent-setup: done. Nothing it wrote is tracked by git.\n'
