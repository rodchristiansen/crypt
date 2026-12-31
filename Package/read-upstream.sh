#!/bin/bash
# Prints one field of .agents/upstream.json, the record of the upstream
# release this fork is based on, after checking every field against a strict
# pattern. The values end up in release notes, an Info.plist and git ref
# names, so anything outside the pattern is refused here, once, and callers
# use only what this prints, as a quoted variable or through the environment.
#
# Usage: Package/read-upstream.sh <repository|default_branch|tag|commit|line> [file]
#   line   the release-notes line: Upstream: <repository> <tag> (<short sha>)
#   file   a record to read instead of .agents/upstream.json (for tests)
set -euo pipefail

want="${1:?usage: read-upstream.sh <repository|default_branch|tag|commit|line> [file]}"
record="${2:-$(cd "$(dirname "$0")/.." && pwd -P)/.agents/upstream.json}"
[[ -f "$record" && ! -L "$record" ]] || { echo "read-upstream: $record is not a regular file" >&2; exit 1; }

# A name: starts with a letter or digit, then letters, digits, dot, underscore
# or hyphen, 64 characters at most. No space, quote, slash or shell character.
name='^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'

read_field() {
    local value
    value="$(/usr/bin/plutil -extract "$1" raw -o - -- "$record" 2>/dev/null)" ||
        { echo "read-upstream: $record has no string \"$1\"" >&2; exit 1; }
    printf '%s' "$value"
}

repository="$(read_field repository)"
default_branch="$(read_field default_branch)"
tag="$(read_field tag)"
commit="$(read_field commit)"

owner="${repository%%/*}"
project="${repository#*/}"
if [[ "$repository" != */* || ! "$owner" =~ $name || ! "$project" =~ $name ]]; then
    echo "read-upstream: repository must be <owner>/<name> in letters, digits, dot, underscore and hyphen" >&2
    exit 1
fi
if [[ ! "$default_branch" =~ $name ]]; then
    echo "read-upstream: default_branch has characters outside letters, digits, dot, underscore and hyphen" >&2
    exit 1
fi
if [[ ! "$tag" =~ $name ]]; then
    echo "read-upstream: tag must start with a letter or digit and hold only letters, digits, dot, underscore and hyphen, 64 at most" >&2
    exit 1
fi
if [[ ! "$commit" =~ ^[0-9a-f]{40}$ ]]; then
    echo "read-upstream: commit must be a full 40-character lowercase hex sha" >&2
    exit 1
fi

case "$want" in
    repository) printf '%s\n' "$repository" ;;
    default_branch) printf '%s\n' "$default_branch" ;;
    tag) printf '%s\n' "$tag" ;;
    commit) printf '%s\n' "$commit" ;;
    line) printf 'Upstream: %s %s (%s)\n' "$repository" "$tag" "${commit:0:7}" ;;
    *) echo "read-upstream: unknown field $want" >&2; exit 2 ;;
esac
