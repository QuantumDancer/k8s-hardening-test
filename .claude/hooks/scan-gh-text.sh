#!/usr/bin/env bash
# Claude Code PreToolUse hook on Bash: blocks a `gh` command whose text would publish a
# confidential value to GitHub. The Git hooks only see commits; issue and PR titles, bodies and
# comments reach the public repo through `gh` alone. Scans the command line itself (inline
# `--title`, `--body`) and every file it names with `--body-file` or `-F`, since agents write
# bodies to tmp/ first. Exit 2 blocks the call and hands stderr to the agent; anything else lets
# the normal permission flow decide.
set -uo pipefail

input=$(cat)
command=$(jq -r '.tool_input.command // ""' <<<"$input")
cwd=$(jq -r '.cwd // "."' <<<"$input")

# Only commands that run `gh`, anywhere in a pipeline or chain.
[[ "$command" =~ (^|[^[:alnum:]_./-])gh[[:space:]] ]] || exit 0

block() {
  echo "scan-gh-text: $1" >&2
  exit 2
}

# The values file sits in the main worktree, found the way the Git hooks find it, so this works
# from an agent worktree too. Fails closed, as the Git hooks do: no values, no publishing.
cd "$cwd" || block "cannot enter $cwd to find the values file"
common_dir=$(git rev-parse --path-format=absolute --git-common-dir) ||
  block "not in a Git repository, so the values file cannot be found"
values_file="$(dirname "$common_dir")/confidential-values"
scanner="$(dirname "${BASH_SOURCE[0]}")/../../scripts/confidentiality-scan.sh"

status=0
printf '%s\n' "$command" | "$scanner" "$values_file" "the gh command line" || status=1

# `-F` also means "field" in `gh api`, so a name that is no file is skipped rather than refused.
# Quotes around the name are dropped; `-` is stdin, whose heredoc is already in the command line.
while IFS= read -r body_file; do
  body_file=${body_file//[\"\']/}
  [[ "$body_file" != - && -f "$body_file" ]] || continue
  "$scanner" "$values_file" "body file $body_file" <"$body_file" || status=1
done < <(grep -oE -- '(--body-file|-F)[ =]+[^ ;|&)]+' <<<"$command" | sed -E 's/^(--body-file|-F)[ =]+//')

((status == 0)) || block "replace each value with its placeholder before publishing"
