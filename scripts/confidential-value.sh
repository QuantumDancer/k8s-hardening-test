#!/usr/bin/env bash
# Usage: confidential-value.sh <key>
#
# Prints the value of one key of the confidential values file (see GLOSSARY.md), for Terragrunt's
# `run_cmd`. Fails closed: a missing file, a missing key or an empty value is an error that names
# the key, never a value, so the account guard cannot silently compare against nothing. Only this
# script's own errors are value-free: OpenTofu's diagnostic for a failed account guard shows the
# compared IDs.
set -euo pipefail

key=${1:?usage: confidential-value.sh <key>}

# The file is untracked, so only the main worktree has it. It is found the way the Git hooks find
# it, through the parent of the shared Git directory, so this works from a linked worktree too.
values_file="$(dirname "$(git rev-parse --path-format=absolute --git-common-dir)")/confidential-values"
[[ -f "$values_file" ]] || {
  echo "confidential-value: $values_file is missing; copy confidential-values.example and fill in <$key>." >&2
  exit 1
}

# Same line format as confidentiality-scan.sh: `<placeholder>=<value>`, blank lines and `#`
# comments skipped, whitespace around either side trimmed. The first line with the key wins.
while IFS= read -r line || [[ -n "$line" ]]; do
  line=${line%$'\r'}
  if [[ "$line" =~ ^[[:space:]]*([^=[:space:]#][^=[:space:]]*)[[:space:]]*=[[:space:]]*(.*[^[:space:]])?[[:space:]]*$ ]] &&
    [[ "${BASH_REMATCH[1]}" == "$key" ]]; then
    [[ -n "${BASH_REMATCH[2]}" ]] || break
    printf '%s\n' "${BASH_REMATCH[2]}"
    exit 0
  fi
done <"$values_file"

echo "confidential-value: $values_file has no value for <$key>; add it (see confidential-values.example)." >&2
exit 1
