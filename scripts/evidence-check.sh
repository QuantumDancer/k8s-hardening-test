#!/usr/bin/env bash
set -euo pipefail

root=${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}
manifest_rel=evidence/manifest.json
matrix_rel=docs/coverage-matrix.md

failed=0
fail() {
  echo "check:evidence: $1: $2" >&2
  failed=1
}

[[ -d "$root/evidence" ]] || exit 0

# Backstop for redact.sh: in increment 2 a too-broad redaction rule corrupted committed evidence.
while IFS= read -r hit; do
  file=${hit%%:*}
  rest=${hit#*:}
  line=${rest%%:*}
  fail "${file#"$root"/}:$line" "a placeholder inside a longer ID (${rest#*:}): redaction replaced part of it"
done < <(grep -rInoP '[0-9A-Za-z]<[a-z][a-z0-9-]*>|<[a-z][a-z0-9-]*>[0-9A-Za-z]' "$root/evidence" || true)

# The check is on the SHA's form, not on whether the repository holds the commit: evidence is
# collected on a feature branch, and the squash merge that `main` only allows drops that commit
# from `main`'s history. Once the branch is deleted, a reachability test would fail `main` in CI.
if [[ -f "$root/$manifest_rel" ]]; then
  sha_length=40
  [[ "$(git -C "$root" rev-parse --show-object-format)" == sha256 ]] && sha_length=64
  if ! manifest_commit=$(jq -er '.commit // ""' "$root/$manifest_rel" 2>/dev/null); then
    fail "$manifest_rel" "is not valid JSON"
  elif [[ ! "$manifest_commit" =~ ^[0-9a-f]{$sha_length}$ ]]; then
    fail "$manifest_rel" "commit $manifest_commit is not a full commit SHA"
  fi
  # The backticks are the Markdown code span around the SHA, not command substitution.
  # shellcheck disable=SC2016
  matrix_commit=$(grep -oP '^\| Commit SHA: \| `\K[^`]*' "$root/$matrix_rel" || true)
  if [[ -z "$matrix_commit" ]]; then
    fail "$matrix_rel" "the header has no Commit SHA row in the form evidence.sh writes"
  elif [[ "$matrix_commit" != "${manifest_commit:-}" ]]; then
    fail "$matrix_rel" "the header's Commit SHA differs from $manifest_rel's commit"
  fi
fi

exit "$failed"
