#!/usr/bin/env bash
# Usage: evidence-check.sh [root]
#
# The committed-evidence check behind `check:evidence`. It looks at what `mise run evidence`
# wrote to evidence/ under <root> (default the repo root), and exits 1, naming file and problem,
# when:
#   1. a placeholder touches a letter or digit: redaction replaced part of a longer ID, such as a
#      12-digit run inside a commit SHA or a security group ID;
#   2. the manifest is not valid JSON, or its commit is not a full SHA in the repository's object
#      format;
#   3. the coverage matrix header has no Commit SHA, or one that differs from the manifest's.
#
# The redaction step has its own tests (test/redact.bats). This check is the backstop on its
# output: in increment 2 a too-broad redaction rule corrupted the committed evidence, and only
# review noticed. No evidence at all passes, as before the first cluster session.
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

# --- Rule 1: placeholders inside longer IDs ----------------------------------------------------
# A placeholder is written as scripts/redact.sh writes it: an angle-bracketed lowercase key. In
# intact evidence one always stands between separators (`:<sandbox-account-id>:`,
# `_<sso-role-suffix>"`, `<workstation-ip>/32`); a letter or digit on either side means the value
# it replaced was part of something longer.
while IFS= read -r hit; do
  file=${hit%%:*}
  rest=${hit#*:}
  line=${rest%%:*}
  fail "${file#"$root"/}:$line" "a placeholder inside a longer ID (${rest#*:}): redaction replaced part of it"
done < <(grep -rInoP '[0-9A-Za-z]<[a-z][a-z0-9-]*>|<[a-z][a-z0-9-]*>[0-9A-Za-z]' "$root/evidence" || true)

# --- Rules 2 and 3: the commit the evidence was collected at ------------------------------------
# scripts/evidence.sh writes the same SHA to the manifest and to the matrix header. The check is
# on its form, not on whether the repository holds the commit: evidence is collected on a feature
# branch, and the squash merge that `main` only allows drops that commit from `main`'s history.
# Once the branch is deleted, a reachability test would fail `main` in CI. A full SHA in the
# repository's object format (SHA-256 here) still catches a redaction spliced into one.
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
