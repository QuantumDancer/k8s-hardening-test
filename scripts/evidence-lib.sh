# shellcheck shell=bash
# The seam every evidence producer writes through (ADR 0010). Sourced, not run, from a script whose
# working directory is inside the repo.
#
#   <producer> | evidence_write <tool>/<file>
#
# writes `evidence/<tool>/<file>` at the repo root, after scripts/redact.sh has replaced every
# confidential value with its placeholder. The path is fixed by the caller, so each run overwrites
# the last one and a diff shows what changed between sessions. Nothing is written when redaction
# fails: the old file stays, and evidence_write returns non-zero.
#
# Producers trim their output with jq first; evidence_write only redacts. A producer whose command
# can fail should finish before the pipe (`answer=$(aws ...)`, then `jq ... <<<"$answer" |
# evidence_write ...`), because a failure upstream of the pipe would otherwise hand a truncated
# file to the redaction.

evidence_root="$(git rev-parse --show-toplevel)/evidence"

# The values file is untracked, so only the main worktree has it. It is found the way the Git hooks
# find it, through the parent of the shared Git directory, so evidence collected from a linked
# worktree is redacted with the same values the pre-commit hook checks against.
evidence_values_file="$(dirname "$(git rev-parse --path-format=absolute --git-common-dir)")/confidential-values"

evidence_redact="$(dirname "${BASH_SOURCE[0]}")/redact.sh"

evidence_write() {
  local target="$evidence_root/$1" staged
  mkdir -p "$(dirname "$target")"
  # Staged next to the target, so the final move is a rename within one file system.
  staged=$(mktemp "$target.XXXXXX")
  if ! "$evidence_redact" "$evidence_values_file" >"$staged"; then
    rm -f "$staged"
    echo "evidence_write: redaction failed, so evidence/$1 was not written." >&2
    return 1
  fi
  chmod 0644 "$staged"
  mv "$staged" "$target"
}
