#!/usr/bin/env bash
# Usage: redact.sh <values-file> < raw > redacted
#
# The one redaction step every evidence file passes through (ADR 0010): it replaces each
# confidential value (see GLOSSARY.md) with its placeholder, `<key>`, so that committing evidence
# cannot leak an account ID, the workstation IP or an SSO name. scripts/evidence-lib.sh's
# `evidence_write` calls it with the main worktree's `confidential-values`, the file the
# confidentiality hooks read.
#
# It fails closed and prints nothing when the values file is unusable or when the confidentiality
# scan still finds something in the result: evidence is either redacted or not written.
set -euo pipefail

values_file=$1
script_dir=$(dirname "${BASH_SOURCE[0]}")
scan="$script_dir/confidentiality-scan.sh"

# --- Values file -------------------------------------------------------------------------------
# The scan checks the file first, with no text, so a missing file, an empty value or a malformed
# line is refused with the hooks' own message: a redaction that knows no values would pass
# everything through.
"$scan" "$values_file" "values file" </dev/null

# The same `<placeholder>=<value>` lines the scan just accepted, as a JSON object from the
# lower-cased value to its key. A value listed under two keys takes the first.
values=$(jq -Rn '
  [inputs
   | sub("\r$"; "")
   | select(test("^\\s*(#|$)") | not)
   | capture("^\\s*(?<key>[^=\\s]+)\\s*=\\s*(?<value>.*\\S)\\s*$")]
  | reduce .[] as $pair ({}; .[$pair.value | ascii_downcase] //= $pair.key)' <"$values_file")

# The text is held in a temporary file until the scan has passed, so a failure prints nothing.
redacted=$(mktemp)
trap 'rm -f "$redacted"' EXIT

# --- Redaction ---------------------------------------------------------------------------------
# 1. Every listed value, in one pass of one alternation, so that a replaced placeholder is never
#    matched again (a short value such as `sandbox` would otherwise match inside
#    `<sandbox-account-id>`). Longer values come first in the alternation, so a value containing
#    another is replaced whole. Values are matched literally and ignoring case, as the hooks
#    match: every regular expression character is escaped.
# 2. Any other standalone 12-digit number becomes `<account-id>`. That catches account IDs the
#    values file does not list (AWS-owned ones in managed resources, say) in ARNs and in fields
#    such as `AccountId`, which the scan's generic patterns would block. "Standalone" means not
#    touching a letter or digit: a run of 12 digits inside a commit SHA or a resource ID
#    (`sg-…`, `eni-…`) is hex, not an account ID, and redacting it corrupted the evidence. An
#    account ID in an ARN sits between colons, so it still matches. The trade-off: a standalone
#    12-digit number that is not an account ID is redacted too, which costs a diff nothing in
#    evidence that is JSON configuration.
# 3. An Identity Center role name, `AWSReservedSSO_<permission set>_<suffix>`, keeps the
#    permission set, which the repo names itself, and loses the suffix: 16 hex digits unique to
#    the owner's Identity Center instance (owner's decision on #72). The lazy match lets a
#    permission set name contain underscores; the suffix is the last `_` plus 16 hex digits.
# 4. The IAM identifiers `kubectl auth whoami` prints for an EKS session: the temporary access key
#    ID (`ASIA` plus 16 characters; `AKIA` for a long-term key) and the role's unique ID (`AROA`
#    plus 17). Neither is a secret on its own, but both identify the account's principals, and
#    nothing else here would catch them (seen live on 2026-12-12, #107).
jq -Rrsj --argjson values "$values" '
  def literal: gsub("(?<c>[\\\\.+*?^$|()\\[\\]{}])"; "\\\(.c)");
  ($values | keys | sort_by(-length) | map(literal) | join("|")) as $alternation
  | gsub("(?<value>" + $alternation + ")"; "<" + $values[.value | ascii_downcase] + ">"; "i")
  | gsub("(?<![0-9A-Za-z])[0-9]{12}(?![0-9A-Za-z])"; "<account-id>")
  | gsub("(?<role>AWSReservedSSO_[\\w+=,.@-]+?)_[0-9a-f]{16}(?![0-9A-Za-z])"; "\(.role)_<sso-role-suffix>")
  | gsub("(?<![0-9A-Za-z])(ASIA|AKIA)[0-9A-Z]{16}(?![0-9A-Za-z])"; "<access-key-id>")
  | gsub("(?<![0-9A-Za-z])AROA[0-9A-Z]{17}(?![0-9A-Za-z])"; "<role-unique-id>")' >"$redacted"

# --- Backstop ----------------------------------------------------------------------------------
# The pre-commit hook would block the commit anyway; checking here names the problem at
# collection time, before a file is written.
"$scan" "$values_file" "redacted evidence" <"$redacted"

cat "$redacted"
