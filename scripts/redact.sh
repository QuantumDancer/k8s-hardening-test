#!/usr/bin/env bash
set -euo pipefail

values_file=$1
script_dir=$(dirname "${BASH_SOURCE[0]}")
scan="$script_dir/confidentiality-scan.sh"

# The scan checks the file first, with no text, so a missing file, an empty value or a malformed
# line is refused with the hooks' own message: a redaction that knows no values would pass
# everything through.
"$scan" "$values_file" "values file" </dev/null

values=$(jq -Rn '
  [inputs
   | sub("\r$"; "")
   | select(test("^\\s*(#|$)") | not)
   | capture("^\\s*(?<key>[^=\\s]+)\\s*=\\s*(?<value>.*\\S)\\s*$")]
  | reduce .[] as $pair ({}; .[$pair.value | ascii_downcase] //= $pair.key)' <"$values_file")

# The text is held in a temporary file until the scan has passed, so a failure prints nothing.
redacted=$(mktemp)
trap 'rm -f "$redacted"' EXIT

# 1. Every listed value is replaced in one pass of one alternation, so that a replaced placeholder
#    is never matched again (a short value such as `sandbox` would otherwise match inside
#    `<sandbox-account-id>`). Longer values come first, so a value containing another is replaced
#    whole.
# 2. Any other standalone 12-digit number becomes `<account-id>`: account IDs the values file does
#    not list (AWS-owned ones in managed resources, say), which the scan's generic patterns would
#    block. "Standalone" means not touching a letter or digit: a run of 12 digits inside a commit
#    SHA or a resource ID (`sg-…`, `eni-…`) is hex, not an account ID, and redacting it corrupted
#    the evidence. The trade-off: a standalone 12-digit number that is not an account ID is
#    redacted too, which costs a diff nothing in JSON configuration.
# 3. An Identity Center role name keeps the permission set, which the repo names itself, and loses
#    the 16-hex-digit suffix, unique to the owner's Identity Center instance (owner's decision on
#    #72). The lazy match lets a permission set name contain underscores.
# 4. IAM identifiers in `kubectl auth whoami` and DescribeInstances answers: none of the temporary
#    access key ID, the role's or the instance profile's unique ID is a secret on its own, but each
#    identifies the account's principals, and nothing else here would catch them (#107, #192).
# 5. EC2's `ClientToken` is an idempotency token, not a credential, but gitleaks takes it for one.
jq -Rrsj --argjson values "$values" '
  def literal: gsub("(?<c>[\\\\.+*?^$|()\\[\\]{}])"; "\\\(.c)");
  ($values | keys | sort_by(-length) | map(literal) | join("|")) as $alternation
  | gsub("(?<value>" + $alternation + ")"; "<" + $values[.value | ascii_downcase] + ">"; "i")
  | gsub("(?<![0-9A-Za-z])[0-9]{12}(?![0-9A-Za-z])"; "<account-id>")
  | gsub("(?<role>AWSReservedSSO_[\\w+=,.@-]+?)_[0-9a-f]{16}(?![0-9A-Za-z])"; "\(.role)_<sso-role-suffix>")
  | gsub("(?<![0-9A-Za-z])(ASIA|AKIA)[0-9A-Z]{16}(?![0-9A-Za-z])"; "<access-key-id>")
  | gsub("(?<![0-9A-Za-z])AROA[0-9A-Z]{17}(?![0-9A-Za-z])"; "<role-unique-id>")
  | gsub("(?<![0-9A-Za-z])AIPA[0-9A-Z]{17}(?![0-9A-Za-z])"; "<instance-profile-unique-id>")
  | gsub("(?<key>\"ClientToken\"\\s*:\\s*)\"[^\"]+\""; "\(.key)\"<client-token>\"")' >"$redacted"

# The pre-commit hook would block the commit anyway; checking here names the problem at
# collection time, before a file is written.
"$scan" "$values_file" "redacted evidence" <"$redacted"

cat "$redacted"
