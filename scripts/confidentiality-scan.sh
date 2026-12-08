#!/usr/bin/env bash
# Usage: confidentiality-scan.sh <values-file> <label> < text
#
# Blocks text that would leak a confidential value (see GLOSSARY.md) into this public repo. Shared
# by the pre-commit hook (the added lines of one staged file) and the commit-msg hook (the
# message). Exits 0 when the text is clean, 1 when it is not or when the values file is unusable.
# Every message names the label and what matched, never the value: the terminal and agent
# transcripts must not repeat the leak.
set -euo pipefail

values_file=$1
label=$2

# The text is read more than once, so it is kept in a temporary file instead of a variable, which
# would drop NUL bytes.
text=$(mktemp)
trap 'rm -f "$text"' EXIT
cat >"$text"

found=0
block() {
  echo "confidentiality: $label: $1" >&2
  found=1
}

# Fails closed: without usable values, the literal check would pass everything.
refuse() {
  echo "confidentiality: $1" >&2
  echo "confidentiality: copy confidential-values.example to confidential-values and fill in every value." >&2
  exit 1
}

# --- Values file -------------------------------------------------------------------------------
# One `<placeholder>=<value>` pair per line; blank lines and `#` comments are skipped. Whitespace
# around either side is trimmed, so a stray space cannot make a value miss.
[[ -f "$values_file" ]] || refuse "$values_file is missing"
keys=()
values=()
while IFS= read -r line || [[ -n "$line" ]]; do
  line=${line%$'\r'}
  [[ "$line" =~ ^[[:space:]]*(#|$) ]] && continue
  [[ "$line" =~ ^[[:space:]]*([^=[:space:]]+)[[:space:]]*=[[:space:]]*(.*[^[:space:]])?[[:space:]]*$ ]] ||
    refuse "$values_file has a line that is not <placeholder>=<value>"
  # An empty value would match every text, and a copied example has nothing but empty values.
  [[ -n "${BASH_REMATCH[2]}" ]] || refuse "$values_file has no value for <${BASH_REMATCH[1]}>"
  keys+=("${BASH_REMATCH[1]}")
  values+=("${BASH_REMATCH[2]}")
done <"$values_file"
((${#keys[@]} > 0)) || refuse "$values_file is empty"

# --- Literal values ----------------------------------------------------------------------------
# Placeholders are blanked out first, so that a short value occurring inside one, such as a value
# `sandbox` inside `<sandbox-account-id>`, does not block the placeholder. A placeholder is an
# angle-bracketed key: a lowercase letter, then lowercase letters, digits and hyphens. Each is
# replaced by a space, not removed, so that text on either side cannot join into a value. The
# trade-off: a value made only of lowercase letters, digits and hyphens now passes when it is
# written inside angle brackets, as `<value>` or `<some-value-here>`, because that is exactly
# how a placeholder is written. The same value anywhere outside the brackets still blocks, and
# the generic patterns still scan the text as it was. LC_ALL=C keeps [a-z] to ASCII and passes
# bytes that are not valid text through unchanged.
blanked=$(mktemp)
trap 'rm -f "$text" "$blanked"' EXIT
LC_ALL=C sed -E 's/<[a-z][a-z0-9-]*>/ /g' "$text" >"$blanked"

# Matching is fixed-string and case-insensitive, since domain names are, and a case-only variant
# is still the same leak.
for i in "${!keys[@]}"; do
  if grep --quiet --text --ignore-case --fixed-strings --regexp="${values[i]}" -- "$blanked"; then
    block "contains the value of <${keys[i]}> from $values_file"
  fi
done

# --- Generic patterns --------------------------------------------------------------------------
# These catch confidential values regardless of the values file, such as an account ID the owner
# never listed. Placeholders pass because a placeholder holds no digits where a pattern needs
# them. Each entry is a name for the message, then an extended regular expression.
patterns=(
  # Any partition (aws, aws-cn, aws-us-gov), any service, with or without a region.
  "an ARN with a 12-digit account ID"
  'arn:aws(-[a-z]+)*:[a-z0-9-]+:[a-z0-9-]*:[0-9]{12}:'
  # The host alone identifies the instance, so the /start path is not required. The second form
  # is the newer dual-stack access portal URL.
  "an Identity Center start URL"
  '[a-z0-9-]+\.awsapps\.com|ssoins-[a-z0-9]+\.portal\.[a-z0-9-]+\.app\.aws'
  # "Next to" means on the same line, at most 20 non-digit characters apart, in either order:
  # wide enough for `"Account": "...` and `..., the management account`, narrow enough that a
  # 12-digit timestamp elsewhere in a line about accounts passes. Exactly 12 digits, not part of
  # a longer number.
  "a 12-digit number next to \"account\""
  'account[^0-9]{0,20}[0-9]{12}([^0-9]|$)|(^|[^0-9])[0-9]{12}[^0-9]{0,20}account'
)
pattern_found=0
for ((i = 0; i < ${#patterns[@]}; i += 2)); do
  if grep --quiet --text --ignore-case --extended-regexp --regexp="${patterns[i + 1]}" -- "$text"; then
    block "matches the pattern for ${patterns[i]}"
    pattern_found=1
  fi
done

if ((found)); then
  echo "confidentiality: replace each value with its placeholder, such as <sandbox-account-id>." >&2
  # A test needs fake IDs, and a fake one written whole matches the patterns like a real one. The
  # pre-commit hook labels each file with its path, so a pattern match under test/ is most likely
  # a fixture; name the form the existing tests use (test/redact.bats, test/evidence.bats).
  if ((pattern_found)) && [[ "$label" == test/* ]]; then
    echo 'confidentiality: in a test fixture, spell a fake ID in pieces so no 12 digits stand together, as in ACCOUNT="1111""2222""3333".' >&2
  fi
  exit 1
fi
