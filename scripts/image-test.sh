#!/usr/bin/env bash
# Usage: image-test.sh <source-dir> <layout-dir> <predicate-file>
# The predicate's fields: github.com/in-toto/attestation, spec/predicates/test-result.md.
# Controls: OWASP-K8S-2025 K04
set -euo pipefail

usage="usage: image-test.sh <source-dir> <layout-dir> <predicate-file>"
source=${1:?$usage}
layout=${2:?$usage}
predicate=${3:?$usage}

status=0
results=$("$source/test.sh" "$layout") || status=$?
# A script that died before reporting still gets a FAILED predicate, not a missing one.
jq -e '.passed and .warned and .failed' <<<"$results" >/dev/null 2>&1 ||
  results='{"passed":[],"warned":[],"failed":[]}'

url=""
[[ -z "${GITHUB_RUN_ID:-}" ]] || url="$GITHUB_SERVER_URL/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID"

mkdir -p "$(dirname "$predicate")"
jq -n --argjson results "$results" --argjson status "$status" --arg url "$url" \
  --arg name "${source%/}/test.sh" --arg sha256 "$(sha256sum "$source/test.sh" | cut -d' ' -f1)" '
  ($results | .passed + .warned) as $ran
  | {
      result: (if $status != 0 or $results.failed != [] or $ran == [] then "FAILED"
               elif $results.warned != [] then "WARNED"
               else "PASSED" end),
      configuration: [{name: $name, digest: {sha256: $sha256}}],
      passedTests: $results.passed,
      warnedTests: $results.warned,
      failedTests: $results.failed
    }
  | if $url == "" then . else .url = $url end
' >"$predicate"

jq -r '"image-test: \(.result): \(.passedTests | length) passed, \(.warnedTests | length) warned, \(.failedTests | length) failed."' "$predicate"
jq -e '.result != "FAILED"' "$predicate" >/dev/null
