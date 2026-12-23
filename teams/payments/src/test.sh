#!/usr/bin/env bash
# The contract of every image's test.sh (scripts/image-test.sh): gets the OCI layout as $1, prints
# {"passed", "warned", "failed"} test names and exits with the tests' status.
# Controls: OWASP-K8S-2025 K04
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"
# The locked toolchain from mise, or a failure: never one that `go` downloads for itself.
export GOTOOLCHAIN=local
status=0
events=$(go test -count=1 -json ./...) || status=$?

jq -rj 'select(.Action == "output" or .Action == "build-output") | .Output' <<<"$events" >&2

# A package that does not compile fails without naming a test.
jq -cs '
  def tests($action): [.[] | select(.Action == $action and .Test) | "\(.Package).\(.Test)"];
  [.[] | select(.Action == "fail" and (.Test | not)) | .Package] as $packages
  | {passed: tests("pass"), warned: tests("skip"),
     failed: (tests("fail") | if . == [] then $packages else . end)}
' <<<"$events"
exit "$status"
