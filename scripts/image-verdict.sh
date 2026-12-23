#!/usr/bin/env bash
# Controls: OWASP-K8S-2025 K04
set -euo pipefail

jq . <<<"${NEEDS:?}"
jq -e --arg publishes "${PUBLISHES:?}" '
  .changes.outputs.images != "[]" as $changed
  | .changes.result == "success"
    and ([.build, .test, .scan] | all(.result == if $changed then "success" else "skipped" end))
    and .publish.result == if $changed and $publishes == "true" then "success" else "skipped" end
' <<<"$NEEDS" >/dev/null || {
  echo "image-verdict: an image was not built, tested, scanned and, on main, published; see the failed job." >&2
  exit 1
}
