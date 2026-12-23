#!/usr/bin/env bash
# Controls: OWASP-K8S-2025 K04
set -euo pipefail

jq . <<<"${NEEDS:?}"
jq -e '
  .changes.result == "success"
  and ([.build, .test, .scan] | map(.result)) ==
      (if .changes.outputs.images == "[]" then ["skipped", "skipped", "skipped"]
       else ["success", "success", "success"] end)
' <<<"$NEEDS" >/dev/null || {
  echo "image-verdict: an image was not built, tested and scanned; see the failed job." >&2
  exit 1
}
