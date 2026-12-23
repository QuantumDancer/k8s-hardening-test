#!/usr/bin/env bash
# Controls: OWASP-K8S-2025 K04
set -euo pipefail

jq . <<<"${NEEDS:?}"
jq -e --arg publishes "${PUBLISHES:?}" --arg rescans "${RESCANS:?}" '
  def all_are($jobs; $result): [.[$jobs[]].result] | all(. == $result);
  ["changes", "build", "test", "scan", "publish"] as $builds
  | ["rescan-select", "rescan-scan", "rescan-sign"] as $rescan
  | if $rescans == "true"
    then all_are($builds; "skipped") and all_are($rescan; "success")
    else
      .changes.outputs.images != "[]" as $changed
      | all_are($rescan; "skipped")
        and .changes.result == "success"
        and all_are(["build", "test", "scan"]; if $changed then "success" else "skipped" end)
        and .publish.result == if $changed and $publishes == "true" then "success" else "skipped" end
    end
' <<<"$NEEDS" >/dev/null || {
  echo "image-verdict: an image was not built, tested, scanned, published or rescanned; see the failed job (a rescan runs on main only)." >&2
  exit 1
}
