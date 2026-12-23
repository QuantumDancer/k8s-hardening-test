#!/usr/bin/env bash
# Controls: OWASP-K8S-2025 K04
set -euo pipefail

jq . <<<"${NEEDS:?}"
jq -e --arg event "${EVENT:?}" --arg mode "${MODE-}" '
  def all_are($jobs; $result): [.[$jobs[]].result] | all(. == $result);
  ["changes", "build", "test", "scan", "publish"] as $builds
  | ["rescan-select", "rescan-scan", "rescan-sign"] as $rescan
  | (if $event == "pull_request" then "check"
     elif $event == "push" then "publish"
     elif $event == "schedule" then "rescan"
     elif $event == "workflow_dispatch" and $mode == "rescan" then "rescan"
     elif $event == "workflow_dispatch" and $mode == "rebuild" then "rebuild"
     else error("no verdict for \($event) \($mode)")
     end) as $run
  | if $run == "rescan"
    then all_are($builds; "skipped") and all_are($rescan; "success") and .admission.result == "success"
    else
      .changes.outputs.images != "[]" as $changed
      | all_are($rescan; "skipped")
        and .admission.result == if .changes.outputs.admission == "true" then "success" else "skipped" end
        and ($changed or $run != "rebuild")
        and .changes.result == "success"
        and all_are(["build", "test", "scan"]; if $changed then "success" else "skipped" end)
        and .publish.result == if $changed and $run != "check" then "success" else "skipped" end
    end
' <<<"$NEEDS" >/dev/null || {
  echo "image-verdict: an image was not built, tested, scanned, published, rescanned or admitted; see the failed job (a rescan or rebuild runs on main only)." >&2
  exit 1
}
