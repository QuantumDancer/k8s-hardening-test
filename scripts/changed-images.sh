#!/usr/bin/env bash
# Usage: changed-images.sh <base>
# Controls: OWASP-K8S-2025 K04
set -euo pipefail

base=${1:?usage: changed-images.sh <base>}
cd "$(git rev-parse --show-toplevel)"

changed=$(git diff --name-only --no-renames "$base" HEAD --)
jq -c --arg changed "$changed" '
  ($changed | split("\n")) as $files
  | map(select(.source as $source | any($files[]; startswith($source + "/")))
        | .slug = (.name | gsub("/"; "-")))
' teams/images.json
