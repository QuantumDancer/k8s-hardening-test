#!/usr/bin/env bash
# Usage: image-tag.sh <image> <name> <digest>
# Controls: OWASP-K8S-2025 K04
set -euo pipefail

usage="usage: image-tag.sh <image> <name> <digest>"
image=${1:?$usage}
name=${2:?$usage}
digest=${3:?$usage}
cd "$(dirname "${BASH_SOURCE[0]}")/.."

# Runs are not guaranteed to publish in commit order, and a re-run is older by design. Newer
# source on `main` has a run of its own, which alone may move the tag.
source=$(jq -er --arg image "$image" '.[] | select(.name == $image) | .source' teams/images.json)
git fetch -q --depth=1 origin main
changed=$(git diff --name-only "${GITHUB_SHA:?}" FETCH_HEAD -- "$source")
if [[ -n "$changed" ]]; then
  echo "::notice::$source has changed on main since $GITHUB_SHA; the main tag of $image stays."
  exit 0
fi
oras tag "$name@$digest" main
