#!/usr/bin/env bash
# Usage: image-push.sh <image> <artifact-dir> [<published-digest>]
# Runs in the job that signs (publish-image.yml). Pushes <artifact-dir>/layout, or with a digest
# (a rescan) nothing, and prints `name=` and `digest=` of the subject to attest.
# <artifact-dir> comes from jobs without signing rights: none of it is trusted.
# Controls: OWASP-K8S-2025 K04
set -euo pipefail

usage="usage: image-push.sh <image> <artifact-dir> [<published-digest>]"
image=${1:?$usage}
dir=${2:?$usage}
published=${3:-}
here=$(dirname "${BASH_SOURCE[0]}")

refuse() {
  echo "image-push: $1" >&2
  exit 1
}

[[ "${GITHUB_REF:?}" == refs/heads/main ]] ||
  refuse "images are attested on refs/heads/main only, not on '$GITHUB_REF'."
# actions/attest (v4.2.2, src/main.ts) signs with Sigstore's public instance only when the event
# payload says so; any other bundle is one admission does not trust.
[[ "${REPOSITORY_VISIBILITY:-}" == public ]] ||
  refuse "the event payload does not say the repository is public."
jq -e --arg image "$image" 'any(.[]; .name == $image)' "$here/../teams/images.json" >/dev/null ||
  refuse "'$image' is not in teams/images.json."
links=$(find "$dir" -type l)
[[ -z "$links" ]] || refuse "the artifacts hold a symlink."

[[ -f "$dir/scan/digest" ]] || refuse "the scan left no result."
digest=$(<"$dir/scan/digest")
[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || refuse "the scan names no single SHA-256 digest."
name="${IMAGE_REPOSITORY:?}/$image"

if [[ -n "$published" ]]; then
  [[ "$published" == "$digest" ]] || refuse "the scan result is for $digest, not for $published."
  oras resolve "$name@$digest" >/dev/null
else
  jq -e '.result != "FAILED"' "$dir/test/test-result.json" >/dev/null || refuse "the tests left no passing result."
  built=$("$here/layout-digest.sh" "$dir/layout")
  [[ "$built" == "$digest" ]] || refuse "the layout holds $built, but $digest was scanned."
  tag="sha-${GITHUB_SHA:?}"
  oras cp --from-oci-layout "$dir/layout@$digest" "$name:$tag" >&2
  pushed=$(oras resolve "$name:$tag")
  [[ "$pushed" == "$digest" ]] || refuse "the registry holds $pushed, but $digest was scanned."
fi

printf 'name=%s\ndigest=%s\n' "$name" "$digest"
