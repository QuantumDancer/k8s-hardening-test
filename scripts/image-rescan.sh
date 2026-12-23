#!/usr/bin/env bash
# Usage: image-rescan.sh <image> <digest> <out-dir>
# Scans the published image, with the same gate and predicate as a build (image-scan.sh).
# Controls: CIS-EKSAM-1.1.0 5.1.1, OWASP-K8S-2025 K04
set -euo pipefail

usage="usage: image-rescan.sh <image> <digest> <out-dir>"
image=${1:?$usage}
digest=${2:?$usage}
out=${3:?$usage}

[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || {
  echo "image-rescan: $image has no digest to rescan: its main tag could not be read (never published, or the registry failed), or a deploy manifest names it without one." >&2
  exit 1
}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
oras cp --to-oci-layout "${IMAGE_REPOSITORY:?}/$image@$digest" "$work/layout"
"$(dirname "${BASH_SOURCE[0]}")/image-scan.sh" "$work/layout" "$out"
