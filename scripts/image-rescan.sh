#!/usr/bin/env bash
# Usage: image-rescan.sh <image> <digest> <out-dir> [<why-unresolved>]
# Controls: CIS-EKSAM-1.1.0 5.1.1, OWASP-K8S-2025 K04
set -euo pipefail

usage="usage: image-rescan.sh <image> <digest> <out-dir> [<why-unresolved>]"
image=${1:?$usage}
digest=${2:?$usage}
out=${3:?$usage}

[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || {
  echo "image-rescan: $image has no digest to rescan: ${4:-it is not a sha256 digest}." >&2
  exit 1
}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
oras cp --to-oci-layout "${IMAGE_REPOSITORY:?}/$image@$digest" "$work/layout"
"$(dirname "${BASH_SOURCE[0]}")/image-scan.sh" "$work/layout" "$out"
