#!/usr/bin/env bash
# Usage: unattested-image.sh <image>@sha256:<digest>
# Prints a reference in the image's own repository that nothing attests: the manifest of one of the
# image's attestations.
# Controls: CIS-EKSAM-1.1.0 5.1.4
set -euo pipefail

image=${1:?usage: unattested-image.sh <image>@sha256:<digest>}
referrers=$(oras discover --format json --depth 1 "$image")
digest=$(jq -er '.referrers[0].digest' <<<"$referrers")
echo "${image%%[:@]*}@$digest"
