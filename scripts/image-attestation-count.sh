#!/usr/bin/env bash
# Usage: image-attestation-count.sh <image> <name>@<digest>
# Kyverno 1.20.0 fetches every referrer of a digest, one after another, on each cold check
# (pkg/image/verifiers/ivpol/cosign/verifier.go, `loadBundles`), and each rescan adds one.
# The limit: a cold admission took about 10 s with 5 attestations (#172). Charging all of it to
# them, 2 s each, puts 10 at 20 s of the 30 s webhook timeout. Extrapolated beyond 5.
#
# Controls: OWASP-K8S-2025 K04
set -euo pipefail

usage="usage: image-attestation-count.sh <image> <name>@<digest>"
image=${1:?$usage}
reference=${2:?$usage}
limit=10

referrers=$(oras discover --format json --depth 1 "$reference")
count=$(jq -e '.referrers | if type == "array" then length else error("no referrer list") end' <<<"$referrers")
if ((count < limit)); then
  echo "image-attestation-count: $image holds $count attestations, below the limit of $limit."
  exit 0
fi
echo "::error::$reference holds $count attestations, at or above the limit of $limit: every cold admission downloads each one, within 30 s. Rebuild this image: gh workflow run image.yml --ref main -f mode=rebuild -f image=$image, then merge the pull request that moves its digest."
exit 1
