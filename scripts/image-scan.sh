#!/usr/bin/env bash
# Usage: image-scan.sh <layout-dir> <out-dir>
# Controls: CIS-EKSAM-1.1.0 5.1.1, OWASP-K8S-2025 K04
set -euo pipefail

layout=${1:?usage: image-scan.sh <layout-dir> <out-dir>}
out=${2:?usage: image-scan.sh <layout-dir> <out-dir>}

# Trivy does not report the digest of a layout, so it is named in the input.
digest=$("$(dirname "${BASH_SOURCE[0]}")/layout-digest.sh" "$layout")
image=(trivy image --input "$layout@$digest" --disable-telemetry --skip-version-check --no-progress)

mkdir -p "$out"
printf '%s\n' "$digest" >"$out/digest"
# Straight from the scan: `trivy convert` stamps the time of the conversion, and admission reads
# the scan's age from this file.
"${image[@]}" --scanners vuln --format cosign-vuln --output "$out/vuln.json"
"${image[@]}" --skip-db-update --format cyclonedx --output "$out/sbom.cdx.json"
# A third run, so that the attested result lists every finding, not only the blocking ones.
"${image[@]}" --skip-db-update --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1
