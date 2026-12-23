#!/usr/bin/env bash
# Usage: layout-digest.sh <layout-dir>
# An index in place of the manifest means the build wrapped the image, and a scan or signature
# would then not be about the image.
# Controls: OWASP-K8S-2025 K04
set -euo pipefail

jq -er '
  if (.manifests | length) == 1 and .manifests[0].mediaType == "application/vnd.oci.image.manifest.v1+json"
  then .manifests[0].digest
  else error("the layout does not hold exactly one image manifest")
  end' "${1:?usage: layout-digest.sh <layout-dir>}/index.json"
