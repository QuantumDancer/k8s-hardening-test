#!/usr/bin/env bash
# Usage: image-build.sh <source-dir> <layout-dir>
# Controls: OWASP-K8S-2025 K04
set -euo pipefail

source=${1:?usage: image-build.sh <source-dir> <layout-dir>}
layout=${2:?usage: image-build.sh <source-dir> <layout-dir>}

# renovate: datasource=docker depName=moby/buildkit
buildkit=v0.35.2@sha256:806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c

# The default `docker` driver has no OCI exporter.
builder="image-build-$$"
docker buildx create --name "$builder" --driver docker-container --driver-opt "image=moby/buildkit:$buildkit" >/dev/null
trap 'docker buildx rm "$builder" >/dev/null' EXIT

# Provenance and SBOM off: either one wraps the image in an index, and the attestations are made
# by the pipeline (ADR 0012).
docker buildx build --builder "$builder" --platform linux/amd64 --provenance=false --sbom=false \
  --output "type=oci,tar=false,dest=$layout" "$source"
