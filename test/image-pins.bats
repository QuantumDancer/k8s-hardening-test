#!/usr/bin/env bats
bats_require_minimum_version 1.5.0

ROOT="$BATS_TEST_DIRNAME/.."

pins() {
  "$ROOT/scripts/admission-check.sh" --list-platform-images
}

chart_version() {
  awk -v name="$2" '$1 == "name:" { found = ($2 == name) } found && $1 == "tag:" { sub(/^v/, "", $2); print $2; exit }' "$1"
}

@test "every image of the Istio, cert-manager and Flux Operator charts is pinned by digest" {
  [ "$(pins | sed 's/:.*//')" = "docker.io/istio/install-cni
docker.io/istio/pilot
docker.io/istio/proxyv2
docker.io/istio/ztunnel
ghcr.io/controlplaneio-fluxcd/flux-operator
quay.io/jetstack/cert-manager-acmesolver
quay.io/jetstack/cert-manager-cainjector
quay.io/jetstack/cert-manager-controller
quay.io/jetstack/cert-manager-startupapicheck
quay.io/jetstack/cert-manager-webhook" ]
  run ! grep -vE '^[^:]+:[^@]+@sha256:[0-9a-f]{64}$' <(pins)
}

@test "each pinned image is of its chart's version, so a chart bump cannot leave the old image behind" {
  local istio cert_manager flux
  istio=$(chart_version "$ROOT/platform/platform-services/istio/ocirepository.yaml" istiod)
  cert_manager=$(chart_version "$ROOT/platform/platform-services/cert-manager/ocirepository.yaml" cert-manager)
  flux=$(chart_version "$ROOT/platform/ingress/flux-web/ocirepository.yaml" flux-operator)
  [[ -n $istio && -n $cert_manager && -n $flux ]]
  [ "$(pins | grep '^docker.io/istio/' | sed 's/@.*//; s/.*://' | sort -u)" = "$istio-distroless" ]
  [ "$(pins | grep '^quay.io/jetstack/' | sed 's/@.*//; s/.*://' | sort -u)" = "v$cert_manager" ]
  [ "$(pins | grep '^ghcr.io/' | sed 's/@.*//; s/.*://')" = "v$flux" ]
}
