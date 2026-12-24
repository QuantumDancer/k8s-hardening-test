#!/usr/bin/env bats
# Kyverno's reports controller does not pick up a kind installed after the policy that matches it,
# so cert-manager's CRDs are a layer of their own before `kyverno` (ADR 0007, #193).
#
# Controls: OWASP-K8S-2025 K04

bats_require_minimum_version 1.5.0

setup() {
  cd "$BATS_TEST_DIRNAME/.." || exit
  CRDS=platform/cert-manager-crds/cert-manager.crds.yaml
}

chart_version() {
  awk '$1 == "tag:" { sub(/^v/, "", $2); print $2; exit }' platform/platform-services/cert-manager/ocirepository.yaml
}

@test "kyverno waits for the layer that ships the cert-manager kinds its policies match" {
  grep -A2 '^  dependsOn:' clusters/sandbox/kyverno.yaml | grep -qx '    - name: cert-manager-crds'
  grep -qx '  path: ./platform/cert-manager-crds' clusters/sandbox/cert-manager-crds.yaml
  grep -qx '  deletionPolicy: WaitForTermination' clusters/sandbox/cert-manager-crds.yaml
  grep -qx '  wait: true' clusters/sandbox/cert-manager-crds.yaml
  rendered=$(kubectl kustomize platform/cert-manager-crds)
  grep -qx '  name: certificates.cert-manager.io' <<<"$rendered"
  grep -qx '  name: certificaterequests.cert-manager.io' <<<"$rendered"
}

@test "the session's layers are the ones clusters/sandbox declares" {
  # shellcheck source=scripts/session-lib.sh
  source scripts/session-lib.sh
  declared=$(kubectl kustomize clusters/sandbox | awk '
    /^kind: / { kustomization = ($2 == "Kustomization") }
    kustomization && /^  name: / { print $2; kustomization = 0 }' | grep -vx flux | sort)
  [[ "$(printf '%s\n' "${session_flux_layers[@]}" | sort)" == "$declared" ]]
}

@test "the chart installs no CRDs, so that only the layer owns them" {
  [[ "$(grep -A1 '^    crds:$' platform/platform-services/cert-manager/helmrelease.yaml)" == $'    crds:\n      enabled: false' ]]
}

@test "the vendored CRDs are of the chart's version" {
  version=$(chart_version)
  [[ -n "$version" ]]
  [ "$(awk '$2 == "cert-manager-version:" { print $3 }' "$CRDS")" = "v$version" ]
  [ "$(grep -oE 'app.kubernetes.io/version: "[^"]+"' "$CRDS" | sort -u)" = "app.kubernetes.io/version: \"v$version\"" ]
}

@test "Renovate watches the version marker of the vendored CRDs" {
  grep -qF 'managerFilePatterns: ["/^platform/cert-manager-crds/cert-manager\\.crds\\.yaml$/"]' renovate.json5
  grep -qx '# renovate: datasource=github-releases depName=cert-manager/cert-manager' "$CRDS"
  grep -qx "# cert-manager-version: v$(chart_version)" "$CRDS"
}
