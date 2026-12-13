#!/usr/bin/env bats
# The tunnel token must reach `cloudflared` as a file: an environment variable or an argument is
# readable from the pod spec (ADR 0013).
#
# Controls: CIS-EKSAM-1.1.0 4.4.1, OWASP-K8S-2025 K08

bats_require_minimum_version 1.5.0

setup() {
  cd "$BATS_TEST_DIRNAME/.." || exit
  DEPLOYMENT=platform/ingress/cloudflared/deployment.yaml
  CONTAINER='select(.kind == "Deployment") | .spec.template.spec.containers[0]'
}

@test "cloudflared reads the token from a mounted Secret file, not from the environment or an argument" {
  [[ "$(yq "$CONTAINER | .args | contains([\"--token-file\", \"/etc/cloudflared/token/token\"])" "$DEPLOYMENT")" == true ]]
  [[ "$(yq "$CONTAINER | (.args | map(select(. == \"--token\")) | length) + ((.env // []) | length) + ((.envFrom // []) | length)" "$DEPLOYMENT")" == 0 ]]
  [[ "$(yq "$CONTAINER | .volumeMounts[] | select(.mountPath == \"/etc/cloudflared/token\") | .readOnly" "$DEPLOYMENT")" == true ]]
  [[ "$(yq 'select(.kind == "Deployment") | .spec.template.spec.volumes[] | select(.name == "tunnel-token") | .secret.secretName' "$DEPLOYMENT")" == tunnel-token ]]
}

@test "the cloudflared image is pinned by tag and digest, and the binary never updates itself" {
  [[ "$(yq "$CONTAINER | .image" "$DEPLOYMENT")" =~ ^docker\.io/cloudflare/cloudflared:[0-9.]+@sha256:[0-9a-f]{64}$ ]]
  [[ "$(yq "$CONTAINER | .args | contains([\"--no-autoupdate\"])" "$DEPLOYMENT")" == true ]]
}

@test "the flux unit writes the token as a write-only Secret in the cloudflared namespace, which no layer declares" {
  grep -qE '^ +data_wo += \{$' infra/modules/flux/main.tf
  run ! grep -rE '^kind: Namespace$' platform/ingress
  run ! grep -rE '^  name: tunnel-token$' platform clusters
}
