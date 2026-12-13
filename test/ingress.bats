#!/usr/bin/env bats
# The tunnel token must reach `cloudflared` as a file: an environment variable or an argument is
# readable from the pod spec (ADR 0013). The ingress CA's path is named twice, in the Deployment
# and in the tunnel unit; if they drift apart, every route fails its TLS handshake (ADR 0018).
#
# Controls: CIS-EKSAM-1.1.0 4.4.1, OWASP-K8S-2025 K07, OWASP-K8S-2025 K08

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

@test "cloudflared mounts only the ingress CA certificate, no private key, at the path the tunnel routes name as ca_pool" {
  local ca_pool volume
  ca_pool=$(sed -n '/^variable "gateway_ca_pool"/,/^}/s/^ *default *= *"\(.*\)"$/\1/p' infra/modules/tunnel/variables.tf)
  [[ -n "$ca_pool" ]]
  volume=$(yq "$CONTAINER | .volumeMounts[] | select(.mountPath == \"$(dirname "$ca_pool")\") | .name" "$DEPLOYMENT")
  [[ -n "$volume" ]]
  [[ "$(yq "$CONTAINER | .volumeMounts[] | select(.name == \"$volume\") | .readOnly" "$DEPLOYMENT")" == true ]]
  [[ "$(yq -o json -I 0 "select(.kind == \"Deployment\") | .spec.template.spec.volumes[] | select(.name == \"$volume\") | .secret.items" "$DEPLOYMENT")" == \
    "[{\"key\":\"ca.crt\",\"path\":\"$(basename "$ca_pool")\"}]" ]]
}

@test "the Secret cloudflared takes the CA from holds a client-auth-only certificate of the ingress CA" {
  local secret
  secret=$(yq 'select(.kind == "Deployment") | .spec.template.spec.volumes[] | select(.secret.items[0].key == "ca.crt") | .secret.secretName' "$DEPLOYMENT")
  [[ -n "$secret" ]]
  [[ "$(yq -o json -I 0 "select(.kind == \"Certificate\" and .spec.secretName == \"$secret\") | [.metadata.namespace, .spec.issuerRef.kind, .spec.issuerRef.name, .spec.usages, .spec.isCA // false]" platform/ingress/cloudflared/certificate.yaml)" == \
    '["cloudflared","ClusterIssuer","ingress-ca",["digital signature","client auth"],false]' ]]
}

@test "the tunnel routes reach the Gateway over https and verify it against the CA by the public hostname" {
  grep -qE '^  default += "https://gateway-istio\.gateway\.svc\.cluster\.local:443"$' infra/modules/tunnel/variables.tf
  grep -qE '^ +ca_pool += var\.gateway_ca_pool$' infra/modules/tunnel/main.tf
  grep -qE '^ +match_sn_ito_host += true$' infra/modules/tunnel/main.tf
  run ! grep -E 'no_tls_verify += true' infra/modules/tunnel/main.tf
}

@test "the flux unit writes the token as a write-only Secret in the cloudflared namespace, which no layer declares" {
  grep -qE '^ +data_wo += \{$' infra/modules/flux/main.tf
  run ! grep -rE '^kind: Namespace$' platform/ingress
  run ! grep -rE '^  name: tunnel-token$' platform clusters
}
