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
  GATEWAY_DIR=platform/ingress/gateway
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
  run ! grep -rE '^kind: Namespace$' platform/ingress/cloudflared
  run ! grep -rE '^  name: cloudflared$' platform/ingress/gateway/namespace.yaml
  run ! grep -rE '^  name: tunnel-token$' platform clusters
}

gateway_yq() {
  yq ea "$@" "$GATEWAY_DIR"/*.yaml
}

published_hostnames() {
  sed -n '/^variable "hostnames"/,/^}/s/^ *default *= *\[\(.*\)\]$/\1/p' infra/modules/tunnel/variables.tf | tr -d '" ' | tr ',' '\n'
}

@test "the Gateway is the Service the tunnel routes to, generated as ClusterIP so that Auto Mode creates no load balancer" {
  local url host port
  url=$(sed -n '/^variable "gateway_service_url"/,/^}/s/^ *default *= *"\(.*\)"$/\1/p' infra/modules/tunnel/variables.tf)
  host=${url#https://}
  port=${host##*:}
  host=${host%:*}
  [[ "$(gateway_yq 'select(.kind == "Gateway") | .metadata.name + "-" + .spec.gatewayClassName + "." + .metadata.namespace + ".svc.cluster.local"')" == "$host" ]]
  [[ "$(gateway_yq 'select(.kind == "Gateway") | .metadata.annotations["networking.istio.io/service-type"]')" == ClusterIP ]]
  [[ "$(gateway_yq 'select(.kind == "Gateway") | [.spec.listeners[].port] | unique | .[]')" == "$port" ]]
}

@test "each published hostname has its own HTTPS listener, terminating TLS with a certificate for that name alone from the ingress CA" {
  local hosts host listener secret
  hosts=$(published_hostnames)
  [[ "$(wc -l <<<"$hosts")" -eq 2 ]]
  [[ "$(gateway_yq 'select(.kind == "Gateway") | .spec.listeners | length')" -eq "$(wc -l <<<"$hosts")" ]]
  for host in $hosts; do
    listener="select(.kind == \"Gateway\") | .spec.listeners[] | select(.hostname == \"$host.\${test_domain}\")"
    [[ "$(gateway_yq "$listener | [.protocol, .tls.mode, (.tls.certificateRefs | length), (.tls.certificateRefs[0].kind // \"Secret\")] | join(\" \")")" == "HTTPS Terminate 1 Secret" ]]
    secret=$(gateway_yq "$listener | .tls.certificateRefs[0].name")
    [[ "$(gateway_yq -o json -I 0 "select(.kind == \"Certificate\" and .spec.secretName == \"$secret\") | [.metadata.namespace, .spec.issuerRef.kind, .spec.issuerRef.name, .spec.dnsNames, .spec.usages, .spec.isCA // false]")" == \
      "[\"gateway\",\"ClusterIssuer\",\"ingress-ca\",[\"$host.\${test_domain}\"],[\"digital signature\",\"server auth\"],false]" ]]
  done
}

@test "each listener admits routes from exactly one namespace, by the name label the API server sets" {
  [[ "$(gateway_yq -o json -I 0 'select(.kind == "Gateway") | [.spec.listeners[] | {"host": (.hostname | sub("\..*$"; "")), "routes": .allowedRoutes}] | sort_by(.host)')" == \
    '[{"host":"flux","routes":{"namespaces":{"from":"Selector","selector":{"matchLabels":{"kubernetes.io/metadata.name":"flux-web"}}}}},{"host":"storefront","routes":{"namespaces":{"from":"Selector","selector":{"matchLabels":{"kubernetes.io/metadata.name":"storefront"}}}}}]' ]]
}

@test "the Gateway requests no client certificate, which cloudflared cannot present" {
  [[ "$(gateway_yq 'select(.kind == "Gateway") | .spec.tls.frontend')" == null ]]
}

@test "the generated Gateway pod gets seccomp RuntimeDefault, one replica and the platform pool through its parametersRef overlay" {
  local ref overlay
  ref=$(gateway_yq -o json -I 0 'select(.kind == "Gateway") | .spec.infrastructure.parametersRef')
  [[ "$(jq -r '[.group, .kind] | join("/")' <<<"$ref")" == /ConfigMap ]]
  overlay=$(gateway_yq "select(.kind == \"ConfigMap\" and .metadata.name == \"$(jq -r .name <<<"$ref")\" and .metadata.namespace == \"gateway\") | .data.deployment")
  [[ -n "$overlay" ]]
  [[ "$(yq '.spec.replicas' <<<"$overlay")" == 1 ]]
  [[ "$(yq '.spec.template.spec.securityContext.seccompProfile.type' <<<"$overlay")" == RuntimeDefault ]]
  [[ "$(yq '.spec.template.spec.nodeSelector["karpenter.sh/nodepool"]' <<<"$overlay")" == platform ]]
  [[ "$(yq -o json -I 0 '.spec.template.spec.tolerations' <<<"$overlay")" == \
    '[{"key":"k8s-hardening-test/pool","operator":"Equal","value":"platform","effect":"NoSchedule"}]' ]]
}

@test "the gateway namespace is a platform namespace at PSA restricted, enrolled in ambient" {
  [[ "$(gateway_yq -o json -I 0 'select(.kind == "Namespace") | [.metadata.name, .metadata.labels]')" == \
    '["gateway",{"pod-security.kubernetes.io/enforce":"restricted","pod-security.kubernetes.io/enforce-version":"latest","k8s-hardening-test/namespace-type":"platform","k8s-hardening-test/owner":"platform-engineering","istio.io/dataplane-mode":"ambient"}]' ]]
}

@test "the Gateway pod admits only cloudflared, on the port cloudflared's egress opens to the Gateway's pods" {
  local cloudflared_egress gateway_label
  cloudflared_egress='select(.kind == "NetworkPolicy" and .metadata.name == "cloudflared-gateway") | .spec.egress[0]'
  gateway_label="gateway.networking.k8s.io/gateway-name: $(gateway_yq 'select(.kind == "Gateway") | .metadata.name')"
  [[ "$(yq -o json -I 0 "$cloudflared_egress | .to[0].podSelector.matchLabels" platform/ingress/cloudflared/networkpolicy.yaml)" == \
    "$(yq -o json -I 0 <<<"$gateway_label")" ]]
  [[ "$(gateway_yq -o json -I 0 'select(.kind == "NetworkPolicy") | select(.spec.policyTypes[] == "Ingress") | [.spec.podSelector.matchLabels, .spec.ingress]')" == \
    "[$(yq -o json -I 0 <<<"$gateway_label"),[{\"from\":[{\"namespaceSelector\":{\"matchLabels\":{\"kubernetes.io/metadata.name\":\"cloudflared\"}},\"podSelector\":{\"matchLabels\":{\"app.kubernetes.io/name\":\"cloudflared\"}}}],\"ports\":$(yq -o json -I 0 "$cloudflared_egress | .ports" platform/ingress/cloudflared/networkpolicy.yaml)}]]" ]]
}

@test "the Gateway pod reaches istiod for its configuration, and the published namespaces on the mesh port only" {
  [[ "$(gateway_yq -o json -I 0 'select(.kind == "NetworkPolicy") | select(.spec.policyTypes[] == "Egress") | .spec.egress')" == \
    '[{"to":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"istio-system"}},"podSelector":{"matchLabels":{"app":"istiod"}}}],"ports":[{"protocol":"TCP","port":15012}]},{"to":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"flux-web"}}},{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"storefront"}}}],"ports":[{"protocol":"TCP","port":15008}]}]' ]]
}
