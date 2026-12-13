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

@test "the Access application allows only the account's one-time PIN login method, looked up by its type, and refuses to apply without one" {
  grep -qE '^data "cloudflare_zero_trust_access_identity_providers" "account" \{$' infra/modules/tunnel/main.tf
  grep -qE '^ +one_time_pin_idp += one\(\[for idp in data\.cloudflare_zero_trust_access_identity_providers\.account\.result : idp\.id if idp\.type == "onetimepin"\]\)$' infra/modules/tunnel/main.tf
  grep -qE '^ +allowed_idps += \[local\.one_time_pin_idp\]$' infra/modules/tunnel/main.tf
  grep -qE '^ +condition += local\.one_time_pin_idp != null$' infra/modules/tunnel/main.tf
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

@test "every manifest under platform/ingress is part of the layer" {
  local file
  for file in $(cd platform/ingress && find . -name '*.yaml' ! -name kustomization.yaml | sed 's|^\./||' | sort); do
    [[ "$(yq ".resources | contains([\"$file\"])" platform/ingress/kustomization.yaml)" == true ]] || {
      echo "not in platform/ingress/kustomization.yaml: $file" >&2
      return 1
    }
  done
}

flux_web_yq() {
  yq ea "$@" platform/ingress/flux-web/*.yaml
}

flux_web_json() {
  yq ea -o json -I 0 '[.]' platform/ingress/flux-web/*.yaml
}

gateway_json() {
  yq ea -o json -I 0 '[.]' "$GATEWAY_DIR"/*.yaml
}

FLUX_WEB_RELEASE='select(.kind == "HelmRelease" and .metadata.name == "flux-web")'

@test "the flux-web namespace is a platform namespace at PSA restricted, enrolled in ambient" {
  [[ "$(flux_web_yq -o json -I 0 'select(.kind == "Namespace") | [.metadata.name, .metadata.labels]')" == \
    '["flux-web",{"pod-security.kubernetes.io/enforce":"restricted","pod-security.kubernetes.io/enforce-version":"latest","k8s-hardening-test/namespace-type":"platform","k8s-hardening-test/owner":"platform-engineering","istio.io/dataplane-mode":"ambient"}]' ]]
}

@test "the UI comes from the Flux Operator's own chart, at the version the flux unit installs, verified the same way" {
  local chart
  chart=$(flux_web_yq "$FLUX_WEB_RELEASE | .spec.chartRef.name")
  [[ "$(flux_web_yq "$FLUX_WEB_RELEASE | .spec.chartRef.kind")" == OCIRepository ]]
  [[ "$(flux_web_yq -o json -I 0 "select(.kind == \"OCIRepository\" and .metadata.name == \"$chart\") | [.metadata.namespace, .spec]")" == \
    "[\"flux-web\",$(yq -o json -I 0 '.spec' clusters/sandbox/flux/ocirepository.yaml)]" ]]
  [[ "$(yq '.spec.verify.provider' clusters/sandbox/flux/ocirepository.yaml)" == cosign ]]
  [[ "$(flux_web_yq "select(.kind == \"OCIRepository\") | .spec.ref.tag")" == \
    "$(sed -n '/^variable "operator_chart_version"/,/^}/s/^ *default *= *"\(.*\)"$/\1/p' infra/modules/flux/variables.tf)" ]]
}

@test "the UI release runs the web server alone, without the chart's CRDs, network policy or web roles" {
  [[ "$(flux_web_yq -o json -I 0 "$FLUX_WEB_RELEASE | .spec.values | [.fullnameOverride, .installCRDs, .web.enabled // true, .web.serverOnly, .web.networkPolicy.create, .web.rbac.createRoles]")" == \
    '["flux-web",false,true,true,false,false]' ]]
}

@test "the UI reads as an explicit anonymous identity, which may read Flux's API groups and nothing else" {
  local auth group reader
  auth=$(flux_web_yq -o json -I 0 "$FLUX_WEB_RELEASE | .spec.values.web.config.authentication")
  [[ "$(jq -r '.type' <<<"$auth")" == Anonymous ]]
  [[ -n "$(jq -r '.anonymous.username // ""' <<<"$auth")" ]]
  group=$(jq -r '.anonymous.groups | if length == 1 then .[0] else error("one group expected") end' <<<"$auth")
  reader=$(flux_web_yq "select(.kind == \"ClusterRoleBinding\" and (.subjects | any_c(.kind == \"Group\" and .name == \"$group\"))) | .roleRef.name")
  [[ -n "$reader" ]]
  [[ "$(flux_web_yq -o json -I 0 "select(.kind == \"ClusterRole\" and .metadata.name == \"$reader\") | .rules")" == \
    '[{"apiGroups":["fluxcd.controlplane.io","source.toolkit.fluxcd.io","kustomize.toolkit.fluxcd.io","helm.toolkit.fluxcd.io","notification.toolkit.fluxcd.io"],"resources":["*"],"verbs":["get","list","watch"]}]' ]]
  [[ "$(flux_web_yq "select(.kind == \"RoleBinding\" or .kind == \"ClusterRoleBinding\") | .subjects[] | select(.kind != \"ServiceAccount\") | .name")" == "$group" ]]
}

@test "Flux's API groups are listed once: the server's account reads them through the UI's reader role" {
  local group reader
  group=$(flux_web_yq "$FLUX_WEB_RELEASE | .spec.values.web.config.authentication.anonymous.groups[0]")
  reader=$(flux_web_yq "select(.kind == \"ClusterRoleBinding\" and (.subjects | any_c(.kind == \"Group\" and .name == \"$group\"))) | .roleRef.name")
  [[ "$(flux_web_yq -o json -I 0 "select(.kind == \"ClusterRoleBinding\" and .roleRef.name == \"$reader\") | [.subjects[] | .kind + \"/\" + (.namespace // \"\") + \"/\" + .name] | sort")" == \
    "[\"Group//$group\",\"ServiceAccount/flux-web/$(flux_web_yq "$FLUX_WEB_RELEASE | .spec.values.fullnameOverride")\"]" ]]
  [[ "$(grep -c -E '^ +- fluxcd\.controlplane\.io$' platform/ingress/flux-web/rbac.yaml)" -eq 1 ]]
}

@test "the server's own cluster-wide reads are list and watch only, as the audit log showed" {
  [[ "$(flux_web_yq -o json -I 0 'select(.kind == "ClusterRole" and .metadata.name == "k8sht:flux-web-server") | [.rules[] | select(.verbs[0] != "impersonate")]')" == \
    '[{"apiGroups":["apiextensions.k8s.io"],"resources":["customresourcedefinitions"],"verbs":["list","watch"]},{"apiGroups":[""],"resources":["namespaces","nodes","pods"],"verbs":["list","watch"]},{"apiGroups":["batch"],"resources":["jobs"],"verbs":["list","watch"]}]' ]]
}

@test "the post-renderer deletes the chart's view role and its binding, which let the server impersonate anyone" {
  local name patches
  name=$(flux_web_yq "$FLUX_WEB_RELEASE | .spec.values.fullnameOverride")
  patches=$(flux_web_yq -o json -I 0 "$FLUX_WEB_RELEASE | [.spec.postRenderers[].kustomize.patches[]]")
  for kind_name in "ClusterRole $name-view" "ClusterRoleBinding $name"; do
    read -r kind object <<<"$kind_name"
    [[ "$(jq -r --arg kind "$kind" --arg name "$object" '[.[] | select(.target.kind == $kind and .target.name == $name) | .patch] | if length == 1 then .[0] else error("one patch expected") end' <<<"$patches" |
      yq -o json -I 0 '[."$patch", .kind, .metadata.name]')" == "[\"delete\",\"$kind\",\"$object\"]" ]]
  done
}

@test "the post-renderer points the server at flux-system as Flux's namespace, not its own" {
  local name patch
  name=$(flux_web_yq "$FLUX_WEB_RELEASE | .spec.values.fullnameOverride")
  patch=$(flux_web_yq "$FLUX_WEB_RELEASE | .spec.postRenderers[].kustomize.patches[] | select(.target.kind == \"Deployment\" and .target.name == \"$name\") | .patch")
  [[ "$(yq -o json -I 0 '.spec.template.spec.containers[] | select(.name == "manager") | .env[] | select(.name == "RUNTIME_NAMESPACE")' <<<"$patch")" == \
    '{"name":"RUNTIME_NAMESPACE","value":"flux-system","valueFrom":null}' ]]
}

@test "the server's own account impersonates only the anonymous identity and reads no Secret or ConfigMap" {
  local name auth rules
  name=$(flux_web_yq "$FLUX_WEB_RELEASE | .spec.values.fullnameOverride")
  auth=$(flux_web_yq -o json -I 0 "$FLUX_WEB_RELEASE | .spec.values.web.config.authentication.anonymous")
  rules=$(flux_web_json | jq -c --arg name "$name" '
    . as $all
    | [.[] | select(.kind == "ClusterRoleBinding" or .kind == "RoleBinding")
        | select(any(.subjects[]; .kind == "ServiceAccount" and .name == $name and .namespace == "flux-web"))
        | {kind: .roleRef.kind, name: .roleRef.name, namespace: .metadata.namespace}] as $roles
    | [$all[] | select(. as $role | any($roles[]; .kind == $role.kind and .name == $role.metadata.name
                                            and (.kind == "ClusterRole" or .namespace == $role.metadata.namespace)))
        | .rules[]]')
  [[ "$(jq 'length' <<<"$rules")" -gt 0 ]]
  [[ "$(jq -c '[.[] | select(.verbs | index("impersonate")) | {resources, resourceNames, verbs}] | sort_by(.resources)' <<<"$rules")" == \
    "$(jq -c '[{resources: ["groups"], resourceNames: .groups, verbs: ["impersonate"]}, {resources: ["users"], resourceNames: [.username], verbs: ["impersonate"]}]' <<<"$auth")" ]]
  [[ "$(jq -c '[.[] | select(.verbs | index("impersonate") | not) | .verbs[]] | unique' <<<"$rules")" == '["get","list","watch"]' ]]
  [[ "$(jq -c '[.[] | select(.resources | index("secrets") or index("configmaps"))]' <<<"$rules")" == '[]' ]]
  [[ "$(jq -c '[.[] | select((.resources | index("*")) and (.apiGroups | any(endswith("fluxcd.io") or endswith("fluxcd.controlplane.io")) | not))]' <<<"$rules")" == '[]' ]]
  [[ "$(jq -c '[.[] | select(.apiGroups | index("*"))]' <<<"$rules")" == '[]' ]]
}

@test "the HTTPRoute names the Gateway's flux listener and its hostname, and sends to the UI port of the chart's Service" {
  local route listener
  route=$(flux_web_yq -o json -I 0 'select(.kind == "HTTPRoute")')
  listener=$(gateway_json | jq -c '.[] | select(.kind == "Gateway") | {namespace: .metadata.namespace, name: .metadata.name, listener: (.spec.listeners[] | select(.name == "flux"))}')
  [[ "$(jq -c '.spec.parentRefs' <<<"$route")" == \
    "$(jq -c '[{group: "gateway.networking.k8s.io", kind: "Gateway", namespace, name, sectionName: .listener.name}]' <<<"$listener")" ]]
  [[ "$(jq -c '.spec.hostnames' <<<"$route")" == "$(jq -c '[.listener.hostname]' <<<"$listener")" ]]
  [[ "$(jq -c '.spec.rules' <<<"$route")" == \
    "[{\"backendRefs\":[{\"kind\":\"Service\",\"name\":\"$(flux_web_yq "$FLUX_WEB_RELEASE | .spec.values.fullnameOverride")\",\"port\":9080}]}]" ]]
}

@test "the mesh admits only the Gateway's identity to flux-web, on the UI port alone" {
  local gateway
  gateway=$(gateway_yq 'select(.kind == "Gateway") | "cluster.local/ns/" + .metadata.namespace + "/sa/" + .metadata.name + "-istio"')
  [[ "$(flux_web_json | jq -c '[.[] | select(.kind == "AuthorizationPolicy") | {namespace: .metadata.namespace, spec}]')" == \
    "[{\"namespace\":\"flux-web\",\"spec\":{\"action\":\"ALLOW\",\"rules\":[{\"from\":[{\"source\":{\"principals\":[\"$gateway\"]}}],\"to\":[{\"operation\":{\"ports\":[\"$(flux_web_yq 'select(.kind == "HTTPRoute") | .spec.rules[0].backendRefs[0].port')\"]}}]}]}}]" ]]
}

@test "the UI pod admits only the Gateway's pods, on the mesh port the Gateway's egress opens" {
  local gateway_peer gateway_port
  gateway_peer=$(gateway_json | jq -c '.[] | select(.kind == "Gateway") | {namespaceSelector: {matchLabels: {"kubernetes.io/metadata.name": .metadata.namespace}}, podSelector: {matchLabels: {"gateway.networking.k8s.io/gateway-name": .metadata.name}}}')
  gateway_port=$(gateway_json | jq -c '.[] | select(.kind == "NetworkPolicy" and (.spec.policyTypes | index("Egress"))) | .spec.egress[] | select(any(.to[]; .namespaceSelector.matchLabels["kubernetes.io/metadata.name"] == "flux-web")) | .ports')
  [[ "$gateway_port" == '[{"protocol":"TCP","port":15008}]' ]]
  [[ "$(flux_web_json | jq -c '[.[] | select(.kind == "NetworkPolicy" and (.spec.policyTypes | index("Ingress"))) | {pods: .spec.podSelector, ingress: .spec.ingress}] | sort_by(.pods | length)')" == \
    "[{\"pods\":{},\"ingress\":[{\"from\":[{\"ipBlock\":{\"cidr\":\"169.254.7.127/32\"}}],\"ports\":[{\"protocol\":\"TCP\",\"port\":8081}]}]},{\"pods\":{\"matchLabels\":{\"app.kubernetes.io/instance\":\"flux-web\"}},\"ingress\":[{\"from\":[$gateway_peer],\"ports\":$gateway_port}]}]" ]]
}

@test "the UI pod sends only to the API server, on 443" {
  # shellcheck disable=SC2016
  [[ "$(flux_web_json | jq -c '[.[] | select(.kind == "NetworkPolicy" and (.spec.policyTypes | index("Egress"))) | {pods: .spec.podSelector, egress: .spec.egress}]')" == \
    '[{"pods":{"matchLabels":{"app.kubernetes.io/instance":"flux-web"}},"egress":[{"to":[{"ipBlock":{"cidr":"${api_server_cidr_a}"}},{"ipBlock":{"cidr":"${api_server_cidr_b}"}},{"ipBlock":{"cidr":"${kubernetes_service_cidr}"}}],"ports":[{"protocol":"TCP","port":443}]}]}]' ]]
}

@test "the Flux Operator serves no UI, in the bootstrap's chart values and in the release that takes it over" {
  [[ "$(yq '.spec.values.web.enabled' clusters/sandbox/flux/helmrelease.yaml)" == false ]]
  grep -qE '^ +web += \{ enabled = false \}$' infra/modules/flux/main.tf
}

@test "every Access policy admits only the owner's email from a workstation address" {
  local policies
  policies=$(grep -cE '^resource "cloudflare_zero_trust_access_policy"' infra/modules/tunnel/main.tf)
  ((policies == 2))
  [[ "$(grep -cE '^  include = \[\{ email = \{ email = var\.owner_email \} \}\]$' infra/modules/tunnel/main.tf)" == "$policies" ]]
  grep -qE '^  require = \[\{ ip = \{ ip = "\$\{var\.workstation_ip\}/32" \} \}\]$' infra/modules/tunnel/main.tf
  grep -qE '^  require = \[\{ ip = \{ ip = "\$\{var\.workstation_ipv6_prefix\}::/64" \} \}\]$' infra/modules/tunnel/main.tf
  run ! grep -E 'decision += "(bypass|non_identity)"' infra/modules/tunnel/main.tf
}
