#!/usr/bin/env bats
# What the rendered `tenants` layer gives each team namespace (ADR 0006).
#
# Controls: CIS-EKSAM-1.1.0 4.1.5, CIS-EKSAM-1.1.0 4.1.6, CIS-EKSAM-1.1.0 4.5.1

bats_require_minimum_version 1.5.0

setup() {
  cd "$BATS_TEST_DIRNAME/.." || exit
  DOCS="$BATS_TEST_TMPDIR/docs"
  mkdir -p "$DOCS"
  kubectl kustomize platform/tenants |
    awk -v dir="$DOCS" 'BEGIN { n = 0 } /^---$/ { n++; next } { print > (dir "/" n ".yaml") }'
}

# The file of the object `kind name namespace` (a Namespace has no namespace: pass its own name).
doc() {
  local file
  for file in "$DOCS"/*.yaml; do
    if grep -qx "kind: $1" "$file" && grep -qx "  name: $2" "$file" && grep -qx "  namespace: ${3:-$2}" "$file"; then
      printf '%s' "$file"
      return
    fi
  done
  echo "no $1 $2 in $3" >&2
  return 1
}

namespace_doc() {
  local file
  for file in "$DOCS"/*.yaml; do
    if grep -qx 'kind: Namespace' "$file" && grep -qx "  name: $1" "$file"; then
      printf '%s' "$file"
      return
    fi
  done
  return 1
}

@test "each team namespace carries the same quota, with no volume claims and no exposed Services" {
  for team in storefront payments; do
    quota=$(doc ResourceQuota platform-quota "$team")
    for line in 'requests.cpu: "4"' 'requests.memory: 8Gi' 'limits.memory: 16Gi' 'persistentvolumeclaims: "0"' \
      'services.loadbalancers: "0"' 'services.nodeports: "0"'; do
      grep -qx "    $line" "$quota"
    done
  done
  diff <(grep -v namespace: "$(doc ResourceQuota platform-quota storefront)") \
    <(grep -v namespace: "$(doc ResourceQuota platform-quota payments)")
}

@test "the LimitRange has only Pod items, because a Container item would default and so mutate pods" {
  for team in storefront payments; do
    limits=$(doc LimitRange platform-limits "$team")
    [[ "$(grep -c 'type:' "$limits")" -eq 1 ]]
    grep -qx '    type: Pod' "$limits"
    grep -qx '      memory: 2Gi' "$limits"
    grep -qx '      cpu: 10m' "$limits"
    grep -qx '      memory: 16Mi' "$limits"
    [[ "$(grep -c 'cpu:' "$limits")" -eq 1 ]]
  done
}

@test "each team's default ServiceAccount has its token off and is kept when Flux prunes" {
  for team in storefront payments; do
    account=$(doc ServiceAccount default "$team")
    grep -qx 'automountServiceAccountToken: false' "$account"
    grep -qx '    kustomize.toolkit.fluxcd.io/prune: disabled' "$account"
  done
}

@test "the lead and the developer are bound by RoleBinding in their own namespace, never cluster-wide" {
  run ! grep -l 'kind: ClusterRoleBinding' "$DOCS"/*.yaml
  for team in storefront payments; do
    lead=$(doc RoleBinding platform-team-lead "$team")
    developer=$(doc RoleBinding platform-team-developer "$team")
    grep -qx '  name: k8sht:team-lead' "$lead"
    grep -qx "  name: k8sht:$team:lead" "$lead"
    grep -qx '  name: k8sht:team-developer' "$developer"
    grep -qx "  name: k8sht:$team:developer" "$developer"
  done
}

@test "a team namespace is owned by its team, and only payments has the Pod Identity opt-in" {
  for team in storefront payments; do
    grep -qx "    k8s-hardening-test/owner: $team" "$(namespace_doc "$team")"
  done
  grep -qx '    k8s-hardening-test/pod-identity: enabled' "$(namespace_doc payments)"
  run ! grep -q pod-identity "$(namespace_doc storefront)"
}

@test "each team namespace keeps the network and mesh defaults" {
  for team in storefront payments; do
    doc NetworkPolicy platform-default-deny "$team" >/dev/null
    doc NetworkPolicy platform-mesh-probes "$team" >/dev/null
    doc AuthorizationPolicy platform-allow-nothing "$team" >/dev/null
  done
}
