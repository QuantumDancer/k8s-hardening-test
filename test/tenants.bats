#!/usr/bin/env bats
# shellcheck disable=SC2016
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

@test "each team has an AppProject that admits only its own artifact, its own namespace and no cluster-scoped kind" {
  for team in storefront payments; do
    project=$(doc AppProject "$team" argocd)
    [[ "$(yq -r '.spec.sourceRepos | join(",")' "$project")" == "oci://ghcr.io/quantumdancer/k8s-hardening-test-team-$team" ]]
    [[ "$(yq -r '.spec.sourceNamespaces | join(",")' "$project")" == "argocd" ]]
    [[ "$(yq -r '.spec.destinations | length' "$project")" == 1 ]]
    [[ "$(yq -r '.spec.destinations[0].name' "$project")" == "in-cluster" ]]
    [[ "$(yq -r '.spec.destinations[0].namespace' "$project")" == "$team" ]]
    [[ "$(yq -r '.spec.clusterResourceWhitelist | length' "$project")" == 0 ]]
    [[ "$(yq -r '.spec.orphanedResources.warn' "$project")" == true ]]
  done
}

@test "the AppProject allowlist is ADR 0006's namespaced kinds, with no Secret, RBAC or Argo CD kind" {
  project=$(doc AppProject payments argocd)
  kinds=$(yq -r '.spec.namespaceResourceWhitelist[] | .group + "/" + .kind' "$project" | LC_ALL=C sort | tr '\n' ' ')
  [[ "$kinds" == "/ConfigMap /Service /ServiceAccount apps/Deployment apps/StatefulSet autoscaling/HorizontalPodAutoscaler batch/CronJob batch/Job gateway.networking.k8s.io/HTTPRoute networking.k8s.aws/ApplicationNetworkPolicy policy/PodDisruptionBudget security.istio.io/AuthorizationPolicy " ]]
}

@test "the lead role restarts and sheds Pods inside its project, bound to the lead group and platform engineering" {
  for team in storefront payments; do
    project=$(doc AppProject "$team" argocd)
    [[ "$(yq -r '.spec.roles[] | select(.name == "lead") | .groups | join(",")' "$project")" == '${group_id_'"$team"'_lead},${group_id_platform_engineer}' ]]
    policies=$(yq -r '.spec.roles[] | select(.name == "lead") | .policies[]' "$project")
    for action in get sync action/apps/Deployment/restart 'delete/*/Pod/*/*'; do
      grep -qxF "p, proj:$team:lead, applications, $action, $team/*, allow" <<<"$policies"
    done
    [[ "$(wc -l <<<"$policies")" -eq 4 ]]
  done
}

@test "the developer role only gets and syncs, bound to the developer group" {
  for team in storefront payments; do
    project=$(doc AppProject "$team" argocd)
    [[ "$(yq -r '.spec.roles[] | select(.name == "developer") | .groups | join(",")' "$project")" == '${group_id_'"$team"'_developer}' ]]
    policies=$(yq -r '.spec.roles[] | select(.name == "developer") | .policies[]' "$project")
    [[ "$policies" == "p, proj:$team:developer, applications, get, $team/*, allow"$'\n'"p, proj:$team:developer, applications, sync, $team/*, allow" ]]
  done
}

@test "IT security only reads each team's project, bound to the IT security group" {
  for team in storefront payments; do
    project=$(doc AppProject "$team" argocd)
    [[ "$(yq -r '.spec.roles[] | select(.name == "auditor") | .groups | join(",")' "$project")" == '${group_id_it_security}' ]]
    policies=$(yq -r '.spec.roles[] | select(.name == "auditor") | .policies[]' "$project")
    [[ "$policies" == "p, proj:$team:auditor, applications, get, $team/*, allow" ]]
  done
}

@test "each team's Application follows the branch tag of its own artifact and syncs with prune and self-heal, without creating the namespace" {
  for team in storefront payments; do
    app=$(doc Application "$team" argocd)
    [[ "$(yq -r '.spec.project' "$app")" == "$team" ]]
    [[ "$(yq -r '.spec.source.repoURL' "$app")" == "oci://ghcr.io/quantumdancer/k8s-hardening-test-team-$team" ]]
    [[ "$(yq -r '.spec.source.path' "$app")" == "." ]]
    [[ "$(yq -r '.spec.source.targetRevision' "$app")" == '${flux_sync_tag}' ]]
    [[ "$(yq -r '.spec.destination.name' "$app")" == "in-cluster" ]]
    [[ "$(yq -r '.spec.destination.namespace' "$app")" == "$team" ]]
    [[ "$(yq -r '.spec.syncPolicy.automated | [.prune, .selfHeal] | join(",")' "$app")" == "true,true" ]]
    [[ "$(yq -r '.metadata.finalizers | join(",")' "$app")" == "resources-finalizer.argocd.argoproj.io" ]]
    run ! grep -q CreateNamespace "$app"
  done
}

@test "the in-cluster registration names the cluster by ARN, written once" {
  secret=$(doc Secret in-cluster argocd)
  [[ "$(yq -r '.metadata.labels["argocd.argoproj.io/secret-type"]' "$secret")" == cluster ]]
  [[ "$(yq -r '.stringData.name' "$secret")" == in-cluster ]]
  [[ "$(yq -r '.stringData.server' "$secret")" == '${cluster_arn}' ]]
  [[ "$(grep -l 'kind: Secret' "$DOCS"/*.yaml | wc -l)" -eq 1 ]]
}

@test "the capability's controller watches only the kinds its RBAC lets it read" {
  cm=$(doc ConfigMap argocd-cm argocd)
  [[ "$(yq -r '.metadata.labels["app.kubernetes.io/part-of"]' "$cm")" == argocd ]]
  [[ "$(yq -r '.data["resource.respectRBAC"]' "$cm")" == normal ]]
}

@test "the capability can write the allowlisted kinds in each team namespace, bound by RoleBinding" {
  for team in storefront payments; do
    binding=$(doc RoleBinding platform-argocd-deploy "$team")
    [[ "$(yq -r '.roleRef.name' "$binding")" == k8sht:argocd-deploy ]]
    [[ "$(yq -r '.subjects[0].name' "$binding")" == '${argocd_capability_group}' ]]
  done
}
