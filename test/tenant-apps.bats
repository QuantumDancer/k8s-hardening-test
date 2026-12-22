#!/usr/bin/env bats
# shellcheck disable=SC2016
# What the rendered `tenant-apps` layer gives each team: one Argo CD Application (ADR 0006). It is its
# own layer so that stop.sh deletes it while the `tenants` layer's AppProjects, cluster Secret,
# `argocd-cm` and deploy RoleBindings still exist: the Application's finalizer needs all four to empty
# the team namespace (seen live on 2026-12-22, when one layer held them and the finalizers hung).
#
# Controls: OWASP-K8S-2025 K01, OWASP-K8S-2025 K02

bats_require_minimum_version 1.5.0

setup() {
  cd "$BATS_TEST_DIRNAME/.." || exit
  RENDERED="$BATS_TEST_TMPDIR/rendered.yaml"
  kubectl kustomize platform/tenant-apps >"$RENDERED"
}

@test "each team's Application follows the branch tag of its own artifact and syncs with prune and self-heal, without creating the namespace" {
  for team in storefront payments; do
    app="$BATS_TEST_TMPDIR/$team.yaml"
    yq "select(.kind == \"Application\" and .metadata.name == \"$team\")" "$RENDERED" >"$app"
    [[ "$(yq -r '.metadata.namespace' "$app")" == argocd ]]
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

@test "the layer holds the two Applications and nothing else" {
  [[ "$(grep -c '^kind:' "$RENDERED")" -eq 2 ]]
  [[ "$(grep -c '^kind: Application$' "$RENDERED")" -eq 2 ]]
}

@test "the tenants layer holds no Application, so deleting it never strands one" {
  run ! bash -c 'kubectl kustomize platform/tenants | grep -q "^kind: Application$"'
}

@test "the layer waits for tenants and for termination, with a timeout that covers the cascade" {
  layer=clusters/sandbox/tenant-apps.yaml
  [[ "$(grep -A3 '^  dependsOn:' "$layer" | grep -- '- name:')" == '    - name: tenants' ]]
  grep -qx '  deletionPolicy: WaitForTermination' "$layer"
  grep -qx '  prune: true' "$layer"
  grep -qx '  path: ./platform/tenant-apps' "$layer"
  grep -qx '  timeout: 10m' "$layer"
  grep -qx '        name: flux-runtime-info' "$layer"
}
