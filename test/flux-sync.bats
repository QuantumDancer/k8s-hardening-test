#!/usr/bin/env bats
# `tofu console` could read the module's rendered FluxInstance, but it needs the providers
# downloaded, which CI does not do (mise-tasks/check/iac). So the two texts are compared.
#
# Controls: OWASP-K8S-2025 K04

bats_require_minimum_version 1.5.0

setup() {
  cd "$BATS_TEST_DIRNAME/.." || exit
  GIT_INSTANCE=clusters/sandbox/flux/fluxinstance.yaml
  MODULE=infra/modules/flux/main.tf
}

git_sync() {
  awk '/^  sync:/ { in_sync = 1; next } in_sync && /^  [a-z]/ { in_sync = 0 }
    in_sync && NF { gsub(/^ +/, ""); sub(/: /, " "); gsub(/[${}]/, ""); print }' "$GIT_INSTANCE"
}

module_sync() {
  awk '/^      sync = \{/ { in_sync = 1; next } in_sync && /^      \}/ { in_sync = 0 }
    in_sync && NF { gsub(/^ +/, ""); sub(/ *= */, " "); gsub(/"/, ""); sub(/^path var\.sync_path$/, "path flux_sync_path");
      gsub(/local\./, ""); print }' "$MODULE"
}

# The `verify` patch is the first entry of `kustomize.patches`, the scheduling patch the second.
git_patch() {
  awk -v want="$1" '/^      - patch: \|/ { n++; in_patch = (n == want); next }
    in_patch && /^        target:/ { in_patch = 0 }
    in_patch { gsub(/^ +/, ""); print }' "$GIT_INSTANCE"
}

module_patch() {
  awk -v want="$1" '/patch +=  *<<-EOT/ { n++; in_patch = (n == want); next } in_patch && /EOT/ { in_patch = 0 }
    in_patch { gsub(/^ +/, ""); gsub(/\$\{local\.flux_verify_subject\}/, "${flux_verify_subject}"); print }' "$MODULE"
}

@test "the two FluxInstances sync the same OCIRepository: kind, url, ref and path" {
  [[ -n "$(git_sync)" ]]
  [[ "$(git_sync)" == "$(module_sync)" ]]
  [[ "$(git_sync)" == *"kind OCIRepository"* ]]
}

@test "the two FluxInstances carry the same cosign verify patch" {
  [[ -n "$(git_patch 1)" ]]
  [[ "$(git_patch 1)" == "$(module_patch 1)" ]]
  [[ "$(git_patch 1)" == *"provider: cosign"* ]]
  [[ "$(git_patch 1)" == *'issuer: ^https://token\.actions\.githubusercontent\.com$'* ]]
}

@test "the two FluxInstances carry the same scheduling patch, which places Flux on the platform pool" {
  [[ -n "$(git_patch 2)" ]]
  [[ "$(git_patch 2)" == "$(module_patch 2)" ]]
  [[ "$(git_patch 2)" == *"karpenter.sh/nodepool: platform"* ]]
  [[ "$(git_patch 2)" == *"key: k8s-hardening-test/pool"* ]]
}

git_labels() {
  awk '/^  commonMetadata:/ { in_meta = 1; next } in_meta && /^  [a-z]/ { in_meta = 0 }
    in_meta && !/labels:/ && /: / { gsub(/^ +/, ""); sub(/: /, " "); print }' "$GIT_INSTANCE"
}

module_labels() {
  awk '/^  flux_system_labels = \{/ { in_labels = 1; next } in_labels && /^  \}/ { in_labels = 0 }
    in_labels && NF { gsub(/^ +/, ""); gsub(/"/, ""); sub(/ *= */, " "); print }' "$MODULE"
}

@test "the two FluxInstances label flux-system with the same labels" {
  [[ -n "$(git_labels)" ]]
  [[ "$(git_labels)" == "$(module_labels)" ]]
  [[ "$(git_labels)" == *"pod-security.kubernetes.io/enforce restricted"* ]]
  [[ "$(git_labels)" == *"k8s-hardening-test/namespace-type platform"* ]]
  [[ "$(git_labels)" == *"k8s-hardening-test/owner platform-engineering"* ]]
}

@test "flux-runtime-info carries every value the manifest in Git substitutes into the sync" {
  # The patterns are grep and tr arguments, not shell expansions.
  # shellcheck disable=SC2016
  for key in $(grep -o '\${flux_[a-z_]*}' "$GIT_INSTANCE" | tr -d '${}' | sort -u); do
    grep -q "^ *$key *= " "$MODULE"
  done
}

@test "every layer substitutes from flux-runtime-info, which the bootstrap writes before the FluxInstance" {
  # The bootstrap Job writes `managed_resources.runtime_info` (always the ConfigMap
  # `flux-runtime-info`) before it applies the FluxInstance, so no layer waits for it. A ConfigMap
  # the unit wrote after the module returned made every layer fail once on its first reconcile.
  grep -q 'runtime_info = ' "$MODULE"
  run ! grep -q 'kubernetes_config_map_v1' "$MODULE"
  # Tracked files only: a gitignored `.terragrunt-cache` can hold an older copy of the module.
  run ! git grep -n 'cluster-vars' -- clusters mise-tasks infra docs/adr/0007-flux-operator-bootstrap.md
  for layer in clusters/sandbox/*.yaml; do
    grep -q 'name: flux-runtime-info' "$layer" || continue
    grep -q 'substituteFrom' "$layer"
  done
  [[ "$(grep -l 'name: flux-runtime-info' clusters/sandbox/*.yaml | wc -l)" -eq 6 ]]
}

@test "no GitRepository source remains in clusters/ or platform/" {
  run ! grep -rn 'GitRepository' clusters platform
}
