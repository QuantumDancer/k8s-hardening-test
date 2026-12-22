#!/usr/bin/env bats
# Controls: OWASP-K8S-2025 K08, OWASP-K8S-2025 K01

bats_require_minimum_version 1.5.0

setup() {
  cd "$BATS_TEST_DIRNAME/.." || exit
  DEPLOY=teams/payments/deploy
  JOB=$DEPLOY/pod-identity-smoke-job.yaml
  POLICY=$DEPLOY/pod-identity-smoke-egress.yaml
  policies=()
  for file in platform/policies/*.yaml; do
    [[ "$file" == */kustomization.yaml ]] || policies+=("$file")
  done
}

judge() {
  kyverno apply "${policies[@]}" --resource "$DEPLOY" --values-file "$1" --remove-color
}

@test "payments' deploy directory passes every platform policy in a namespace with the Pod Identity opt-in" {
  run judge test/team-deploy/payments-namespace.yaml
  echo "$output"
  ((status == 0))
  [[ "$output" == *"to 3 resource(s)"* ]]
  [[ "$output" == *"fail: 0"* ]]
}

@test "the egress rule is applied before the smoke Job starts" {
  [[ "$(yq -r '.metadata.annotations["argocd.argoproj.io/sync-wave"]' "$POLICY")" == -1 ]]
  [[ "$(yq -r '.metadata.annotations["argocd.argoproj.io/sync-wave"]' "$JOB")" == null ]]
}

@test "the smoke test's egress rule is admissible only because of the opt-in" {
  run judge test/team-deploy/payments-namespace-without-opt-in.yaml
  ((status != 0))
  [[ "$output" == *"restrict-anp-aws-endpoints"* ]]
}

@test "the smoke Job runs sts get-caller-identity as the payments ServiceAccount, from an image pinned by digest" {
  [[ "$(yq -r '.kind' "$JOB")" == Job ]]
  [[ "$(yq -r '.metadata.namespace' "$JOB")" == payments ]]
  [[ "$(yq -r '.spec.template.spec.serviceAccountName' "$JOB")" == payments ]]
  [[ "$(yq -r '.spec.template.spec.containers | length' "$JOB")" -eq 1 ]]
  [[ "$(yq -r '.spec.template.spec.containers[0].image' "$JOB")" =~ ^docker\.io/amazon/aws-cli:[0-9.]+@sha256:[0-9a-f]{64}$ ]]
  [[ "$(yq -r '.spec.template.spec.containers[0].args | join(" ")' "$JOB")" == "sts get-caller-identity --region eu-central-1" ]]
}

@test "the smoke Job fits the namespace's quota, limit range and PSA restricted, and does not opt out of the mesh" {
  container='.spec.template.spec.containers[0]'
  [[ "$(yq -r "$container.resources.requests.cpu" "$JOB")" != null ]]
  [[ "$(yq -r "$container.resources.requests.memory" "$JOB")" != null ]]
  [[ "$(yq -r "$container.resources.limits.memory" "$JOB")" != null ]]
  [[ "$(yq -r "$container.securityContext.allowPrivilegeEscalation" "$JOB")" == false ]]
  [[ "$(yq -r "$container.securityContext.readOnlyRootFilesystem" "$JOB")" == true ]]
  [[ "$(yq -r "$container.securityContext.capabilities.drop | join(\",\")" "$JOB")" == ALL ]]
  [[ "$(yq -r '.spec.template.spec.securityContext.runAsNonRoot' "$JOB")" == true ]]
  [[ "$(yq -r '.spec.template.spec.securityContext.seccompProfile.type' "$JOB")" == RuntimeDefault ]]
  [[ "$(yq -r '.spec.template.spec.restartPolicy' "$JOB")" == Never ]]
  [[ "$(yq -r '.spec.template.metadata.labels["istio.io/dataplane-mode"]' "$JOB")" == null ]]
}

@test "the egress rule allows the regional STS endpoint on 443 and nothing else, for the smoke Job's pods only" {
  [[ "$(yq -r '.kind' "$POLICY")" == ApplicationNetworkPolicy ]]
  [[ "$(yq -r '.spec.policyTypes | join(",")' "$POLICY")" == Egress ]]
  [[ "$(yq -r '.spec.egress | length' "$POLICY")" -eq 1 ]]
  [[ "$(yq -r '.spec.egress[0].to | length' "$POLICY")" -eq 1 ]]
  [[ "$(yq -r '.spec.egress[0].to[0].domainNames | join(",")' "$POLICY")" == sts.eu-central-1.amazonaws.com ]]
  [[ "$(yq -r '.spec.egress[0].ports | length' "$POLICY")" -eq 1 ]]
  [[ "$(yq -r '.spec.egress[0].ports[0] | "\(.protocol) \(.port)"' "$POLICY")" == "TCP 443" ]]
  [[ "$(yq -r '.spec.podSelector.matchLabels | to_entries | length' "$POLICY")" -eq 1 ]]
  selector=$(yq -r '.spec.podSelector.matchLabels | to_entries[0] | "\(.key)=\(.value)"' "$POLICY")
  [[ "$(yq -r '.spec.template.metadata.labels | to_entries[] | "\(.key)=\(.value)"' "$JOB")" == *"$selector"* ]]
}
