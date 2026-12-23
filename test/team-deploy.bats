#!/usr/bin/env bats
# Controls: OWASP-K8S-2025 K08, OWASP-K8S-2025 K01, OWASP-K8S-2025 K04

bats_require_minimum_version 1.5.0

setup() {
  cd "$BATS_TEST_DIRNAME/.." || exit
  DEPLOY=teams/payments/deploy
  WORKLOAD=$DEPLOY/payments-deployment.yaml
  POLICY=$DEPLOY/payments-egress.yaml
  PAYMENTS_IMAGE=ghcr.io/quantumdancer/k8s-hardening-test/payments/payments
  TOOLBOX_IMAGE=ghcr.io/quantumdancer/k8s-hardening-test/storefront/toolbox
  policies=()
  for file in platform/policies/*.yaml; do
    [[ "$file" == */kustomization.yaml ]] || grep -q '^kind: ImageValidatingPolicy$' "$file" || policies+=("$file")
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

@test "the egress rule is applied before the Deployment starts" {
  [[ "$(yq -r '.metadata.annotations["argocd.argoproj.io/sync-wave"]' "$POLICY")" == -1 ]]
  [[ "$(yq -r '.metadata.annotations["argocd.argoproj.io/sync-wave"]' "$WORKLOAD")" == null ]]
}

@test "the egress rule is admissible only because of the opt-in" {
  run judge test/team-deploy/payments-namespace-without-opt-in.yaml
  ((status != 0))
  [[ "$output" == *"restrict-anp-aws-endpoints"* ]]
}

@test "payments runs as the payments ServiceAccount from its own image, by main tag and digest" {
  [[ "$(yq -r '.kind' "$WORKLOAD")" == Deployment ]]
  [[ "$(yq -r '.metadata.namespace' "$WORKLOAD")" == payments ]]
  [[ "$(yq -r '.spec.template.spec.serviceAccountName' "$WORKLOAD")" == payments ]]
  [[ "$(yq -r '.spec.template.spec.containers | length' "$WORKLOAD")" -eq 1 ]]
  [[ "$(yq -r '.spec.template.spec.containers[0].image' "$WORKLOAD")" =~ ^"$PAYMENTS_IMAGE":main@sha256:[0-9a-f]{64}$ ]]
}

@test "payments is told its region" {
  [[ "$(yq -r '.spec.template.spec.containers[0].env[] | select(.name == "AWS_REGION") | .value' "$WORKLOAD")" == eu-central-1 ]]
}

@test "payments is Ready only once its health endpoint answers" {
  [[ "$(yq -r '.spec.template.spec.containers[0].readinessProbe.httpGet | "\(.path) \(.port)"' "$WORKLOAD")" == "/healthz 8080" ]]
}

@test "payments fits the namespace's quota, limit range and PSA restricted, and does not opt out of the mesh" {
  container='.spec.template.spec.containers[0]'
  [[ "$(yq -r "$container.resources.requests.cpu" "$WORKLOAD")" != null ]]
  [[ "$(yq -r "$container.resources.requests.memory" "$WORKLOAD")" != null ]]
  [[ "$(yq -r "$container.resources.limits.memory" "$WORKLOAD")" != null ]]
  [[ "$(yq -r "$container.securityContext.allowPrivilegeEscalation" "$WORKLOAD")" == false ]]
  [[ "$(yq -r "$container.securityContext.readOnlyRootFilesystem" "$WORKLOAD")" == true ]]
  [[ "$(yq -r "$container.securityContext.capabilities.drop | join(\",\")" "$WORKLOAD")" == ALL ]]
  [[ "$(yq -r '.spec.template.spec.securityContext.runAsNonRoot' "$WORKLOAD")" == true ]]
  [[ "$(yq -r '.spec.template.spec.securityContext.seccompProfile.type' "$WORKLOAD")" == RuntimeDefault ]]
  [[ "$(yq -r '.spec.template.metadata.labels["istio.io/dataplane-mode"]' "$WORKLOAD")" == null ]]
}

@test "the egress rule allows the regional STS endpoint on 443 and nothing else, for payments' pods only" {
  [[ "$(yq -r '.kind' "$POLICY")" == ApplicationNetworkPolicy ]]
  [[ "$(yq -r '.spec.policyTypes | join(",")' "$POLICY")" == Egress ]]
  [[ "$(yq -r '.spec.egress | length' "$POLICY")" -eq 1 ]]
  [[ "$(yq -r '.spec.egress[0].to | length' "$POLICY")" -eq 1 ]]
  [[ "$(yq -r '.spec.egress[0].to[0].domainNames | join(",")' "$POLICY")" == sts.eu-central-1.amazonaws.com ]]
  [[ "$(yq -r '.spec.egress[0].ports | length' "$POLICY")" -eq 1 ]]
  [[ "$(yq -r '.spec.egress[0].ports[0] | "\(.protocol) \(.port)"' "$POLICY")" == "TCP 443" ]]
  [[ "$(yq -r '.spec.podSelector.matchLabels | to_entries | length' "$POLICY")" -eq 1 ]]
  selector=$(yq -r '.spec.podSelector.matchLabels | to_entries[0] | "\(.key)=\(.value)"' "$POLICY")
  [[ "$(yq -r '.spec.template.metadata.labels | to_entries[] | "\(.key)=\(.value)"' "$WORKLOAD")" == *"$selector"* ]]
}

@test "the toolbox digest for evidence is one line, by main tag and digest, and no deploy manifest names the toolbox" {
  [[ "$(wc -l <teams/toolbox-image)" -eq 1 ]]
  [[ "$(<teams/toolbox-image)" =~ ^"$TOOLBOX_IMAGE":main@sha256:[0-9a-f]{64}$ ]]
  run ! grep -r "$TOOLBOX_IMAGE" teams/*/deploy
}
