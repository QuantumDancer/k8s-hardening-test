#!/usr/bin/env bats
# Controls: OWASP-K8S-2025 K08, OWASP-K8S-2025 K02

bats_require_minimum_version 1.5.0

setup() {
  cd "$BATS_TEST_DIRNAME/.." || exit
  MODULE=infra/modules/team-access
  UNIT=infra/sandbox/eu-central-1/team-access
}

@test "each role trusts only Pod Identity, and only for the one namespace and ServiceAccount of its entry" {
  grep -q 'Service *= *"pods.eks.amazonaws.com"' "$MODULE/main.tf"
  grep -q '"sts:AssumeRole"' "$MODULE/main.tf"
  grep -q '"sts:TagSession"' "$MODULE/main.tf"
  grep -q '"aws:RequestTag/kubernetes-namespace" *= *each.value.team' "$MODULE/main.tf"
  grep -q '"aws:RequestTag/kubernetes-service-account" *= *each.value.service_account' "$MODULE/main.tf"
  [[ "$(grep -c 'StringEquals' "$MODULE/main.tf")" -eq 1 ]]
}

@test "one role and one association are made per team and ServiceAccount, on the session's IAM path" {
  grep -q 'resource "aws_iam_role" "this"' "$MODULE/main.tf"
  grep -q 'resource "aws_eks_pod_identity_association" "this"' "$MODULE/main.tf"
  [[ "$(grep -c 'for_each *= *local.entries' "$MODULE/main.tf")" -ge 3 ]]
  grep -q 'path *= *var.session_iam_path' "$MODULE/main.tf"
  grep -q 'namespace *= *each.value.team' "$MODULE/main.tf"
  grep -q 'service_account *= *each.value.service_account' "$MODULE/main.tf"
}

@test "a permission policy is attached only for an entry that has one" {
  grep -q 'resource "aws_iam_role_policy" "this"' "$MODULE/main.tf"
  grep -q 'if entry.policy != null' "$MODULE/main.tf"
  grep -q 'policy *= *optional(string)' "$MODULE/variables.tf"
}

@test "a wait separates each role from its association, because IAM is eventually consistent" {
  grep -q 'resource "time_sleep" "role_propagation"' "$MODULE/main.tf"
  grep -q 'depends_on *= *\[time_sleep.role_propagation\]' "$MODULE/main.tf"
  grep -q 'source *= *"hashicorp/time"' "$MODULE/main.tf"
}

@test "the unit's only entry is payments/payments, with no permission policy yet" {
  grep -q 'team_access *= *{ *payments *= *{ *payments *= *{ *policy *= *null *} *} *}' "$UNIT/terragrunt.hcl"
  run ! grep -q 'storefront' "$UNIT/terragrunt.hcl"
}

@test "the unit takes the cluster's name and the session's IAM path from the cluster unit and root" {
  grep -q 'config_path *= *"../cluster"' "$UNIT/terragrunt.hcl"
  grep -q 'cluster_name *= *dependency.cluster.outputs.cluster_name' "$UNIT/terragrunt.hcl"
  grep -q 'session_iam_path *= *include.root.locals.session_iam_path' "$UNIT/terragrunt.hcl"
}

@test "Flux starts only after the associations exist: Pod Identity injects credentials at pod creation" {
  grep -q '"../team-access"' infra/sandbox/eu-central-1/flux/terragrunt.hcl
}
