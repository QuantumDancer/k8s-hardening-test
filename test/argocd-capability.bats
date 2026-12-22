#!/usr/bin/env bats
# Controls: OWASP-K8S-2025 K02, CIS-EKSAM-1.1.0 4.1.1

bats_require_minimum_version 1.5.0

setup() {
  cd "$BATS_TEST_DIRNAME/.." || exit
  MODULE=infra/modules/argocd
}

@test "the argocd module sets the capability's group on the entry EKS created, after the capability" {
  grep -q 'resource "terraform_data" "capability_group"' "$MODULE/main.tf"
  grep -q 'aws eks update-access-entry' "$MODULE/main.tf"
  grep -q -- '--kubernetes-groups' "$MODULE/main.tf"
  grep -q 'depends_on *= *\[aws_eks_capability.argocd\]' "$MODULE/main.tf"
}

@test "the group is named once, in the argocd module, and the flux unit reads it from there" {
  grep -q 'output "capability_group"' "$MODULE/outputs.tf"
  grep -q 'argocd_capability_group *= *dependency.argocd.outputs.capability_group' infra/sandbox/eu-central-1/flux/terragrunt.hcl
  run ! grep -q '"k8sht:argocd"' infra/modules/flux/main.tf
  grep -q 'variable "argocd_capability_group"' infra/modules/flux/variables.tf
  grep -q 'argocd_capability_group *= *var.argocd_capability_group' infra/modules/flux/main.tf
}

@test "the argocd unit gives the module the provisioner's profile and Region for the CLI call" {
  grep -q 'aws_profile *= *include.root.locals.profile' infra/sandbox/eu-central-1/argocd/terragrunt.hcl
  grep -q 'region *= *include.root.locals.region' infra/sandbox/eu-central-1/argocd/terragrunt.hcl
}

@test "a wait separates the role from the capability, because IAM is eventually consistent" {
  grep -q 'resource "time_sleep" "role_propagation"' "$MODULE/main.tf"
  grep -q 'depends_on *= *\[time_sleep.role_propagation\]' "$MODULE/main.tf"
  grep -q 'source *= *"hashicorp/time"' "$MODULE/main.tf"
}
