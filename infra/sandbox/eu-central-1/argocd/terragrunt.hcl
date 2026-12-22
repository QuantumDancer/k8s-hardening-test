# Controls: OWASP-K8S-2025 K02, CIS-EKSAM-1.1.0 4.1.1

include "root" {
  path   = find_in_parent_folders("root.hcl")
  expose = true
}

terraform {
  source = "${get_repo_root()}/infra/modules/argocd"
}

dependency "cluster" {
  config_path = "../cluster"

  mock_outputs = {
    cluster_name = "k8sht"
  }
  mock_outputs_allowed_terraform_commands = ["init", "validate", "plan", "destroy", "state"]
}

# Terragrunt reads the group IDs with `tofu output` on the identity unit's local state, which needs
# only the state passphrase, so a session never signs into shared-services (ADR 0002).
dependency "identity" {
  config_path = "${get_repo_root()}/infra/shared-services/_global/identity"

  mock_outputs = {
    identity_center_region = "eu-central-1"
    group_ids = {
      "k8sht-platform-engineer"    = "00000000-0000-0000-0000-000000000000"
      "k8sht-it-security"          = "00000000-0000-0000-0000-000000000000"
      "k8sht-storefront-lead"      = "00000000-0000-0000-0000-000000000000"
      "k8sht-storefront-developer" = "00000000-0000-0000-0000-000000000000"
      "k8sht-payments-lead"        = "00000000-0000-0000-0000-000000000000"
      "k8sht-payments-developer"   = "00000000-0000-0000-0000-000000000000"
    }
  }
  mock_outputs_allowed_terraform_commands = ["init", "validate", "destroy", "state"]
}

inputs = {
  cluster_name           = dependency.cluster.outputs.cluster_name
  session_iam_path       = include.root.locals.session_iam_path
  group_ids              = dependency.identity.outputs.group_ids
  identity_center_region = dependency.identity.outputs.identity_center_region
  region                 = include.root.locals.region
  aws_profile            = include.root.locals.profile
}
