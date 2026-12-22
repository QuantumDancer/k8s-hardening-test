# Controls: OWASP-K8S-2025 K08, OWASP-K8S-2025 K02

include "root" {
  path   = find_in_parent_folders("root.hcl")
  expose = true
}

terraform {
  source = "${get_repo_root()}/infra/modules/team-access"
}

dependency "cluster" {
  config_path = "../cluster"

  mock_outputs = {
    cluster_name = "k8sht"
  }
  mock_outputs_allowed_terraform_commands = ["init", "validate", "plan", "destroy", "state"]
}

inputs = {
  cluster_name     = dependency.cluster.outputs.cluster_name
  session_iam_path = include.root.locals.session_iam_path
  team_access      = { payments = { payments = { policy = null } } }
}
