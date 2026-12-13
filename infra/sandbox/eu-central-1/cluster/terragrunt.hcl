# Controls: OWASP-K8S-2025 K06, OWASP-K8S-2025 K10, CIS-EKSAM-1.1.0 4.1.1, CIS-EKSAM-1.1.0 4.1.7, CIS-EKSAM-1.1.0 5.1.3, CIS-EKSAM-1.1.0 5.3.1, CIS-EKSAM-1.1.0 5.4.1, CIS-EKSAM-1.1.0 5.5.1, CIS-EKS-2.1.0 2.1.1

include "root" {
  path   = find_in_parent_folders("root.hcl")
  expose = true
}

terraform {
  source = "${get_repo_root()}/infra/modules/cluster"
}

dependency "network" {
  config_path = "../network"

  mock_outputs = {
    private_subnet_ids = ["subnet-00000000000000000", "subnet-11111111111111111"]
  }
  mock_outputs_allowed_terraform_commands = ["init", "validate", "plan", "destroy"]
}

# Ordering only, and this way round: Terragrunt destroys a unit before the units it depends on, so
# the tunnel goes after the cluster and `cloudflared`. It also applies first, so a hostname clash
# fails before anything billable exists.
dependencies {
  paths = ["../tunnel"]
}

inputs = {
  cluster_name       = include.root.locals.cluster_name
  session_iam_path   = include.root.locals.session_iam_path
  private_subnet_ids = dependency.network.outputs.private_subnet_ids

  # `--terragrunt-quiet` keeps it out of Terragrunt's output; the variable is sensitive, which
  # keeps it out of OpenTofu's.
  expected_workstation_ip = run_cmd("--terragrunt-quiet", "${get_repo_root()}/scripts/confidential-value.sh", "workstation-ip")
}
