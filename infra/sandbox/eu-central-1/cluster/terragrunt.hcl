# The session's EKS Auto Mode cluster (ADR 0003), in the network unit's private subnets, with the
# provisioner as its only administrator (ADR 0002).
#
# Controls: OWASP-K8S-2025 K06, OWASP-K8S-2025 K10, CIS-EKSAM-1.1.0 4.1.1, CIS-EKSAM-1.1.0 4.1.7, CIS-EKSAM-1.1.0 5.1.3, CIS-EKSAM-1.1.0 5.3.1, CIS-EKSAM-1.1.0 5.4.1, CIS-EKSAM-1.1.0 5.5.1, CIS-EKS-2.1.0 2.1.1

include "root" {
  path   = find_in_parent_folders("root.hcl")
  expose = true
}

terraform {
  source = "${get_repo_root()}/infra/modules/cluster"
}

# The mock lets `plan` and `validate` run before the network exists, and `destroy` succeed when
# the network is already gone (stop.sh with nothing to destroy); a destroy only needs the inputs
# to be well-formed. `apply` always reads the real outputs.
dependency "network" {
  config_path = "../network"

  mock_outputs = {
    private_subnet_ids = ["subnet-00000000000000000", "subnet-11111111111111111"]
  }
  mock_outputs_allowed_terraform_commands = ["init", "validate", "plan", "destroy"]
}

inputs = {
  cluster_name       = include.root.locals.cluster_name
  session_iam_path   = include.root.locals.session_iam_path
  private_subnet_ids = dependency.network.outputs.private_subnet_ids

  # Read at plan time like the account guard's ID (root.hcl), and compared in the module with the
  # IP looked up then. `--terragrunt-quiet` keeps it out of Terragrunt's output; the variable is
  # sensitive, which keeps it out of OpenTofu's.
  expected_workstation_ip = run_cmd("--terragrunt-quiet", "${get_repo_root()}/scripts/confidential-value.sh", "workstation-ip")
}
