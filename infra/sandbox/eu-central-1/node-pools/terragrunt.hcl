# The platform's NodeClass and its `platform` and `product` NodePools (ADR 0003), applied to the
# `cluster` unit's cluster through the Kubernetes API, and the ConfigMap that switches on Auto
# Mode's network policy controller.
#
# Controls: CIS-EKSAM-1.1.0 5.4.3, CIS-EKSAM-1.1.0 4.3.1, CIS-EKSAM-1.1.0 4.3.2, OWASP-K8S-2025 K07

include "root" {
  path   = find_in_parent_folders("root.hcl")
  expose = true
}

terraform {
  source = "${get_repo_root()}/infra/modules/node-pools"
}

# The mock lets `validate` run before the cluster exists, and `destroy` succeed when it is already
# gone (stop.sh with nothing to destroy). Not `plan`: `kubernetes_manifest` reads the real API at
# plan time, so a plan against a mock endpoint could only fail.
dependency "cluster" {
  config_path = "../cluster"

  mock_outputs = {
    cluster_name               = "k8sht"
    endpoint                   = "https://mock.invalid"
    certificate_authority_data = "bW9jaw=="
    cluster_security_group_id  = "sg-00000000000000000"
    private_subnet_ids         = ["subnet-00000000000000000", "subnet-11111111111111111"]
    node_role_name             = "k8sht-session/k8sht-eks-node"
    # A bare key ID, which `kmsKeyID` also takes: an ARN would need an account ID here.
    node_storage_key_arn = "00000000-0000-0000-0000-000000000000"
  }
  mock_outputs_allowed_terraform_commands = ["init", "validate", "destroy"]
}

inputs = {
  cluster_name               = dependency.cluster.outputs.cluster_name
  endpoint                   = dependency.cluster.outputs.endpoint
  certificate_authority_data = dependency.cluster.outputs.certificate_authority_data
  cluster_security_group_id  = dependency.cluster.outputs.cluster_security_group_id
  private_subnet_ids         = dependency.cluster.outputs.private_subnet_ids
  node_role_name             = dependency.cluster.outputs.node_role_name
  node_storage_key_arn       = dependency.cluster.outputs.node_storage_key_arn

  region      = include.root.locals.region
  aws_profile = include.root.locals.profile
  unit        = include.root.locals.unit
}
