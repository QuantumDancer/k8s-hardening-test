# The default ref is also in scripts/session-lib.sh (`session_flux_default_ref`); change both
# together.
#
# Controls: OWASP-K8S-2025 K04, CIS-EKSAM-1.1.0 4.3.2, OWASP-K8S-2025 K07 (the bootstrap network policies)

include "root" {
  path   = find_in_parent_folders("root.hcl")
  expose = true
}

terraform {
  source = "${get_repo_root()}/infra/modules/flux"
}

# The mock lets `validate` run before the cluster exists, and the `state` commands of stop.sh
# succeed when the cluster is already gone (stop.sh runs twice). Not `plan`: the bootstrap module
# plans without the cluster, but a plan against a mock endpoint would still say nothing true.
dependency "cluster" {
  config_path = "../cluster"

  mock_outputs = {
    cluster_name               = "k8sht"
    endpoint                   = "https://mock.invalid"
    certificate_authority_data = "bW9jaw=="
    service_ipv4_cidr          = "172.20.0.0/16"
    cluster_arn                = "arn:aws:eks:eu-central-1:example-account:cluster/k8sht"
  }
  mock_outputs_allowed_terraform_commands = ["init", "validate", "destroy", "state"]
}

dependency "network" {
  config_path = "../network"

  mock_outputs = {
    private_subnet_cidrs = ["10.0.0.0/18", "10.0.64.0/18"]
  }
  mock_outputs_allowed_terraform_commands = ["init", "validate", "destroy", "state"]
}

# Only the ID is read; the module fetches the token itself (ADR 0013), so no output carries it.
dependency "tunnel" {
  config_path = "../tunnel"

  mock_outputs = {
    tunnel_id = "00000000-0000-0000-0000-000000000000"
  }
  mock_outputs_allowed_terraform_commands = ["init", "validate", "destroy", "state"]
}

# The network policies this unit applies are `ClusterNetworkPolicy`s, a CRD that only exists once
# the `node-pools` unit has switched on Auto Mode's network policy controller (assumed, as the
# docs do not say when the CRDs appear: `kubernetes_manifest` needs the CRD at plan time, so this
# ordering is also the safe one). Nothing is read from that unit.
dependencies {
  paths = ["../node-pools"]
}

# The capability must exist before the `tenants` layer writes its Argo CD objects, so this
# dependency orders the units too. The role ARN is only read for the group name's fallback form.
dependency "argocd" {
  config_path = "../argocd"

  mock_outputs = {
    capability_role_arn = "arn:aws:iam::example-account:role/mock-capability"
  }
  mock_outputs_allowed_terraform_commands = ["init", "validate", "destroy", "state"]
}

# The same read as the `argocd` unit's: `tofu output` on the identity unit's local state, which
# needs only the state passphrase (ADR 0002).
dependency "identity" {
  config_path = "${get_repo_root()}/infra/shared-services/_global/identity"

  mock_outputs = {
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
  cluster_name               = dependency.cluster.outputs.cluster_name
  endpoint                   = dependency.cluster.outputs.endpoint
  certificate_authority_data = dependency.cluster.outputs.certificate_authority_data
  service_ipv4_cidr          = dependency.cluster.outputs.service_ipv4_cidr
  api_server_cidrs           = dependency.network.outputs.private_subnet_cidrs
  tunnel_id                  = dependency.tunnel.outputs.tunnel_id

  cluster_arn                = dependency.cluster.outputs.cluster_arn
  argocd_capability_role_arn = dependency.argocd.outputs.capability_role_arn
  group_ids                  = dependency.identity.outputs.group_ids

  cloudflare_account_id = run_cmd("--terragrunt-quiet", "${get_repo_root()}/scripts/confidential-value.sh", "cloudflare-account-id")
  test_domain           = run_cmd("--terragrunt-quiet", "${get_repo_root()}/scripts/confidential-value.sh", "test-domain")

  region      = include.root.locals.region
  aws_profile = include.root.locals.profile

  # The artifact URL is also written in .github/workflows/publish.yml, scripts/session-lib.sh and
  # infra/modules/flux/main.tf, which also derives the tag from `sync_ref` (the branch with `/` as
  # `-`) as publish.yml and the guard do; change them together.
  artifact_url = "oci://ghcr.io/quantumdancer/k8s-hardening-test-manifests"
  repository   = "QuantumDancer/k8s-hardening-test"
  sync_ref     = get_env("K8SHT_FLUX_REF", "main")
}
