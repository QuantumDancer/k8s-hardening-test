# Flux Operator and the `FluxInstance` that syncs `clusters/sandbox/` into the `cluster` unit's
# cluster (ADR 0007), whose `flux-runtime-info` ConfigMap the platform's layers substitute.
#
# The sync is the signed platform artifact of the branch named by K8SHT_FLUX_REF, `main` when
# unset, so a session can run the branch it is changing (the artifact must have been published for
# it, docs/session.md). Changing it re-applies this unit (start.sh or an apply), which updates the
# `FluxInstance` until Flux has adopted it; scripts/session-status.sh prints both the variable's
# value and the tag the running `FluxInstance` reports. The default is also in scripts/session-lib.sh
# (`session_flux_default_ref`); change both together.
#
# stop.sh removes this unit from state instead of destroying it (ADR 0007).
#
# Controls: OWASP-K8S-2025 K04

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
  }
  mock_outputs_allowed_terraform_commands = ["init", "validate", "destroy", "state"]
}

inputs = {
  cluster_name               = dependency.cluster.outputs.cluster_name
  endpoint                   = dependency.cluster.outputs.endpoint
  certificate_authority_data = dependency.cluster.outputs.certificate_authority_data

  region      = include.root.locals.region
  aws_profile = include.root.locals.profile

  # The artifact URL is also written in .github/workflows/publish.yml, scripts/session-lib.sh and
  # infra/modules/flux/main.tf, which also derives the tag from `sync_ref` (the branch with `/` as
  # `-`) as publish.yml and the guard do; change them together.
  artifact_url = "oci://ghcr.io/quantumdancer/k8s-hardening-test-manifests"
  repository   = "QuantumDancer/k8s-hardening-test"
  sync_ref     = get_env("K8SHT_FLUX_REF", "main")
}
