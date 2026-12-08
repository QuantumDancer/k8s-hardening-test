# Flux, installed into the session's cluster by Flux Operator's bootstrap module, which hands
# everything it installs to Flux once Flux runs (ADR 0007): the Flux Operator's Helm release and the
# `FluxInstance` are taken over by the `flux` Kustomization (clusters/sandbox/flux.yaml), after
# which the bootstrap leaves them alone. So this unit's bootstrap matters once per session. The
# `FluxInstance` syncs
# `clusters/sandbox/` from the branch's signed platform artifact in the public GHCR package,
# anonymously and after verifying its cosign signature, so no registry or Git credential exists in
# state, in the cluster or on the workstation. This unit is only ever applied, never
# destroyed: stop.sh removes it from state, because the cluster it lives in is about to be deleted.
#
# Vendor formats were checked against the module's v0.10.0 sources
# (controlplaneio-fluxcd/terraform-kubernetes-flux-operator-bootstrap: variables.tf, versions.tf,
# README.md, scripts/bootstrap.sh), Flux Operator v0.64.1 (api/v1/fluxinstance_types.go and
# config/samples/fluxcd_v1_fluxinstance.yaml for the `FluxInstance` fields) and the Helm provider
# (hashicorp/terraform-provider-helm, docs/index.md, for the `kubernetes.exec` object syntax of
# provider v3). The chart and the Flux release were confirmed to exist in GHCR and on GitHub.
#
# Controls: OWASP-K8S-2025 K04

terraform {
  required_version = ">= 1.11"
  required_providers {
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "~> 3.0"
    }
    helm = {
      source  = "hashicorp/helm"
      version = "~> 3.0"
    }
  }
}

# Both providers reach the cluster through the provisioner profile, as the `node-pools` unit and
# kubectl do (docs/session.md). The bootstrap module does not need the API at plan time, so this
# unit plans before the cluster exists.
provider "kubernetes" {
  host                   = var.endpoint
  cluster_ca_certificate = base64decode(var.certificate_authority_data)
  exec {
    api_version = "client.authentication.k8s.io/v1beta1"
    command     = "aws"
    args        = ["eks", "get-token", "--cluster-name", var.cluster_name, "--region", var.region, "--profile", var.aws_profile]
  }
}

provider "helm" {
  kubernetes = {
    host                   = var.endpoint
    cluster_ca_certificate = base64decode(var.certificate_authority_data)
    exec = {
      api_version = "client.authentication.k8s.io/v1beta1"
      command     = "aws"
      args        = ["eks", "get-token", "--cluster-name", var.cluster_name, "--region", var.region, "--profile", var.aws_profile]
    }
  }
}

locals {
  # Flux syncs the branch's platform artifact from GHCR, not Git: source-controller cannot read
  # this repository's SHA-256 object format (ADR 0007). The variable takes the branch name, and the
  # module, not the manifest, turns it into the artifact's tag (the branch with `/` as `-`; the
  # same derivation as in .github/workflows/publish.yml, scripts/session-lib.sh and this unit's
  # terragrunt.hcl, so change them together) and into the subject the artifact's cosign signature
  # must carry. The artifact URL is likewise written in publish.yml (`ARTIFACT_REPOSITORY`),
  # scripts/session-lib.sh and the unit's terragrunt.hcl.
  #
  # `flux_artifact_url` only aliases the variable: test/flux-sync.bats reads the module and the
  # manifest alike by stripping `local.`, so every value the sync block names must be a `local.`.
  flux_artifact_url = var.artifact_url
  flux_sync_tag     = replace(var.sync_ref, "/", "-")

  # The certificate subject of the publish workflow run on exactly the synced branch, as an
  # anchored regexp (Go RE2) with the dots escaped; the branch keeps its `/`. Fulcio's SAN for a
  # GitHub Actions run is `job_workflow_ref`, `<owner>/<repo>/<workflow path>@<ref>`, prefixed with
  # the server URL (sigstore/fulcio docs/oid-info.md and docs.github.com OIDC reference). The
  # owner's casing here is as GitHub displays it; that the certificate carries the same casing is
  # not yet verified, the first `cosign verify` of a published artifact (#95's live step) confirms
  # it. Only `.` needs escaping: the `sync_ref` validation in variables.tf keeps every other regexp metacharacter out.
  flux_verify_subject = "^https://github\\.com/${replace(var.repository, ".", "\\.")}/\\.github/workflows/publish\\.yml@refs/heads/${replace(var.sync_ref, ".", "\\.")}$"

  # No `pullSecret`: the package is public and the sync is anonymous. `distribution.registry` is
  # Flux's own image registry. The distribution manifests ship inside the Flux Operator, so no
  # `artifact` is set and nothing else is pulled. The `verify` patch is Flux Operator's documented
  # way to add cosign keyless verification to the generated `OCIRepository` (v0.64.1
  # docs/guides/instance/instance-customization.md); a patch target must not name a namespace.
  # Keep this and clusters/sandbox/flux/fluxinstance.yaml in step: test/flux-sync.bats compares them.
  flux_instance = {
    apiVersion = "fluxcd.controlplane.io/v1"
    kind       = "FluxInstance"
    metadata   = { name = "flux", namespace = "flux-system" }
    spec = {
      distribution = {
        version  = var.flux_version
        registry = "ghcr.io/fluxcd"
      }
      sync = {
        kind = "OCIRepository"
        url  = local.flux_artifact_url
        ref  = local.flux_sync_tag
        path = var.sync_path
      }
      kustomize = {
        patches = [{
          patch  = <<-EOT
            - op: add
              path: /spec/verify
              value:
                provider: cosign
                matchOIDCIdentity:
                  - issuer: ^https://token\.actions\.githubusercontent\.com$
                    subject: ${local.flux_verify_subject}
          EOT
          target = { kind = "OCIRepository", name = "flux-system" }
        }]
      }
    }
  }
}

module "flux_operator_bootstrap" {
  source  = "controlplaneio-fluxcd/flux-operator-bootstrap/kubernetes"
  version = "0.10.0"

  # Bumping this re-runs the bootstrap Job without any input changing. Inputs that do change
  # (the ref, the Flux or chart version) re-run it by themselves.
  revision = 1

  # TODO(#90): `common_metadata = { labels = { "pod-security.kubernetes.io/enforce" = ... } }` for
  # the `flux-system` namespace, and the same label in the FluxInstance's `commonMetadata`
  # (clusters/sandbox/flux/fluxinstance.yaml), once the server-side dry-run named there has shown
  # the Flux pods are admitted under it.

  gitops_resources = {
    instance_yaml = yamlencode(local.flux_instance)
    # The bootstrap installs the chart with `helm upgrade --install`, which cannot verify
    # signatures, so for this first install the check happens when the version is pinned (#83), by
    # cosign against the digest of the pinned version (0.64.1,
    # sha256:97f91d64c480950d44ce40ea2fd66e90a6c03a45f879a9569590c2a39c16dc84). From then on Flux
    # manages the chart through an `OCIRepository` with a `verify` block
    # (clusters/sandbox/flux/ocirepository.yaml), which must name the same version:
    #
    #   cosign verify --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    #     --certificate-identity-regexp '^https://github\.com/controlplaneio-fluxcd/charts/\.github/workflows/release\.yml@refs/tags/v.+$' \
    #     ghcr.io/controlplaneio-fluxcd/charts/flux-operator@<digest>
    #
    # Redo it when the version is bumped. Controls: OWASP-K8S-2025 K04
    operator_chart = {
      version = var.operator_chart_version
    }
  }
}

# The values the platform's layers and the `flux` Kustomization substitute through
# `postBuild.substituteFrom` (ADR 0007): the cluster name and Region, and what the `FluxInstance`
# manifest in Git needs to match the one the bootstrap applied (flux_*). It is written here rather
# than through the module's `runtime_info`, whose ConfigMap is always named `flux-runtime-info`.
# The layers wait for it, so they retry until this exists a moment after the module returns.
resource "kubernetes_config_map_v1" "cluster_vars" {
  metadata {
    name      = "cluster-vars"
    namespace = "flux-system"
  }
  data = {
    cluster_name        = var.cluster_name
    cluster_region      = var.region
    flux_version        = var.flux_version
    flux_artifact_url   = local.flux_artifact_url
    flux_sync_tag       = local.flux_sync_tag
    flux_sync_path      = var.sync_path
    flux_verify_subject = local.flux_verify_subject
  }

  depends_on = [module.flux_operator_bootstrap]
}
