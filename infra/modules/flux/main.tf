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
# Controls: OWASP-K8S-2025 K04, CIS-EKSAM-1.1.0 4.3.2, OWASP-K8S-2025 K07 (network-policy.tf)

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
  # The dots are escaped as the class `[.]`, not `\.`: the value also travels through the
  # bootstrap Job's runtime-info ConfigMap, which writes it into a double-quoted YAML scalar, where
  # `\.` is an invalid escape that failed the first live bootstrap (#107).
  flux_verify_subject = "^https://github[.]com/${replace(var.repository, ".", "[.]")}/[.]github/workflows/publish[.]yml@refs/heads/${replace(var.sync_ref, ".", "[.]")}$"

  # The PSA and classification labels of `flux-system` (the latter satisfy
  # platform/policies/require-namespace-classification.yaml once Kyverno runs, OWASP-K8S-2025
  # K07). The module writes them at creation (`common_metadata`) and the FluxInstance's
  # `commonMetadata` keeps them once Flux owns the namespace.
  flux_system_labels = {
    "pod-security.kubernetes.io/enforce"         = "restricted"
    "pod-security.kubernetes.io/enforce-version" = "latest"
    "k8s-hardening-test/namespace-type"          = "platform"
    "k8s-hardening-test/owner"                   = "platform-engineering"
  }

  # The toleration of the `platform` pool's taint (infra/modules/node-pools), for the Operator's
  # chart values and the bootstrap Job. The controllers' copy is in the patch text below.
  platform_toleration = {
    key      = "k8s-hardening-test/pool"
    operator = "Equal"
    value    = "platform"
    effect   = "NoSchedule"
  }

  # No `pullSecret`: the package is public and the sync is anonymous. `distribution.registry` is
  # Flux's own image registry. The distribution manifests ship inside the Flux Operator, so no
  # `artifact` is set and nothing else is pulled. The `verify` patch is Flux Operator's documented
  # way to add cosign keyless verification to the generated `OCIRepository` (v0.64.1
  # docs/guides/instance/instance-customization.md); a patch target must not name a namespace.
  # Keep this and clusters/sandbox/flux/fluxinstance.yaml in step: test/flux-sync.bats compares them
  # (the sync block and the patch; `commonMetadata` is the same labels as `flux_system_labels`).
  flux_instance = {
    apiVersion = "fluxcd.controlplane.io/v1"
    kind       = "FluxInstance"
    metadata   = { name = "flux", namespace = "flux-system" }
    spec = {
      distribution = {
        version  = var.flux_version
        registry = "ghcr.io/fluxcd"
      }
      # Flux's default policies include an `allow-egress` that lets every Flux pod reach anywhere,
      # which under additive NetworkPolicy semantics would cancel the egress limits of
      # network-policy.tf. Off, with that file and the `flux-system` rules of later components
      # in their place (ADR 0011). Same value in clusters/sandbox/flux/fluxinstance.yaml.
      cluster = {
        networkPolicy = false
      }
      commonMetadata = {
        labels = local.flux_system_labels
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
          }, {
          # Flux's controllers on the tainted `platform` pool (ADR 0003; the taint and label are
          # in infra/modules/node-pools). Increment 3 left them unplaced, so they landed on the
          # Spot `product` pool: an oversight, fixed here and in the manifest in Git.
          patch  = <<-EOT
            - op: add
              path: /spec/template/spec/nodeSelector
              value:
                karpenter.sh/nodepool: platform
            - op: add
              path: /spec/template/spec/tolerations
              value:
                - key: k8s-hardening-test/pool
                  operator: Equal
                  value: platform
                  effect: NoSchedule
          EOT
          target = { kind = "Deployment" }
        }]
      }
    }
  }
}

# The namespace of the module's bootstrap Job, owned here instead of by the module
# (`create_bootstrap_namespace = false`) so that it can carry a PSA label the module's
# `common_metadata` would also put on `flux-system`. It is `baseline`, not `restricted`: the Job's
# pod fails `restricted` (allowPrivilegeEscalation, capabilities, runAsNonRoot, seccompProfile) and
# the module v0.10.0 has no securityContext input for it. The namespace is on the PSA level
# allowlist (platform/policies/require-namespace-psa-level.yaml), and the Kyverno pod policy for
# 4.2.5 excludes it (platform/policies/require-no-privilege-escalation.yaml). The name is the
# module's `bootstrap_namespace` default. The classification labels are what
# platform/policies/require-namespace-classification.yaml asks for. Controls: OWASP-K8S-2025 K01,
# OWASP-K8S-2025 K07
resource "kubernetes_namespace_v1" "bootstrap" {
  metadata {
    name = "flux-operator-bootstrap"
    labels = {
      "pod-security.kubernetes.io/enforce"         = "baseline"
      "pod-security.kubernetes.io/enforce-version" = "latest"
      "k8s-hardening-test/namespace-type"          = "platform"
      "k8s-hardening-test/owner"                   = "platform-engineering"
    }
  }
}

module "flux_operator_bootstrap" {
  source  = "controlplaneio-fluxcd/flux-operator-bootstrap/kubernetes"
  version = "0.10.0"

  # Bumping this re-runs the bootstrap Job without any input changing. Inputs that do change
  # (the ref, the Flux or chart version) re-run it by themselves.
  revision = 1

  # The module's `timeout` (v0.10.0 variables.tf, default 10m) is shared by the Helm release and the
  # wait for the FluxInstance to be Ready, so a bootstrap that can never finish (source-controller
  # unable to pull the artifact) ends here instead of after 10 minutes. 4 minutes: the bootstrap
  # measured 1m18s on 2026-12-12 (#107; the Job 76 s), on a cluster whose Auto Mode nodes it had to
  # wait for, so it includes a cold node launch. About three times that leaves room for a slow image
  # pull or node launch; a bootstrap past it is stuck, not slow. The session watchdog
  # (scripts/session-watch.sh) reports a failing source after 2 minutes anyway.
  timeout = "4m"

  # The bootstrap namespace is this unit's own (above), so the module's `common_metadata` reaches
  # only `flux-system`, which it creates for the FluxInstance. A server-side dry-run of
  # `pod-security.kubernetes.io/enforce=restricted` on `flux-system` passed with no warnings (#90).
  # The same labels are in the FluxInstance's `commonMetadata`, so they hold once Flux adopts the
  # namespace and the bootstrap stops writing it (the module's README, "Common metadata on created
  # namespaces").
  create_bootstrap_namespace = false
  common_metadata = {
    labels = local.flux_system_labels
  }

  # The network policies come first: under `DefaultDeny` the bootstrap Job and the Flux pods have
  # no DNS and no API server until they exist (network-policy.tf).
  depends_on = [
    kubernetes_namespace_v1.bootstrap,
    kubernetes_manifest.dns,
    kubernetes_manifest.flux_bootstrap,
  ]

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
    #
    # The Operator runs on the `platform` pool (ADR 0003), as the HelmRelease that takes the
    # release over says too (clusters/sandbox/flux/helmrelease.yaml: keep the two in step, or the
    # takeover moves the pod). Increment 3 placed neither: an oversight.
    operator_chart = {
      version = var.operator_chart_version
      values_yaml = yamlencode({
        nodeSelector = { "karpenter.sh/nodepool" = "platform" }
        tolerations  = [local.platform_toleration]
      })
    }
  }

  # The bootstrap Job's pod, which the Job itself runs before any Flux exists. Both settings are
  # needed: the toleration lets it onto the tainted `platform` pool, and the affinity (which
  # replaces the module's default `kubernetes.io/os=linux`, so that is repeated) keeps it off the
  # `product` pool.
  job = {
    tolerations = [local.platform_toleration]
    affinity = {
      nodeAffinity = {
        requiredDuringSchedulingIgnoredDuringExecution = {
          nodeSelectorTerms = [{
            matchExpressions = [
              { key = "kubernetes.io/os", operator = "In", values = ["linux"] },
              { key = "karpenter.sh/nodepool", operator = "In", values = ["platform"] },
            ]
          }]
        }
      }
    }
  }

  # The values the platform's layers and the `flux` Kustomization substitute through
  # `postBuild.substituteFrom` (ADR 0007): the cluster name and Region, and what the `FluxInstance`
  # manifest in Git needs to match the one the bootstrap applied (flux_*).
  #
  # Why `runtime_info` and not a ConfigMap of this unit's own: the bootstrap Job writes the
  # ConfigMap before it applies the `FluxInstance` (v0.10.0 README, "Runtime Info and Variable
  # Substitution"), so every layer finds it on its first reconcile. A ConfigMap this unit wrote
  # after the module returned came after Flux had started, and every layer failed once and waited
  # out its one-minute retry. The other fix, writing our own ConfigMap first, would need
  # `flux-system` to exist beforehand, but the module creates that namespace; making it this unit's
  # too would take over a namespace the module labels and the FluxInstance later adopts, for the
  # sake of one name. The price is the fixed name
  # `flux-runtime-info`, which the layers' `substituteFrom` now use.
  #
  # The Job also runs `flux envsubst --strict` over `instance_yaml`, so a `${name}` in it would be
  # substituted at bootstrap; it has none (its `$` are regexp anchors), and test/flux-sync.bats
  # keeps the instance and the manifest in Git in step.
  managed_resources = {
    runtime_info = {
      data = {
        cluster_name        = var.cluster_name
        cluster_region      = var.region
        flux_version        = var.flux_version
        flux_artifact_url   = local.flux_artifact_url
        flux_sync_tag       = local.flux_sync_tag
        flux_sync_path      = var.sync_path
        flux_verify_subject = local.flux_verify_subject
        # The API server's addresses for the layers' NetworkPolicy peers: the two private-subnet
        # CIDRs (the control-plane ENIs) and the `kubernetes` Service's ClusterIP as a /32
        # (platform/kyverno/networkpolicy.yaml). One value for every layer, so each addresses the
        # API server the same way without a CIDR in Git (ADR 0011). Plain values, not a list: the
        # bootstrap Job writes each into a double-quoted YAML scalar (`printf '  %s: "%s"'`) and
        # exports it through `sh -c "export k=v"` (the module's bootstrap.sh), so a value with a
        # quote, a backslash or a space breaks the bootstrap, as the JSON and flow-sequence forms
        # did on the first live starts (#110). test/runtime-info.bats holds check:platform's
        # placeholders to that path. The upstream code: `scripts/bootstrap.sh` of the registry
        # module (v0.10.0, the `version` above), sections "Runtime info ConfigMap" and "Substitute runtime
        # info variables"; after a plan, a copy sits in the unit's `.terragrunt-cache/*/*/.terraform/
        # modules/flux_operator_bootstrap/`.
        api_server_cidr_a       = var.api_server_cidrs[0]
        api_server_cidr_b       = var.api_server_cidrs[1]
        kubernetes_service_cidr = "${cidrhost(var.service_ipv4_cidr, 1)}/32"
      }
    }
  }
}
