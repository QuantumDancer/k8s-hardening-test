# This unit is only ever applied, never destroyed: stop.sh removes it from state, because the
# cluster it lives in is about to be deleted.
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
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 5.30"
    }
  }
}

# The bootstrap module does not need the API at plan time, so this unit plans before the cluster
# exists.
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

provider "cloudflare" {}

locals {
  # Flux syncs the branch's platform artifact from GHCR, not Git: source-controller cannot read
  # this repository's SHA-256 object format (ADR 0007). The artifact's tag (the branch with `/` as
  # `-`) is derived the same way in .github/workflows/publish.yml, scripts/session-lib.sh and this
  # unit's terragrunt.hcl, and the artifact URL is written in all three too (`ARTIFACT_REPOSITORY`
  # in publish.yml): change them together.
  #
  # `flux_artifact_url` only aliases the variable: test/flux-sync.bats reads the module and the
  # manifest alike by stripping `local.`, so every value the sync block names must be a `local.`.
  flux_artifact_url = var.artifact_url
  flux_sync_tag     = replace(var.sync_ref, "/", "-")

  # The Kubernetes group the Argo CD capability's access entry puts its requests in, which the
  # platform's RBAC binds (the `access` layer and each team namespace). It is written here and
  # nowhere else. `k8sht:argocd` needs the auto-created access entry to accept `kubernetesGroups`;
  # if #151's live check 3 says it does not, make this the line below instead:
  #   argocd_capability_group = "eks-access-entry:${var.argocd_capability_role_arn}"
  argocd_capability_group = "k8sht:argocd"

  # Fulcio's SAN for a GitHub Actions run is `job_workflow_ref`,
  # `<owner>/<repo>/<workflow path>@<ref>`, prefixed with the server URL (sigstore/fulcio
  # docs/oid-info.md and docs.github.com OIDC reference). Only `.` needs escaping: the `sync_ref` validation in variables.tf keeps every other
  # regexp metacharacter out.
  # The dots are escaped as the class `[.]`, not `\.`: the value also travels through the
  # bootstrap Job's runtime-info ConfigMap, which writes it into a double-quoted YAML scalar, where
  # `\.` is an invalid escape that failed the first live bootstrap (#107).
  flux_verify_subject = "^https://github[.]com/${replace(var.repository, ".", "[.]")}/[.]github/workflows/publish[.]yml@refs/heads/${replace(var.sync_ref, ".", "[.]")}$"

  flux_system_labels = {
    "pod-security.kubernetes.io/enforce"         = "restricted"
    "pod-security.kubernetes.io/enforce-version" = "latest"
    "k8s-hardening-test/namespace-type"          = "platform"
    "k8s-hardening-test/owner"                   = "platform-engineering"
  }

  platform_toleration = {
    key      = "k8s-hardening-test/pool"
    operator = "Equal"
    value    = "platform"
    effect   = "NoSchedule"
  }

  # The distribution manifests ship inside the Flux Operator, so no `artifact` is set and nothing
  # else is pulled. The `verify` patch is Flux Operator's documented way to add cosign keyless
  # verification to the generated `OCIRepository` (v0.64.1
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
      # Flux's default policies include an `allow-egress` that lets every Flux pod reach anywhere,
      # which under additive NetworkPolicy semantics would cancel the egress limits of
      # network-policy.tf. Same value in clusters/sandbox/flux/fluxinstance.yaml.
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

# Owned here instead of by the module (`create_bootstrap_namespace = false`) so that it can carry a
# PSA label the module's `common_metadata` would also put on `flux-system`. It is `baseline`, not
# `restricted`: the Job's pod fails `restricted` (allowPrivilegeEscalation, capabilities,
# runAsNonRoot, seccompProfile) and the module v0.10.0 has no securityContext input for it. The
# namespace is on the PSA level allowlist (platform/policies/require-namespace-psa-level.yaml), and
# the Kyverno pod policy for 4.2.5 excludes it (platform/policies/require-no-privilege-escalation.yaml).
#
# Controls: OWASP-K8S-2025 K01, OWASP-K8S-2025 K07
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

# `cloudflared`'s namespace is this unit's, not Flux's, so that the token Secret has a place to go
# before the `ingress` layer starts, and pruning that layer never deletes the Secret.
#
# Controls: OWASP-K8S-2025 K01, OWASP-K8S-2025 K07
resource "kubernetes_namespace_v1" "cloudflared" {
  metadata {
    name = "cloudflared"
    labels = {
      "pod-security.kubernetes.io/enforce"         = "restricted"
      "pod-security.kubernetes.io/enforce-version" = "latest"
      "k8s-hardening-test/namespace-type"          = "platform"
      "k8s-hardening-test/owner"                   = "platform-engineering"
      "istio.io/dataplane-mode"                    = "ambient"
    }
  }
}

# The token is in this unit's state alone (ADR 0013), which stop.sh drops; no other unit outputs it.
data "cloudflare_zero_trust_tunnel_cloudflared_token" "session" {
  account_id = var.cloudflare_account_id
  tunnel_id  = var.tunnel_id
}

# `data_wo` keeps the value out of this resource's state; the revision stays 1 because the state
# ends with the session.
#
# Controls: OWASP-K8S-2025 K08, CIS-EKSAM-1.1.0 4.4.1
resource "kubernetes_secret_v1" "tunnel_token" {
  metadata {
    name      = "tunnel-token"
    namespace = kubernetes_namespace_v1.cloudflared.metadata[0].name
  }
  data_wo = {
    token = data.cloudflare_zero_trust_tunnel_cloudflared_token.session.token
  }
  data_wo_revision = 1
}

module "flux_operator_bootstrap" {
  source  = "controlplaneio-fluxcd/flux-operator-bootstrap/kubernetes"
  version = "0.11.0"

  revision = 1

  # The module's `timeout` (v0.10.0 variables.tf, default 10m) is shared by the Helm release and the
  # wait for the FluxInstance to be Ready, so a bootstrap that can never finish (source-controller
  # unable to pull the artifact) ends here instead of after 10 minutes. 4 minutes: the bootstrap
  # measured 1m18s (#107), including a cold Auto Mode node launch, so about three times that; a
  # bootstrap past it is stuck, not slow.
  timeout = "4m"

  # The bootstrap namespace is this unit's own (above), so the module's `common_metadata` reaches
  # only `flux-system`. The same labels are in the FluxInstance's `commonMetadata`, so they hold
  # once Flux adopts the namespace and the bootstrap stops writing it (the module's README,
  # "Common metadata on created namespaces").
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
    # Keep the Flux Operator's values in step with the HelmRelease that takes the release over
    # (clusters/sandbox/flux/helmrelease.yaml), or the takeover moves the pod.
    operator_chart = {
      version = var.operator_chart_version
      values_yaml = yamlencode({
        web          = { enabled = false }
        nodeSelector = { "karpenter.sh/nodepool" = "platform" }
        tolerations  = [local.platform_toleration]
      })
    }
  }

  # The affinity replaces the module's default `kubernetes.io/os=linux`, so that is repeated.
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

  # Why `runtime_info` and not a ConfigMap of this unit's own: the bootstrap Job writes the
  # ConfigMap before it applies the `FluxInstance` (v0.10.0 README, "Runtime Info and Variable
  # Substitution"), so every layer finds it on its first reconcile. A ConfigMap this unit wrote
  # after the module returned came after Flux had started, and every layer failed once and waited
  # out its one-minute retry. The other fix, writing our own ConfigMap first, would need
  # `flux-system` to exist beforehand, but the module creates that namespace; making it this unit's
  # too would take over a namespace the module labels and the FluxInstance later adopts, for the
  # sake of one name. The price is the fixed name
  # `flux-runtime-info`, which the layers' `substituteFrom` use.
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
        # Plain values, not a list: the bootstrap Job writes each into a double-quoted YAML scalar
        # (`printf '  %s: "%s"'`) and exports it through `sh -c "export k=v"` (the module's
        # bootstrap.sh), so a value with a quote, a backslash or a space breaks the bootstrap, as
        # the JSON and flow-sequence forms did on the first live starts (#110).
        # test/runtime-info.bats holds check:platform's placeholders to that path. The upstream
        # code: `scripts/bootstrap.sh` of the registry module (v0.10.0), sections "Runtime info
        # ConfigMap" and "Substitute runtime info variables".
        api_server_cidr_a       = var.api_server_cidrs[0]
        api_server_cidr_b       = var.api_server_cidrs[1]
        kubernetes_service_cidr = "${cidrhost(var.service_ipv4_cidr, 1)}/32"
        test_domain             = var.test_domain

        # The Argo CD capability's wiring (ADR 0006): the `tenants` layer writes the cluster
        # registration and the projects' role groups from these, so no ID is in the repo. The
        # Applications follow `flux_sync_tag`, the same branch tag as the platform artifact. The
        # IDs are `nonsensitive` because the bootstrap module iterates this map, which a sensitive
        # value would forbid; the repo's rule keeps them out of Git, and evidence redacts them.
        cluster_arn                   = var.cluster_arn
        argocd_capability_role_arn    = var.argocd_capability_role_arn
        argocd_capability_group       = local.argocd_capability_group
        group_id_platform_engineer    = nonsensitive(var.group_ids["k8sht-platform-engineer"])
        group_id_it_security          = nonsensitive(var.group_ids["k8sht-it-security"])
        group_id_storefront_lead      = nonsensitive(var.group_ids["k8sht-storefront-lead"])
        group_id_storefront_developer = nonsensitive(var.group_ids["k8sht-storefront-developer"])
        group_id_payments_lead        = nonsensitive(var.group_ids["k8sht-payments-lead"])
        group_id_payments_developer   = nonsensitive(var.group_ids["k8sht-payments-developer"])
      }
    }
  }
}
