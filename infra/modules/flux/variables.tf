variable "cluster_name" {
  description = "Name of the session's EKS cluster, for the providers' token and for flux-runtime-info."
  type        = string
}

variable "endpoint" {
  description = "The cluster's Kubernetes API endpoint."
  type        = string
}

variable "certificate_authority_data" {
  description = "Base64-encoded CA certificate of the API endpoint."
  type        = string
}

variable "region" {
  description = "The cluster Region (root.hcl), for the providers' token and for flux-runtime-info."
  type        = string
}

variable "aws_profile" {
  description = "The local AWS profile the providers' token is fetched through (root.hcl)."
  type        = string
}

variable "api_server_cidrs" {
  description = "The CIDRs of the cluster's private subnets, where EKS puts the control-plane network interfaces (ADR 0011). The API server is reached, and calls the Kyverno webhook, from addresses in them."
  type        = list(string)

  validation {
    condition     = length(var.api_server_cidrs) == 2
    error_message = "api_server_cidrs must hold exactly the two private-subnet CIDRs; the platform's NetworkPolicies name two (api_server_cidr_a, api_server_cidr_b)."
  }
}

variable "service_ipv4_cidr" {
  description = "The cluster's Service CIDR. The node DNS address, which every pod's resolver points at, is its .10 (EKS user guide, automode/auto-net-pol.adoc)."
  type        = string
}

variable "cloudflare_account_id" {
  description = "The Cloudflare account ID (the `cloudflare-account-id` confidential value), by which the tunnel's token is read."
  type        = string
  sensitive   = true
}

variable "tunnel_id" {
  description = "The ID of the `tunnel` unit's tunnel, whose token `cloudflared` runs with (ADR 0013)."
  type        = string
}

variable "test_domain" {
  description = "The test domain (the `test-domain` confidential value), which the ingress layer's Gateway listeners are named under. Not marked sensitive, unlike in the `tunnel` unit: it goes into a ConfigMap the bootstrap module iterates over, and the name is in public DNS anyway."
  type        = string
}

variable "artifact_url" {
  description = "The oci:// URL of the public GHCR package that holds the platform artifact. Lowercase, as GHCR requires."
  type        = string
}

variable "repository" {
  description = "Owner and name of the repo whose publish workflow signs the platform artifact, as GitHub displays them (the certificate subject is case-sensitive)."
  type        = string
}

variable "sync_ref" {
  description = "The branch whose platform artifact Flux syncs (K8SHT_FLUX_REF, default main), without a refs/heads/ prefix."
  type        = string

  # The OCI distribution spec (v1.1.1, "Pulling manifests") allows a tag matching
  # `[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}`: at most 128 characters, not starting with `.` or `-`;
  # publish.yml checks the same rule. A branch that does not fit fails here, before an apply, not
  # as a missing artifact in a session.
  validation {
    condition     = !startswith(var.sync_ref, "refs/") && can(regex("^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}$", replace(var.sync_ref, "/", "-")))
    error_message = "sync_ref is a branch name such as main or inc3/84-flux-bootstrap, without refs/heads/, and with `/` replaced by `-` it must be a valid OCI tag, because that is the artifact's tag: at most 128 characters of letters, digits, `.`, `_` and `-`, not starting with `.` or `-`."
  }
}

variable "sync_path" {
  description = "The directory of the repo that holds the cluster's Flux Kustomizations."
  type        = string
  default     = "clusters/sandbox"
}

variable "flux_version" {
  description = "The Flux distribution's semver range (at least 2.8, ADR 0007)."
  type        = string
  default     = "2.10.x"
}

variable "operator_chart_version" {
  description = "The pinned version of the Flux Operator chart."
  type        = string
  default     = "0.64.1"
}

variable "cluster_arn" {
  description = "ARN of the session's EKS cluster, which the `tenants` layer registers in Argo CD as `in-cluster` (the capability identifies clusters by ARN)."
  type        = string
}

variable "argocd_capability_role_arn" {
  description = "ARN of the Argo CD capability's IAM role, from the `argocd` unit."
  type        = string
}

variable "argocd_capability_group" {
  description = "Kubernetes group the `argocd` unit sets on the capability's access entry, from its `capability_group` output. The deploy RBAC binds it."
  type        = string
}

variable "group_ids" {
  description = "Identity Center group ID of each persona group, keyed by group name: the `identity` unit's output, which the AppProjects' roles and the Argo CD capability's mappings use."
  type        = map(string)
  sensitive   = true

  validation {
    condition = toset(keys(var.group_ids)) == toset([
      "k8sht-platform-engineer",
      "k8sht-it-security",
      "k8sht-storefront-lead",
      "k8sht-storefront-developer",
      "k8sht-payments-lead",
      "k8sht-payments-developer",
    ])
    error_message = "group_ids needs one entry for each of the six k8sht- groups and no other key."
  }
}
