variable "cluster_name" {
  description = "Name of the session's EKS cluster, for the providers' token and for cluster-vars."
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
  description = "The cluster Region (root.hcl), for the providers' token and for cluster-vars."
  type        = string
}

variable "aws_profile" {
  description = "The local AWS profile the providers' token is fetched through (root.hcl)."
  type        = string
}

variable "repo_url" {
  description = "HTTPS URL of the public repo that Flux syncs anonymously."
  type        = string
}

variable "sync_ref" {
  description = "The branch of the repo that Flux syncs (K8SHT_FLUX_REF, default main), without a refs/heads/ prefix."
  type        = string

  validation {
    condition     = length(var.sync_ref) > 0 && !startswith(var.sync_ref, "refs/")
    error_message = "sync_ref is a branch name such as main or inc3/84-flux-bootstrap, without refs/heads/."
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
