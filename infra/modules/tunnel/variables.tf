variable "account_id" {
  description = "The Cloudflare account ID (the `cloudflare-account-id` confidential value)."
  type        = string
  sensitive   = true
}

variable "zone_id" {
  description = "The ID of the test domain's Cloudflare zone (the `cloudflare-zone-id` confidential value)."
  type        = string
  sensitive   = true
}

variable "test_domain" {
  description = "The test domain (the `test-domain` confidential value). Each published hostname is a label under it."
  type        = string
  sensitive   = true
}

variable "owner_email" {
  description = "The owner's email, the only identity the Access policy includes (the `owner-email` confidential value)."
  type        = string
  sensitive   = true
}

variable "workstation_ip" {
  description = "The workstation's egress IPv4 address (the `workstation-ip` confidential value), which the Access policy requires."
  type        = string
  sensitive   = true
}

variable "hostnames" {
  description = "The published hostnames, as labels under the test domain. An explicit list, not a wildcard (ADR 0004)."
  type        = list(string)
  default     = ["flux", "storefront"]

  validation {
    condition     = length(var.hostnames) > 0 && alltrue([for host in var.hostnames : can(regex("^[a-z0-9]([a-z0-9-]*[a-z0-9])?$", host))])
    error_message = "hostnames must be a non-empty list of single DNS labels, which no wildcard fits."
  }
}

variable "tunnel_name" {
  description = "The tunnel's name, which also prefixes the Access application and policy names."
  type        = string
  default     = "k8sht"
}

variable "gateway_service_url" {
  description = "The in-cluster Service of the shared Gateway that every route ends in. Istio names it `<Gateway name>-istio`."
  type        = string
  default     = "http://gateway-istio.gateway.svc.cluster.local:80"
}
