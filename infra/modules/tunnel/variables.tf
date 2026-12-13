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

variable "workstation_ipv6_prefix" {
  description = "The first four hextets of the workstation's IPv6 /64 (the optional `workstation-ipv6-prefix` confidential value), or empty. Stored without `::/64` so that the confidentiality scan, which matches literally, also catches any full address in the prefix."
  type        = string
  default     = ""
  sensitive   = true

  validation {
    condition     = var.workstation_ipv6_prefix == "" || can(regex("^([0-9a-fA-F]{1,4}:){3}[0-9a-fA-F]{1,4}$", var.workstation_ipv6_prefix))
    error_message = "<workstation-ipv6-prefix> must be the first four hextets of the /64, such as 2001:db8:1:2, without `::/64`."
  }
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
  description = "The in-cluster Service of the shared Gateway that every route ends in, on its HTTPS listener port (ADR 0018). Istio names it `<Gateway name>-istio` (`GetDefaultName` in Istio 1.32.1 pilot/pkg/config/kube/gatewaycommon)."
  type        = string
  default     = "https://gateway-istio.gateway.svc.cluster.local:443"

  validation {
    condition     = startswith(var.gateway_service_url, "https://")
    error_message = "gateway_service_url must be https://: the hop from cloudflared to the Gateway is TLS (ADR 0018)."
  }
}

variable "gateway_ca_pool" {
  description = "The ingress CA's certificate as a path inside the cloudflared pod, against which cloudflared verifies each Gateway listener. The Deployment mounts it from its Certificate's `ca.crt` (platform/ingress/cloudflared)."
  type        = string
  default     = "/etc/cloudflared/ingress-ca/ca.crt"
}
