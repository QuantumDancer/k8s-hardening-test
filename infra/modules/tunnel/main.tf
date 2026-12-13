# Vendor formats were checked against terraform-provider-cloudflare v5.30.0 (docs/resources:
# zero_trust_tunnel_cloudflared, _config, dns_record, zero_trust_access_policy and _application).
# The token is not output: the `flux` unit reads it by this unit's tunnel ID (ADR 0013).
#
# Controls: OWASP-K8S-2025 K06 (the only way in is Access, and no AWS load balancer exists)

terraform {
  required_version = ">= 1.11"
  required_providers {
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 5.30"
    }
  }
}

provider "cloudflare" {}

locals {
  fqdns = { for host in var.hostnames : host => "${host}.${var.test_domain}" }
}

resource "cloudflare_zero_trust_tunnel_cloudflared" "session" {
  account_id = var.account_id
  name       = var.tunnel_name
  config_src = "cloudflare"
}

# No `overwrite`: a name that already has a record must fail the apply, not replace it.
resource "cloudflare_dns_record" "published" {
  for_each = local.fqdns

  zone_id = var.zone_id
  name    = each.value
  type    = "CNAME"
  content = "${cloudflare_zero_trust_tunnel_cloudflared.session.id}.cfargotunnel.com"
  proxied = true
  ttl     = 1
}

resource "cloudflare_zero_trust_tunnel_cloudflared_config" "session" {
  account_id = var.account_id
  tunnel_id  = cloudflare_zero_trust_tunnel_cloudflared.session.id

  # `match_sn_ito_host` sends the public hostname as SNI, so Istio picks that hostname's listener and
  # cloudflared verifies the certificate by that name (ADR 0018). The provider spells the API's
  # `matchSNItoHost` this way (v5.30.0 schema).
  config = {
    ingress = concat(
      [for host, fqdn in local.fqdns : {
        hostname = fqdn
        service  = var.gateway_service_url
        origin_request = {
          ca_pool           = var.gateway_ca_pool
          match_sn_ito_host = true
        }
      }],
      [{ service = "http_status:404" }],
    )
  }
}

resource "cloudflare_zero_trust_access_policy" "owner" {
  account_id = var.account_id
  name       = "${var.tunnel_name} owner from the workstation"
  decision   = "allow"

  include = [{ email = { email = var.owner_email } }]
  require = [{ ip = { ip = "${var.workstation_ip}/32" } }]
}

resource "cloudflare_zero_trust_access_application" "published" {
  account_id = var.account_id
  name       = "${var.tunnel_name} published hostnames"
  type       = "self_hosted"

  destinations = [for fqdn in values(local.fqdns) : {
    type = "public"
    uri  = fqdn
  }]
  policies = [{
    id         = cloudflare_zero_trust_access_policy.owner.id
    precedence = 1
  }]
  session_duration = "1h"
}
