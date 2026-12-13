output "tunnel_id" {
  description = "The tunnel's ID, by which the `flux` unit reads the token. The token is not an output (ADR 0013)."
  value       = cloudflare_zero_trust_tunnel_cloudflared.session.id
}
