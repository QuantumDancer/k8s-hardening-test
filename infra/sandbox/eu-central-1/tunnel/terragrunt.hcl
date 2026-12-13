# Controls: OWASP-K8S-2025 K06

include "root" {
  path   = find_in_parent_folders("root.hcl")
  expose = true
}

terraform {
  source = "${get_repo_root()}/infra/modules/tunnel"
}

inputs = {
  account_id              = run_cmd("--terragrunt-quiet", "${get_repo_root()}/scripts/confidential-value.sh", "cloudflare-account-id")
  zone_id                 = run_cmd("--terragrunt-quiet", "${get_repo_root()}/scripts/confidential-value.sh", "cloudflare-zone-id")
  test_domain             = run_cmd("--terragrunt-quiet", "${get_repo_root()}/scripts/confidential-value.sh", "test-domain")
  owner_email             = run_cmd("--terragrunt-quiet", "${get_repo_root()}/scripts/confidential-value.sh", "owner-email")
  workstation_ip          = run_cmd("--terragrunt-quiet", "${get_repo_root()}/scripts/confidential-value.sh", "workstation-ip")
  workstation_ipv6_prefix = run_cmd("--terragrunt-quiet", "${get_repo_root()}/scripts/confidential-value.sh", "--optional", "workstation-ipv6-prefix")
}
