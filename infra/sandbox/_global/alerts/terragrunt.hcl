# Controls: OWASP-K8S-2025 K10 (the topics deliver the provisioner alert)

include "root" {
  path = find_in_parent_folders("root.hcl")
}

terraform {
  source = "${get_repo_root()}/infra/modules/alerts"
}
