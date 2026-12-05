# The provisioner role (ADR 0002), part of the account bootstrap.
#
# Controls: OWASP-K8S-2025 K02, CIS-EKSAM-1.1.0 4.1.1

include "root" {
  path = find_in_parent_folders("root.hcl")
}

terraform {
  source = "${get_repo_root()}/infra/modules/provisioner"
}
