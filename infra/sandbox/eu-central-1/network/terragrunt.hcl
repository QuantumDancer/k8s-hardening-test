# The session's VPC (ADR 0004): the first per-session unit, which the cluster builds on.
#
# Controls: OWASP-K8S-2025 K10, CIS-EKSAM-1.1.0 5.4.3

include "root" {
  path   = find_in_parent_folders("root.hcl")
  expose = true
}

terraform {
  source = "${get_repo_root()}/infra/modules/network"
}

inputs = {
  session_iam_path = include.root.locals.session_iam_path
}
