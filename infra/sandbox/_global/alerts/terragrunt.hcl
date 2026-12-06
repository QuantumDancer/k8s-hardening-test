# The alert topics of the account bootstrap: one SNS topic with an email subscription in the
# cluster Region and in us-east-1. They are their own unit so that later audit alarms can publish
# to the eu-central-1 topic without depending on the provisioner (ADR 0014).
#
# Controls: OWASP-K8S-2025 K10 (the topics deliver the provisioner alert)
#
# The address comes from an untracked terraform.auto.tfvars in this folder, see
# terraform.auto.tfvars.example.

include "root" {
  path = find_in_parent_folders("root.hcl")
}

terraform {
  source = "${get_repo_root()}/infra/modules/alerts"
}
