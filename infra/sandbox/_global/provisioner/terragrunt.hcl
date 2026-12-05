# The provisioner role and its alert rules (ADR 0002, ADR 0014), part of the account bootstrap.
# Each Region's rule publishes to the alerts unit's topic in the same Region.
#
# Controls: OWASP-K8S-2025 K02, OWASP-K8S-2025 K10, CIS-EKSAM-1.1.0 4.1.1

include "root" {
  path   = find_in_parent_folders("root.hcl")
  expose = true
}

terraform {
  source = "${get_repo_root()}/infra/modules/provisioner"
}

dependency "alerts" {
  config_path = "../alerts"

  # Mocks let a never-applied stack plan, and let `run --all destroy` finish when a half-done
  # teardown has already emptied the alerts state: without "destroy" here, Terragrunt refuses to
  # destroy this unit because its dependency has no outputs (Terragrunt v1.2.3,
  # docs/src/data/hcl/blocks/dependency.mdx; tested). Mocks never reach apply, which is left
  # out of the list: an unset list would allow every command.
  #
  # The mock ARNs leave the account ID empty, which the provider's ARN validation accepts
  # (terraform-provider-aws v6.75.0, internal/verify/validate.go, ValidARNCheck), so a plan
  # with mocks passes and no 12-digit number trips the confidentiality hook.
  mock_outputs = {
    topic_arns = {
      (include.root.locals.region) = "arn:aws:sns:${include.root.locals.region}::k8sht-alerts"
      "us-east-1"                  = "arn:aws:sns:us-east-1::k8sht-alerts"
    }
  }
  mock_outputs_allowed_terraform_commands = ["validate", "plan", "destroy"]
}

inputs = {
  alert_topic_arns = dependency.alerts.outputs.topic_arns
}
