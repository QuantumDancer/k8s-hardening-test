# The unit lives in shared-services and is applied with its profile, so the sandbox, where agents
# run, cannot grant itself access elsewhere.
#
# Controls: OWASP-K8S-2025 K02, OWASP-K8S-2025 K09

include "root" {
  path   = find_in_parent_folders("root.hcl")
  expose = true
}

terraform {
  source = "${get_repo_root()}/infra/modules/identity"
}

locals {
  sandbox = read_terragrunt_config("${get_repo_root()}/infra/sandbox/account.hcl")
}

# The sandbox's account ID is read with the sandbox's own profile rather than from a `provisioner`
# output, so this unit neither depends on `provisioner` nor names an account ID. This provider
# only feeds `aws_caller_identity`: nothing is created in the sandbox with it, so it carries no
# default_tags.
#
# The assignments go to whatever account this provider signs into, and root.hcl's account guard
# covers only the provider it generates. The module therefore gets the sandbox's expected ID as an
# input and checks this provider's account against it, the same way the guard does: read at plan
# time and failing closed. OpenTofu may still print the value in a plan or in the postcondition
# diagnostic, so redact before pasting.
inputs = {
  expected_sandbox_account_id = run_cmd("--terragrunt-quiet", "${get_repo_root()}/scripts/confidential-value.sh", local.sandbox.locals.account_id_key)
}
generate "sandbox_provider" {
  path      = "sandbox_provider.tf"
  if_exists = "overwrite_terragrunt"
  contents  = <<-HCL
    provider "aws" {
      alias   = "sandbox"
      profile = "${local.sandbox.locals.profile}"
      region  = "${include.root.locals.region}"
    }
  HCL
}
