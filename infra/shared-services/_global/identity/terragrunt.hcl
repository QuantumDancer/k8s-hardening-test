# The personas' identities in Identity Center: the `k8sht-` groups, one test user each, one
# permission set per persona, and their assignments to the sandbox account (ADR 0002). The unit
# lives in shared-services and is applied with its profile, so the sandbox, where agents run,
# cannot grant itself access elsewhere.
#
# Controls: OWASP-K8S-2025 K02, OWASP-K8S-2025 K09
#
# The test users' emails and the Identity Center home Region come from an untracked
# terraform.auto.tfvars in this folder, see terraform.auto.tfvars.example.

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

# root.hcl generates one provider, for the account the unit lives in (shared-services here). The
# assignments also need the sandbox's account ID. It is read with the sandbox's own profile rather
# than from a `provisioner` output, so this unit neither depends on `provisioner` nor names an
# account ID. The profile name comes from the sandbox's account.hcl, so it is spelled in one place.
# This provider only feeds `aws_caller_identity`: nothing is created in the sandbox with it, so it
# carries no default_tags.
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
