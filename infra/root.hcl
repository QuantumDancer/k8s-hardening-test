# Vendor formats were checked against Terragrunt v1.2.3 (docs/src/data/hcl: generate, get_env,
# path_relative_to_include, read_terragrunt_config) and OpenTofu v1.11.6
# (website/docs/language/state/encryption.mdx, settings/backends/local.mdx). The encryption
# block's key chain was also run through init, apply, re-plan and destroy on the pinned OpenTofu
# v1.13.10, with a local backend.

locals {
  account = read_terragrunt_config(find_in_parent_folders("account.hcl"))

  state_root = "${get_env("XDG_STATE_HOME", "${get_env("HOME")}/.local/state")}/k8s-hardening-test"
  unit       = path_relative_to_include()

  # A profile set in the provider wins over exported credentials, so the choice between the
  # account's SSO profile and the provisioner has to be made here, not in start.sh. Only the
  # sandbox has Region folders; a Region unit in another account would fail the account guard
  # below, because the provisioner lives in the sandbox.
  profile = split("/", local.unit)[1] == "_global" ? local.account.locals.profile : "k8sht-provisioner"

  region = "eu-central-1"

  # The orphan check lists per-session IAM roles by this path rather than by tag, which the tagging
  # API does not report for IAM.
  session_iam_path = "/k8sht-session/"

  # HCL cannot source shell, so the session scripts keep their own copy of this name, the Region,
  # the provisioner profile and the IAM path above in scripts/session-lib.sh; change both together.
  cluster_name = "k8sht"
}

generate "backend" {
  path      = "backend.tf"
  if_exists = "overwrite_terragrunt"
  contents  = <<-HCL
    terraform {
      backend "local" {
        path = "${local.state_root}/${local.unit}/terraform.tfstate"
      }
    }
  HCL
}

# Terragrunt's own `remote_state { encryption }` takes one key provider and cannot chain
# `external` into `pbkdf2`, so the block is generated here. The names below end up in the state
# metadata: renaming them later needs a `fallback`, not a rename.
generate "encryption" {
  path      = "encryption.tf"
  if_exists = "overwrite_terragrunt"
  contents  = <<-HCL
    terraform {
      encryption {
        # The passphrase script is addressed by absolute path, because tofu runs inside
        # .terragrunt-cache.
        key_provider "external" "passphrase" {
          command = ["${get_repo_root()}/scripts/state-passphrase.sh"]
        }
        key_provider "pbkdf2" "state" {
          chain = key_provider.external.passphrase
        }
        method "aes_gcm" "state" {
          keys = key_provider.pbkdf2.state
        }
        state {
          method   = method.aes_gcm.state
          enforced = true
        }
        plan {
          method   = method.aes_gcm.state
          enforced = true
        }
      }
    }
  HCL
}

# One provider for the account. Resources that live in another Region (the us-east-1 alerts) set
# the per-resource `region` argument of AWS provider v6 instead of using a second provider alias
# (hashicorp/terraform-provider-aws v6.75.0, guides/enhanced-region-support). `unit` tags
# everything so the orphan check can find leftovers.
generate "provider" {
  path      = "provider.tf"
  if_exists = "overwrite_terragrunt"
  contents  = <<-HCL
    provider "aws" {
      profile = "${local.profile}"
      region  = "${local.region}"

      default_tags {
        tags = {
          project = "k8s-hardening-test"
          unit    = "${local.unit}"
        }
      }
    }
  HCL
}

# The account guard (ADR 0016). `--terragrunt-quiet` keeps the ID out of Terragrunt's own output
# (run_cmd docs: "Doesn't print the output. The function still returns it."), but a failed
# postcondition still prints both IDs: redact before pasting.
generate "account_guard" {
  path      = "account_guard.tf"
  if_exists = "overwrite_terragrunt"
  contents  = <<-HCL
    data "aws_caller_identity" "account_guard" {
      lifecycle {
        postcondition {
          condition     = self.account_id == "${run_cmd("--terragrunt-quiet", "${get_repo_root()}/scripts/confidential-value.sh", local.account.locals.account_id_key)}"
          error_message = "Profile ${local.profile} does not sign into the account that <${local.account.locals.account_id_key}> names in confidential-values. Fix the profile's sso_account_id in the local AWS config, or the value in confidential-values (docs/account-bootstrap.md, step 1)."
        }
      }
    }
  HCL
}
