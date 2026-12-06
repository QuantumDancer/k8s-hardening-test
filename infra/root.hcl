# The one Terragrunt root every unit includes (ADR 0001). It generates, next to each unit's module
# copy, the local backend, the state and plan encryption and the AWS provider.
#
# Vendor formats were checked against Terragrunt v1.2.3 (docs/src/data/hcl: generate, get_env,
# path_relative_to_include, read_terragrunt_config) and OpenTofu v1.11.6
# (website/docs/language/state/encryption.mdx, settings/backends/local.mdx). The encryption
# block's key chain was also run through init, apply, re-plan and destroy on the pinned OpenTofu
# v1.13.10, with a local backend.

locals {
  # Each account folder holds a tracked account.hcl that names its repo-chosen AWS profile. The
  # profile name is not confidential (the owner defines it in the local AWS config), so a fresh
  # clone plans without an untracked file.
  account = read_terragrunt_config(find_in_parent_folders("account.hcl"))

  # State lives outside the repo, in the owner's XDG state directory, so `git clean` cannot
  # destroy it. The key is the unit's path relative to this file, which is the same in the main
  # checkout and in every linked worktree, so all of them see one state.
  state_root = "${get_env("XDG_STATE_HOME", "${get_env("HOME")}/.local/state")}/k8s-hardening-test"
  unit       = path_relative_to_include()

  # The cluster Region, and the one every account's provider uses. Units that need it read it
  # through `include.root.locals.region`; the alerts module takes it from its provider.
  region = "eu-central-1"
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
        # enforced makes tofu fail rather than write unencrypted state or plans.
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
      profile = "${local.account.locals.profile}"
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

# The account's profile is the only thing that decides where a unit applies, and the repo cannot
# check its account ID against anything, because no ID is written down. One wrong value in the
# local AWS config once pointed the sandbox profile at the management account, and alerts and
# provisioner were applied there. No unit of this repo belongs in the management account (that is
# the organization repo's job), so every unit refuses to plan when its profile signs in there.
#
# Any member account may call DescribeOrganization. `return_organization_only` keeps the data
# source from also calling ListAccounts and the other APIs only the management account or a
# delegated administrator may call (terraform-provider-aws v6, d/organizations_organization).
generate "account_guard" {
  path      = "account_guard.tf"
  if_exists = "overwrite_terragrunt"
  contents  = <<-HCL
    data "aws_organizations_organization" "account_guard" {
      return_organization_only = true
    }

    data "aws_caller_identity" "account_guard" {
      lifecycle {
        postcondition {
          condition     = self.account_id != data.aws_organizations_organization.account_guard.master_account_id
          error_message = "Profile ${local.account.locals.profile} signs into the organization's management account. Fix its sso_account_id in the local AWS config (docs/account-bootstrap.md, step 1)."
        }
      }
    }
  HCL
}
