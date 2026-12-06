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

  # Units under an account's `_global/` folder are the account bootstrap and keep the account's SSO
  # profile. Every other unit sits in a Region folder (`<account>/<region>/<unit>`) and is
  # per-session: it applies as the provisioner, through the cached `credential_process` profile
  # (scripts/provisioner-credentials.sh, ADR 0002, docs/session.md). A profile set in the provider
  # wins over exported credentials, so the choice has to be made here, not in start.sh. Only the
  # sandbox has Region folders; a Region unit in another account would fail the account guard
  # below, because the provisioner lives in the sandbox.
  profile = split("/", local.unit)[1] == "_global" ? local.account.locals.profile : "k8sht-provisioner"

  # The cluster Region, and the one every account's provider uses. Units that need it read it
  # through `include.root.locals.region`; the alerts module takes it from its provider.
  region = "eu-central-1"

  # Every per-session IAM role lives on this path, so the orphan check can list them by path
  # rather than rely on tags, which the tagging API does not report for IAM. Units pass it to their
  # modules as the `session_iam_path` input.
  session_iam_path = "/k8sht-session/"

  # The session's one EKS cluster. EKS derives the control plane log group from it
  # (`/aws/eks/<name>/cluster`). HCL cannot source shell, so the session scripts keep their own
  # copy of this name, the Region, the provisioner profile and the IAM path above in
  # scripts/session-lib.sh; change both together.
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

# The account's profile is the only thing that decides where a unit applies. One wrong value in
# the local AWS config once pointed the sandbox profile at the management account, and alerts and
# provisioner were applied there. A "not the management account" check would still let a profile
# pointed at another member account (shared-services, say) plan and apply in the wrong place, so
# every unit compares the profile's real account with the exact ID its account folder expects.
#
# The expected ID is the one the owner already keeps in the untracked `confidential-values` file
# (see confidential-values.example), under the key `account.hcl` names. It is read at plan time
# by scripts/confidential-value.sh, which finds the file through the shared Git directory, so a
# linked worktree sees it too. It fails closed: a missing file, key or value fails the plan with
# a message that names the key, and an unchecked account is never planned. `--terragrunt-quiet`
# keeps the ID out of Terragrunt's own output (run_cmd docs: "Doesn't print the output. The
# function still returns it."); the docs add that OpenTofu still prints such a value unless it is
# a sensitive variable. Here it is not: the ID is written into the generated account_guard.tf
# inside the untracked .terragrunt-cache, and OpenTofu's postcondition diagnostic shows both IDs
# it compared when the check fails (seen live). The error_message below names the key, but the
# diagnostic around it does not hide the IDs, so redact output before pasting it anywhere public.
#
# An exact match also covers the management account, which no unit of this repo belongs in (that
# is the organization repo's job), so no DescribeOrganization call is needed.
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
