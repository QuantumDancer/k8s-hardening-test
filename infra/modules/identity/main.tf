# The personas' identities in the organization's Identity Center (ADR 0002): one group per persona
# and team, one test user in each, one permission set per persona, and each group's assignment to
# the sandbox account.
#
# Every resource sets `region` to the Identity Center home Region (AWS provider v6,
# guides/enhanced-region-support), because Identity Center is administered there, while the
# generated provider points at the cluster Region.
#
# Controls: OWASP-K8S-2025 K02, OWASP-K8S-2025 K09
#
# K02: the personas' IAM is limited to describe and list, and every Kubernetes right comes from
# RBAC (ADR 0002). K09: the sessions are short and the users sign in through Identity Center.

terraform {
  required_version = ">= 1.11"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

locals {
  # Each group's persona, which picks its permission set. The two teams share the team lead and
  # developer personas; the team names are the tenancy contract's (ADR 0006).
  persona_of_group = {
    "k8sht-platform-engineer"    = "platform-engineer"
    "k8sht-it-security"          = "it-security"
    "k8sht-storefront-lead"      = "team-lead"
    "k8sht-storefront-developer" = "developer"
    "k8sht-payments-lead"        = "team-lead"
    "k8sht-payments-developer"   = "developer"
  }

  # The four personas, one permission set each.
  personas = toset(values(local.persona_of_group))

  instance_arn      = one(data.aws_ssoadmin_instances.this.arns)
  identity_store_id = one(data.aws_ssoadmin_instances.this.identity_store_ids)
}

# ---------------------------------------------------------------------------------------------
# The Identity Center instance
# ---------------------------------------------------------------------------------------------

# The instance is looked up, never named, so its ID stays out of the repo. ListInstances returns
# the instances created in or visible to the calling account, in the calling Region only, and an
# empty list in a Region without one (AWS IAM Identity Center API reference, ListInstances). This
# unit needs the organization instance, called in its home Region from the account that is its
# delegated administrator. Both are owner prerequisites (docs/account-bootstrap.md), so an empty
# list fails here with a message naming them, rather than later at the first resource.
data "aws_ssoadmin_instances" "this" {
  region = var.identity_center_region

  lifecycle {
    postcondition {
      condition     = length(self.arns) == 1
      error_message = "Expected one Identity Center instance in ${var.identity_center_region}, found ${length(self.arns)}. Check that identity_center_region is the Identity Center home Region and that the k8sht-shared-services profile's account is its delegated administrator (docs/account-bootstrap.md)."
    }
  }
}

# ---------------------------------------------------------------------------------------------
# Groups and test users
# ---------------------------------------------------------------------------------------------

# Limit: `aws_identitystore_*` resources take no tags, so the provider's default_tags never reach
# the groups, users or memberships, and a later orphan check cannot find them by tag. The `k8sht-`
# name prefix is the only handle (docs/account-bootstrap.md, step 8).
resource "aws_identitystore_group" "persona" {
  for_each = local.persona_of_group

  region            = var.identity_center_region
  identity_store_id = local.identity_store_id
  display_name      = each.key
  description       = "k8s-hardening-test ${each.value} persona"
}

# One test user per group, so the owner can sign in as each persona. The user name is the group's,
# with a `-test` suffix; the emails are plus-addresses of the owner's and stay in untracked tfvars.
# Users created through the API have no password: docs/account-bootstrap.md covers the console
# steps that give them one and register their MFA device.
resource "aws_identitystore_user" "test" {
  for_each = local.persona_of_group

  region            = var.identity_center_region
  identity_store_id = local.identity_store_id
  user_name         = "${each.key}-test"
  display_name      = "${each.key} test user"

  name {
    given_name  = each.key
    family_name = "test user"
  }

  emails {
    value   = var.test_user_emails[each.key]
    primary = true
  }

  # A typo in the tfvars keys would otherwise leave a group without its test user, or fail with
  # a bare "Invalid index".
  lifecycle {
    precondition {
      condition     = toset(keys(var.test_user_emails)) == toset(keys(local.persona_of_group))
      error_message = "test_user_emails needs one entry for each of the six k8sht- groups and no other key: ${join(", ", keys(local.persona_of_group))}."
    }
  }
}

resource "aws_identitystore_group_membership" "test" {
  for_each = local.persona_of_group

  region            = var.identity_center_region
  identity_store_id = local.identity_store_id
  group_id          = aws_identitystore_group.persona[each.key].group_id
  member_id         = aws_identitystore_user.test[each.key].user_id
}

# ---------------------------------------------------------------------------------------------
# Permission sets
# ---------------------------------------------------------------------------------------------

# One permission set per persona. In each assigned account Identity Center creates a role named
# `AWSReservedSSO_<permission set name>_<suffix>` (IAM Identity Center user guide, "Referencing
# permission sets in resource policies"), which the cluster's access entries key on later.
#
# A 1-hour session bounds how long stolen portal credentials stay useful (K09). PT1H is the
# provider default, but it is written out so that the control does not rest on a default.
resource "aws_ssoadmin_permission_set" "persona" {
  for_each = local.personas

  region           = var.identity_center_region
  instance_arn     = local.instance_arn
  name             = "k8sht-${each.key}"
  description      = "k8s-hardening-test ${each.key} persona"
  session_duration = "PT1H"
}

# Every persona gets the same two actions: enough for `aws eks update-kubeconfig`, nothing more.
# All Kubernetes rights come from RBAC through the access entries (ADR 0002). ListClusters has no
# resource type (Service Authorization Reference, Amazon EKS actions), so the resource is `*`; the
# set is assigned to the sandbox only, so `*` never reaches another account.
#
# TODO: IT security's read access to the audit log group arrives with that log group.
resource "aws_ssoadmin_permission_set_inline_policy" "persona" {
  for_each = local.personas

  region             = var.identity_center_region
  instance_arn       = local.instance_arn
  permission_set_arn = aws_ssoadmin_permission_set.persona[each.key].arn
  inline_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "WriteKubeconfig"
      Effect   = "Allow"
      Action   = ["eks:DescribeCluster", "eks:ListClusters"]
      Resource = "*"
    }]
  })

  # Removing the policy re-provisions the set to every account it is assigned to. Depending on
  # the assignments makes the destroy remove them first, so the two never race, as the provider
  # docs advise for policy attachments (aws_ssoadmin_account_assignment, "With Managed Policy
  # Attachment").
  depends_on = [aws_ssoadmin_account_assignment.sandbox]
}

# ---------------------------------------------------------------------------------------------
# Assignments to the sandbox
# ---------------------------------------------------------------------------------------------

# The sandbox's account ID, read through the unit's `aws.sandbox` provider, which signs in with
# the sandbox's profile. The ID is never written down, and this unit does not depend on
# `provisioner` for it.
#
# Because nothing written down confirms the ID, the postcondition rejects the two wrong accounts
# a misconfigured profile can plausibly reach: shared-services (this unit's own account, when
# both profiles carry the same sso_account_id) and the management account. Identity Center
# refuses a delegated administrator's assignment to the management account anyway, but only at
# apply, after the groups, users and permission sets already exist; the check fails the plan.
# root.hcl's account guard covers the units that apply in the sandbox itself.
data "aws_caller_identity" "shared_services" {}

data "aws_organizations_organization" "this" {
  return_organization_only = true
}

data "aws_caller_identity" "sandbox" {
  provider = aws.sandbox

  lifecycle {
    postcondition {
      condition     = self.account_id != data.aws_caller_identity.shared_services.account_id
      error_message = "The sandbox profile signs into shared-services, so the personas would be assigned there. Fix the sandbox profile's sso_account_id in the local AWS config (docs/account-bootstrap.md, step 1)."
    }
    postcondition {
      condition     = self.account_id != data.aws_organizations_organization.this.master_account_id
      error_message = "The sandbox profile signs into the organization's management account, so the personas would be assigned there. Fix its sso_account_id in the local AWS config (docs/account-bootstrap.md, step 1)."
    }
  }
}

# Each group gets its persona's permission set on the sandbox account and on no other account,
# so the personas reach nothing else in the organization.
resource "aws_ssoadmin_account_assignment" "sandbox" {
  for_each = local.persona_of_group

  region             = var.identity_center_region
  instance_arn       = local.instance_arn
  permission_set_arn = aws_ssoadmin_permission_set.persona[each.value].arn
  principal_type     = "GROUP"
  principal_id       = aws_identitystore_group.persona[each.key].group_id
  target_type        = "AWS_ACCOUNT"
  target_id          = data.aws_caller_identity.sandbox.account_id
}
