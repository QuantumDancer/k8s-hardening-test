# The provisioner (ADR 0002): the one non-human IAM role that builds the cluster and bootstraps
# Flux, and the break-glass path. `start.sh` and `stop.sh` assume it once each from the owner's
# sandbox SSO admin session. Every assumption alerts (ADR 0014), see alert.tf.
#
# Controls: OWASP-K8S-2025 K02, CIS-EKSAM-1.1.0 4.1.1

terraform {
  required_version = ">= 1.11"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

# ---------------------------------------------------------------------------------------------
# Who may assume it: exactly the sandbox's SSO AdministratorAccess role
# ---------------------------------------------------------------------------------------------

# Identity Center names the role it creates in each account for a permission set
# `AWSReservedSSO_<permission-set-name>_<unique-suffix>`, under the path
# `/aws-reserved/sso.amazonaws.com/<region>/`, or with no Region segment when Identity Center's
# home Region is us-east-1 (IAM Identity Center user guide, "Referencing permission sets in
# resource policies, Amazon EKS Cluster config maps, and AWS KMS key policies"). The path prefix
# covers both forms. The docs' example suffixes are 16 lowercase hex characters; the regex accepts
# any length of lowercase hex, so it does not rest on an undocumented length. A suffix of another
# shape fails the postcondition below rather than widening the trust.
#
# The regex is anchored, because `name_regex` is applied unanchored to the list AWS returns
# (terraform-provider-aws v6.75.0, website/docs/d/iam_roles.html.markdown): without `^` and `$`, a
# future permission set named `AdministratorAccess_Extra`, or `XAdministratorAccess`, would match
# too. The postcondition stops the apply unless exactly one role matches, so a duplicated or
# renamed SSO role fails loudly instead of widening or silently dropping the trust.
data "aws_iam_roles" "sso_admin" {
  name_regex  = "^AWSReservedSSO_AdministratorAccess_[0-9a-f]+$"
  path_prefix = "/aws-reserved/sso.amazonaws.com/"

  lifecycle {
    postcondition {
      condition     = length(self.arns) == 1
      error_message = "Expected exactly one AWSReservedSSO_AdministratorAccess_* role in the sandbox, found ${length(self.arns)}. Check the permission set's assignments to the sandbox in IAM Identity Center."
    }
  }
}

# The trust names the exact role ARN rather than AWS's documented pattern (the account root as
# principal with `ArnLike aws:PrincipalArn .../AWSReservedSSO_AdministratorAccess_*`), so that a
# future permission set whose name merely starts the same cannot reach the provisioner. The cost:
# Identity Center gives the role a new suffix if every assignment of the permission set to the
# sandbox is removed and one is made again, and the trust then names a role that no longer
# exists. Re-applying this unit picks up the new ARN (docs/account-bootstrap.md).
#
# The role keeps the default path `/`: the alert rule matches the ARN as the caller passes it to
# AssumeRole, and a path would be one more part of that string to get right.
resource "aws_iam_role" "provisioner" {
  name = "k8sht-provisioner"

  # Credentials expire with the session they were made for (spec #51, story 21).
  max_session_duration = 3600

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "OwnerSsoAdminOnly"
      Effect    = "Allow"
      Principal = { AWS = one(data.aws_iam_roles.sso_admin.arns) }
      Action    = "sts:AssumeRole"
    }]
  })
}

# An exception (ADR 0002, "A least-privilege provisioner policy"): a hand-written policy covering
# EKS, IAM, KMS, VPC and GuardDuty is a project of its own. Production alternative: that
# least-privilege policy, ideally with a permissions boundary.
# TODO: replace AdministratorAccess with a least-privilege policy once the cluster units exist
# and their API calls can be read from CloudTrail.
resource "aws_iam_role_policy_attachment" "administrator_access" {
  role       = aws_iam_role.provisioner.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
