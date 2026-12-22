# Vendor formats checked against terraform-provider-aws `aws_eks_pod_identity_association` and the
# EKS user guide (pod-id-role.html, pod-id-abac.html: trust principal, actions and session tags).
#
# Controls: OWASP-K8S-2025 K08, OWASP-K8S-2025 K02

terraform {
  required_version = ">= 1.11"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.25"
    }
    time = {
      source  = "hashicorp/time"
      version = "~> 0.13"
    }
  }
}

locals {
  entries = {
    for entry in flatten([
      for team, accounts in var.team_access : [
        for service_account, config in accounts : {
          key             = "${team}/${service_account}"
          team            = team
          service_account = service_account
          policy          = config.policy
        }
      ]
    ]) : entry.key => entry
  }
}

resource "aws_iam_role" "this" {
  for_each = local.entries

  name = "k8sht-${each.value.team}-${each.value.service_account}"
  path = var.session_iam_path

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "pods.eks.amazonaws.com" }
      Action    = ["sts:AssumeRole", "sts:TagSession"]
      Condition = {
        StringEquals = {
          "aws:RequestTag/kubernetes-namespace"       = each.value.team
          "aws:RequestTag/kubernetes-service-account" = each.value.service_account
        }
      }
    }]
  })
}

resource "aws_iam_role_policy" "this" {
  for_each = { for key, entry in local.entries : key => entry if entry.policy != null }

  name   = "permissions"
  role   = aws_iam_role.this[each.key].name
  policy = each.value.policy
}

# CreateCapability was rejected 41 ms after its role (#151); an association may race the same way.
resource "time_sleep" "role_propagation" {
  for_each = local.entries

  create_duration = "30s"

  triggers = {
    role_arn = aws_iam_role.this[each.key].arn
  }
}

resource "aws_eks_pod_identity_association" "this" {
  for_each = local.entries

  cluster_name    = var.cluster_name
  namespace       = each.value.team
  service_account = each.value.service_account
  role_arn        = aws_iam_role.this[each.key].arn

  depends_on = [time_sleep.role_propagation]
}
