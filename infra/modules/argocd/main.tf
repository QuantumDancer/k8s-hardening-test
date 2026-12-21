# Vendor formats were checked against terraform-provider-aws `aws_eks_capability` (from v6.25.0) and
# the EKS user guide (capability-role.html: the trust policy and permissions by capability type).
#
# Controls: OWASP-K8S-2025 K02, CIS-EKSAM-1.1.0 4.1.1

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
  # The only place the capability's Kubernetes group is named: the `flux` unit reads it from the
  # output, and platform/access/argocd-deploy.yaml binds it through `flux-runtime-info`.
  capability_group = "k8sht:argocd"
}

# Looked up, never named, so the ID stays out of the repo. Whether ListInstances shows the
# organization instance to the sandbox, a member account, is a first live check (#151).
data "aws_ssoadmin_instances" "this" {
  region = var.identity_center_region

  lifecycle {
    postcondition {
      condition     = length(self.arns) == 1
      error_message = "Expected one Identity Center instance in ${var.identity_center_region}, found ${length(self.arns)}. The Argo CD capability needs the organization instance, called from the sandbox in its home Region."
    }
  }
}

# No permission policies: Argo CD needs AWS permissions only for Secrets Manager or CodeConnections
# repository credentials, which this project does not use. The path is how the orphan check lists it.
resource "aws_iam_role" "capability" {
  name = "k8sht-argocd-capability"
  path = var.session_iam_path

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "capabilities.eks.amazonaws.com" }
      Action    = ["sts:AssumeRole", "sts:TagSession"]
    }]
  })
}

# IAM is eventually consistent: CreateCapability ran 41 ms after the role and was rejected with
# "trust policy ... invalid" (session 1, #151); a re-run passed. The wait is re-done whenever the
# role is replaced.
resource "time_sleep" "role_propagation" {
  create_duration = "30s"

  triggers = {
    role_arn = aws_iam_role.capability.arn
  }
}

# VIEWER goes to every group, since the capability admits no one without a role; ADMIN to nobody, so
# projects and Applications change only through Git. Whether the capability can be created with no
# ADMIN mapping is the first live check (#151): if not, stop and report, do not work around it.
resource "aws_eks_capability" "argocd" {
  cluster_name              = var.cluster_name
  capability_name           = "argocd"
  type                      = "ARGOCD"
  role_arn                  = aws_iam_role.capability.arn
  delete_propagation_policy = "RETAIN"

  depends_on = [time_sleep.role_propagation]

  configuration {
    argo_cd {
      namespace = "argocd"

      aws_idc {
        idc_instance_arn = one(data.aws_ssoadmin_instances.this.arns)
        idc_region       = var.identity_center_region
      }

      rbac_role_mapping {
        role = "VIEWER"

        dynamic "identity" {
          for_each = var.group_ids
          content {
            id   = identity.value
            type = "SSO_GROUP"
          }
        }
      }
    }
  }
}

# EKS creates the capability's access entry itself, with `kubernetesGroups: []`, so the group the
# deploy RBAC binds (platform/access/argocd-deploy.yaml) has to be added to it after the capability
# exists. Live check 3 (#151): `update-access-entry --kubernetes-groups` is accepted, type and
# username stay as they are, and the capability's requests then carry the group.
#
# Not `aws_eks_access_entry`: an `import` block is resolved at plan time, before the capability
# creates the entry, and creating the entry first (to own it) is untested against CreateCapability,
# which creates its own. So this is a CLI call, the weaker mechanism: it needs the AWS CLI on the
# host (the session scripts already do) and, because it is not a resource of the entry, OpenTofu
# does not see drift of the groups. `triggers_replace` re-runs it when the capability or the group
# changes. The call is idempotent.
#
# Destroy runs nothing: EKS keeps the entry after the capability is deleted and removes it with the
# cluster, so there is no group to take back. The `AmazonEKSArgoCD*` policies stay (live check 4:
# removing either stops Argo CD from reconciling).
resource "terraform_data" "capability_group" {
  triggers_replace = [aws_eks_capability.argocd.arn, local.capability_group]

  provisioner "local-exec" {
    command = "aws eks update-access-entry --cluster-name \"$CLUSTER_NAME\" --principal-arn \"$PRINCIPAL_ARN\" --kubernetes-groups \"$GROUP\" --region \"$REGION\" --profile \"$PROFILE\" --output text --query accessEntry.kubernetesGroups"
    environment = {
      CLUSTER_NAME  = var.cluster_name
      PRINCIPAL_ARN = aws_iam_role.capability.arn
      GROUP         = local.capability_group
      REGION        = var.region
      PROFILE       = var.aws_profile
    }
  }

  depends_on = [aws_eks_capability.argocd]
}
