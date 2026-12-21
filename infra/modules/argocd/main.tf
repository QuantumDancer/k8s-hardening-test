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
  }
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

# VIEWER goes to every group, since the capability admits no one without a role; ADMIN to nobody, so
# projects and Applications change only through Git. Whether the capability can be created with no
# ADMIN mapping is the first live check (#151): if not, stop and report, do not work around it.
resource "aws_eks_capability" "argocd" {
  cluster_name              = var.cluster_name
  capability_name           = "argocd"
  type                      = "ARGOCD"
  role_arn                  = aws_iam_role.capability.arn
  delete_propagation_policy = "RETAIN"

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
