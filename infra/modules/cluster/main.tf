# The session's EKS Auto Mode cluster (ADR 0003). Its public endpoint admits only the workstation
# (ADR 0004), its API data is envelope-encrypted with a per-session customer-managed key (ADR
# 0013), all five control plane log types go to a log group this module owns (ADR 0014), and the
# provisioner is the only principal with an EKS access policy (ADR 0002).
#
# Vendor formats were checked against terraform-provider-aws v6.75.0
# (website/docs/r/eks_cluster.html.markdown: the Auto Mode example, its cluster and node role
# policies, and the arguments below) and the EKS user guide (control-plane-logs, envelope-encryption,
# enable-kms, access-policy-permissions).
#
# Controls: OWASP-K8S-2025 K02, OWASP-K8S-2025 K06 (the endpoint restriction), OWASP-K8S-2025 K10 (the control plane logs), CIS-EKSAM-1.1.0 4.1.1, CIS-EKSAM-1.1.0 4.1.7, CIS-EKSAM-1.1.0 5.1.3, CIS-EKSAM-1.1.0 5.3.1, CIS-EKSAM-1.1.0 5.4.1, CIS-EKSAM-1.1.0 5.5.1, CIS-EKS-2.1.0 2.1.1

terraform {
  required_version = ">= 1.11"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
    http = {
      source  = "hashicorp/http"
      version = "~> 3.0"
    }
  }
}

data "aws_caller_identity" "current" {}

# The provisioner (ADR 0002), looked up rather than built from the session's caller ARN, so the
# access entry names the role itself.
data "aws_iam_role" "provisioner" {
  name = "k8sht-provisioner"
}

# ---------------------------------------------------------------------------------------------
# The workstation's egress IP
# ---------------------------------------------------------------------------------------------

# Looked up at plan time, never committed (ADR 0004). The response body is the IP and a newline;
# the postcondition follows the provider's "Usage with Postcondition" example
# (hashicorp/terraform-provider-http, docs/data-sources/http.md).
data "http" "workstation_ip" {
  url = "https://checkip.amazonaws.com"

  lifecycle {
    postcondition {
      condition     = self.status_code == 200
      error_message = "checkip.amazonaws.com answered ${self.status_code}; the workstation's egress IP could not be looked up."
    }
  }
}

locals {
  workstation_ip = trimspace(data.http.workstation_ip.response_body)

  # The five control plane log types, by their API names (EKS user guide, control-plane-logs).
  control_plane_log_types = ["api", "audit", "authenticator", "controllerManager", "scheduler"]
}

# ---------------------------------------------------------------------------------------------
# Control plane log group
# ---------------------------------------------------------------------------------------------

# Created before the cluster under the name EKS writes to (`/aws/eks/<cluster>/cluster`, EKS user
# guide, control-plane-logs), so EKS never creates an untracked group with unlimited retention,
# and ADR 0014's metric filters can later attach to it. Standard class, because Essentials blocks
# metric filters (ADR 0014); one day, because the session is torn down the same day.
#
# No customer-managed key, as for the flow logs: one would be another per-session key for a log
# that lives a day. Production alternative: a customer-managed KMS key whose policy admits
# CloudWatch Logs, in a log-archive account that keeps the audit log (ADR 0014, Retention).
#trivy:ignore:AWS-0017
resource "aws_cloudwatch_log_group" "control_plane" {
  name              = "/aws/eks/${var.cluster_name}/cluster"
  log_group_class   = "STANDARD"
  retention_in_days = 1
}

# ---------------------------------------------------------------------------------------------
# KMS keys: eks-secrets and node-storage
# ---------------------------------------------------------------------------------------------

# Two per-session keys, each created per session and scheduled for deletion at teardown with the
# shortest window, 7 days (ADR 0013). #62 showed that the orphan check can tell a pending key
# apart. They are separate so that the grants Auto Mode and EC2 need for the nodes' volumes never
# land on the key that protects the cluster's Secrets.
#
# Both policies open with the same statement: the account may administer the key through IAM, so
# the provisioner (and the owner's SSO admin when the provisioner is broken) can manage, tag and
# delete it. The actions are listed, rather than the usual `kms:*` or `Create*`, so that no IAM
# policy can grant using the key: `Create*` would include kms:CreateGrant.
locals {
  kms_account_administers_through_iam = {
    Sid       = "AccountAdministersThroughIam"
    Effect    = "Allow"
    Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }
    Action = [
      "kms:DescribeKey",
      "kms:GetKeyPolicy",
      "kms:GetKeyRotationStatus",
      "kms:ListGrants",
      "kms:ListKeyPolicies",
      "kms:ListResourceTags",
      "kms:PutKeyPolicy",
      "kms:EnableKeyRotation",
      "kms:DisableKeyRotation",
      "kms:UpdateKeyDescription",
      "kms:TagResource",
      "kms:UntagResource",
      "kms:EnableKey",
      "kms:DisableKey",
      "kms:RevokeGrant",
      "kms:ScheduleKeyDeletion",
      "kms:CancelKeyDeletion",
    ]
    Resource = "*"
  }
}

# eks-secrets: the key EKS envelope-encrypts all Kubernetes API data with (KMS v2; EKS user guide,
# envelope-encryption). Besides the administration statement, its policy holds one statement: the
# provisioner, which calls CreateCluster, may describe the key and create the grant EKS uses it
# through: "make sure that the kms:DescribeKey and kms:CreateGrant actions are permitted on the
# policy for the principal that calls the create-cluster API" (EKS user guide, enable-kms). The
# same page says `kms:GrantIsForAWSResource` is not supported for CreateCluster, so the grant is
# not narrowed by it. Neither EKS nor the cluster role needs a statement of its own: the cluster
# works through that grant.
resource "aws_kms_key" "eks_secrets" {
  description             = "k8sht eks-secrets: envelope encryption of the session cluster's API data"
  deletion_window_in_days = 7
  enable_key_rotation     = true

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      local.kms_account_administers_through_iam,
      {
        Sid       = "ProvisionerCreatesTheClusterGrant"
        Effect    = "Allow"
        Principal = { AWS = data.aws_iam_role.provisioner.arn }
        Action    = ["kms:DescribeKey", "kms:CreateGrant"]
        Resource  = "*"
      },
    ]
  })
}

# node-storage: the key the NodeClass encrypts every node's root and data volumes with (node-pools
# unit, ADR 0003). Auto Mode launches the instances under the cluster role, so the policy is the
# one the EKS user guide gives for that, verbatim but for the principal (auto-kms, "Step 1:
# Configure the key policy", December 2026):
# - the cluster role may use the key for encryption, so it can launch encrypted volumes;
# - the cluster role may create, list and revoke grants, but only for an AWS resource
#   (`kms:GrantIsForAWSResource`), which is how EBS and EC2 come to decrypt the volume of a
#   running instance.
# The provisioner gets nothing beyond the administration statement: it never launches a node.
resource "aws_kms_key" "node_storage" {
  description             = "k8sht node-storage: ephemeral storage of the session's Auto Mode nodes"
  deletion_window_in_days = 7
  enable_key_rotation     = true

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      local.kms_account_administers_through_iam,
      {
        Sid       = "AutoModeUsesTheKey"
        Effect    = "Allow"
        Principal = { AWS = aws_iam_role.cluster.arn }
        Action = [
          "kms:Encrypt",
          "kms:Decrypt",
          "kms:ReEncrypt*",
          "kms:GenerateDataKey*",
          "kms:DescribeKey",
        ]
        Resource = "*"
      },
      {
        Sid       = "AutoModeGrantsToAwsResources"
        Effect    = "Allow"
        Principal = { AWS = aws_iam_role.cluster.arn }
        Action    = ["kms:CreateGrant", "kms:ListGrants", "kms:RevokeGrant"]
        Resource  = "*"
        Condition = { Bool = { "kms:GrantIsForAWSResource" = "true" } }
      },
    ]
  })
}

# ---------------------------------------------------------------------------------------------
# IAM roles, on the per-session path
# ---------------------------------------------------------------------------------------------

# The cluster role and its five managed policies: Auto Mode runs compute, block storage, load
# balancing and networking under this role. The set is the EKS user guide's (auto-cluster-iam-role,
# "Amazon EKS Auto Mode cluster IAM role", checked December 2026), which names
# `AmazonEKSBlockStoragePolicyV2`. Increment 2 first attached the first-generation
# `AmazonEKSBlockStoragePolicy`, following the provider's Auto Mode example, which the guide's list
# no longer names. The V2 attachment has not been applied to a live cluster yet; the first session
# that does so is its test.
resource "aws_iam_role" "cluster" {
  name = "k8sht-eks-cluster"
  path = var.session_iam_path

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "eks.amazonaws.com" }
      Action    = ["sts:AssumeRole", "sts:TagSession"]
    }]
  })
}

resource "aws_iam_role_policy_attachment" "cluster" {
  for_each = toset([
    "AmazonEKSClusterPolicy",
    "AmazonEKSComputePolicy",
    "AmazonEKSBlockStoragePolicyV2",
    "AmazonEKSLoadBalancingPolicy",
    "AmazonEKSNetworkingPolicy",
  ])

  role       = aws_iam_role.cluster.name
  policy_arn = "arn:aws:iam::aws:policy/${each.key}"
}

# The managed policies do not let Auto Mode put user-defined tags on what it launches, so the
# NodeClass's `project` and `unit` tags (node-pools unit), which the orphan check finds instances,
# volumes and network interfaces by, need this policy. It is the EKS user guide's example
# (auto-cluster-iam-role, "Custom AWS tags for EKS Auto resources", December 2026) cut to the
# statements for what a NodeClass launches: instances, volumes and network interfaces. The load
# balancer and Shield statements are left out, because ADR 0004 creates no AWS load balancer. Every
# statement is limited to requests and resources that carry this cluster's `eks:eks-cluster-name`
# tag, matched against the same tag on the role's session.
#
# The guide adds that changing or removing a tag after launch needs the CreateTags and DeleteTags
# statement too; it is kept for EC2 so that a changed tag value updates running nodes rather than
# failing with an authorization error.
resource "aws_iam_role_policy" "cluster_tags_auto_mode_resources" {
  name = "tag-auto-mode-resources"
  role = aws_iam_role.cluster.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "Compute"
        Effect   = "Allow"
        Action   = ["ec2:CreateFleet", "ec2:RunInstances", "ec2:CreateLaunchTemplate"]
        Resource = "*"
        Condition = {
          StringEquals = { "aws:RequestTag/eks:eks-cluster-name" = "$${aws:PrincipalTag/eks:eks-cluster-name}" }
          StringLike = {
            "aws:RequestTag/eks:kubernetes-node-class-name" = "*"
            "aws:RequestTag/eks:kubernetes-node-pool-name"  = "*"
          }
        }
      },
      {
        Sid      = "Storage"
        Effect   = "Allow"
        Action   = ["ec2:CreateVolume", "ec2:CreateSnapshot"]
        Resource = ["arn:aws:ec2:*:*:volume/*", "arn:aws:ec2:*:*:snapshot/*"]
        Condition = {
          StringEquals = { "aws:RequestTag/eks:eks-cluster-name" = "$${aws:PrincipalTag/eks:eks-cluster-name}" }
        }
      },
      {
        Sid      = "Networking"
        Effect   = "Allow"
        Action   = "ec2:CreateNetworkInterface"
        Resource = "*"
        Condition = {
          StringEquals = { "aws:RequestTag/eks:eks-cluster-name" = "$${aws:PrincipalTag/eks:eks-cluster-name}" }
          StringLike   = { "aws:RequestTag/eks:kubernetes-cni-node-name" = "*" }
        }
      },
      {
        Sid      = "ModifyTagsOnClusterResources"
        Effect   = "Allow"
        Action   = ["ec2:CreateTags", "ec2:DeleteTags"]
        Resource = "*"
        Condition = {
          StringEquals = { "aws:ResourceTag/eks:eks-cluster-name" = "$${aws:PrincipalTag/eks:eks-cluster-name}" }
        }
      },
    ]
  })
}

# The node role holds exactly the minimal worker node policy and ECR pull-only, the two the
# provider's Auto Mode example attaches, and nothing else (CIS-EKSAM-1.1.0 5.1.3). EKS gives it an
# access entry with AmazonEKSAutoNodePolicy itself (EKS user guide, access-policy-permissions).
resource "aws_iam_role" "node" {
  name = "k8sht-eks-node"
  path = var.session_iam_path

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "node" {
  for_each = toset([
    "AmazonEKSWorkerNodeMinimalPolicy",
    "AmazonEC2ContainerRegistryPullOnly",
  ])

  role       = aws_iam_role.node.name
  policy_arn = "arn:aws:iam::aws:policy/${each.key}"
}

# ---------------------------------------------------------------------------------------------
# The cluster
# ---------------------------------------------------------------------------------------------

# The public endpoint is on, limited to the workstation's /32: a private-only endpoint
# (CIS-EKSAM-1.1.0 5.4.2) is an exception without a VPN or Direct Connect (ADR 0004).
#trivy:ignore:AWS-0040
resource "aws_eks_cluster" "session" {
  name = var.cluster_name

  # The newest version in EKS standard support (`aws eks describe-cluster-versions`, December
  # 2026: 1.37, standard support until 2027-12-01), and STANDARD support, so the cluster is never
  # silently billed for extended support. A bump is a deliberate change here.
  version = "1.37"
  upgrade_policy {
    support_type = "STANDARD"
  }

  role_arn = aws_iam_role.cluster.arn

  # Access entries are the only way in (CIS-EKSAM-1.1.0 4.1.7, 5.5.1). The creator gets no implicit
  # admin: the provisioner's entry is declared below instead (ADR 0002).
  access_config {
    authentication_mode                         = "API"
    bootstrap_cluster_creator_admin_permissions = false
  }

  # Auto Mode: compute, block storage and load balancing must be enabled together, and the
  # self-managed add-ons off (provider docs). Of the built-in pools only `system` runs; workloads
  # get the platform's own NodeClass and NodePools (ADR 0003, node-pools unit). Load balancing
  # stays enabled although ADR 0004 creates no AWS load balancer, because the API requires it.
  bootstrap_self_managed_addons = false
  compute_config {
    enabled       = true
    node_pools    = ["system"]
    node_role_arn = aws_iam_role.node.arn
  }
  kubernetes_network_config {
    elastic_load_balancing {
      enabled = true
    }
  }
  storage_config {
    block_storage {
      enabled = true
    }
  }

  vpc_config {
    subnet_ids              = var.private_subnet_ids
    endpoint_private_access = true
    endpoint_public_access  = true
    public_access_cidrs     = ["${local.workstation_ip}/32"]
  }

  # EKS ignores `resources` from 1.28 on and encrypts all API data, but still returns `secrets`;
  # setting it keeps the plan stable (EKS user guide, envelope-encryption).
  encryption_config {
    resources = ["secrets"]
    provider {
      key_arn = aws_kms_key.eks_secrets.arn
    }
  }

  enabled_cluster_log_types = local.control_plane_log_types

  # The evidence redaction and the confidentiality hooks know the workstation IP only as the
  # `workstation-ip` confidential value, so the apply stops when the IP that would go into the
  # cluster is a different one. The message names the key, never either IP.
  lifecycle {
    precondition {
      condition     = local.workstation_ip == var.expected_workstation_ip
      error_message = "The workstation's egress IP from checkip.amazonaws.com differs from <workstation-ip> in confidential-values. Update the value there, then re-run."
    }
  }

  # The log group must exist before EKS first writes to it, and the role's policies must outlive
  # the cluster on destroy, or EKS cannot clean up what Auto Mode launched.
  depends_on = [
    aws_cloudwatch_log_group.control_plane,
    aws_iam_role_policy_attachment.cluster,
    aws_iam_role_policy_attachment.node,
  ]
}

# ---------------------------------------------------------------------------------------------
# Access entries
# ---------------------------------------------------------------------------------------------

# The provisioner is the only principal with an EKS access policy, AmazonEKSClusterAdminPolicy at
# cluster scope (CIS-EKSAM-1.1.0 4.1.1, ADR 0002): it bootstraps Flux before any RBAC exists and is
# the break-glass path. Policy ARN from the EKS user guide, access-policy-permissions.
resource "aws_eks_access_entry" "provisioner" {
  cluster_name  = aws_eks_cluster.session.name
  principal_arn = data.aws_iam_role.provisioner.arn
  type          = "STANDARD"
}

resource "aws_eks_access_policy_association" "provisioner_cluster_admin" {
  cluster_name  = aws_eks_cluster.session.name
  principal_arn = aws_eks_access_entry.provisioner.principal_arn
  policy_arn    = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy"

  access_scope {
    type = "cluster"
  }
}

# Each Identity Center group's Kubernetes group (ADR 0002). The keys are the identity unit's group
# names, which are also its permission set names; the values are what RBAC binds to in increment 3.
# Until then, these entries authenticate but grant nothing.
locals {
  kubernetes_group_of_group = {
    "k8sht-platform-engineer"    = "k8sht:platform-engineer"
    "k8sht-it-security"          = "k8sht:it-security"
    "k8sht-storefront-lead"      = "k8sht:storefront:lead"
    "k8sht-storefront-developer" = "k8sht:storefront:developer"
    "k8sht-payments-lead"        = "k8sht:payments:lead"
    "k8sht-payments-developer"   = "k8sht:payments:developer"
  }
}

# The role Identity Center created in this account for each group's permission set, found by name
# at plan time so that no suffix or account ID is written down. Identity Center names it
# `AWSReservedSSO_<permission set name>_<suffix>` (IAM Identity Center user guide, "Referencing
# permission sets in resource policies") under the `/aws-reserved/sso.amazonaws.com/` path, which
# the provider's own example filters on (terraform-provider-aws v6.75.0, d/iam_roles, "Roles
# provisioned by AWS SSO"). The regex is anchored, and the suffix may not contain `_`, so that one
# group's pattern can never match another group's role.
#
# Exactly one role must match. None means the identity unit has not assigned the group's permission
# set to this account; more than one means a second role of that name, for example under a Region
# path, which would leave it open which role the entry admits.
data "aws_iam_roles" "persona" {
  for_each = local.kubernetes_group_of_group

  name_regex  = "^AWSReservedSSO_${each.key}_[^_]+$"
  path_prefix = "/aws-reserved/sso.amazonaws.com/"

  lifecycle {
    postcondition {
      condition     = length(self.arns) == 1
      error_message = "Expected one IAM Identity Center role for the ${each.key} group, found ${length(self.arns)}. Its access entry needs exactly one: check the group's permission set and its assignment to the sandbox in the identity unit (docs/account-bootstrap.md)."
    }
  }
}

# One STANDARD entry per persona role, with exactly one Kubernetes group and no access policy, so
# every right the persona gets comes from RBAC (ADR 0002, CIS-EKSAM-1.1.0 4.1.1 and 5.5.1). The
# username is left unset: EKS then uses the assumed-role ARN with `{{SessionName}}`, which for an
# Identity Center role is the user's name, so the audit log names the person (ADR 0014). EKS
# accepts the role's path in the principal ARN and drops it from that username (EKS user guide,
# creating-access-entries).
resource "aws_eks_access_entry" "persona" {
  for_each = local.kubernetes_group_of_group

  cluster_name      = aws_eks_cluster.session.name
  principal_arn     = one(data.aws_iam_roles.persona[each.key].arns)
  type              = "STANDARD"
  kubernetes_groups = [each.value]
}
