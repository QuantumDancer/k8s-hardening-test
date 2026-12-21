variable "cluster_name" {
  description = "Name of the session's EKS cluster, which the capability is created in."
  type        = string
}

variable "session_iam_path" {
  description = "The per-session IAM path (root.hcl), on which the orphan check lists the capability role."
  type        = string
}

variable "identity_center_region" {
  description = "Home Region of the organization's Identity Center instance, which the capability signs people in through."
  type        = string
}

variable "group_ids" {
  description = "Identity Center group ID of each persona group, keyed by group name: the `identity` unit's `group_ids` output, which Terragrunt reads through a dependency."
  type        = map(string)
  sensitive   = true

  validation {
    condition = toset(keys(var.group_ids)) == toset([
      "k8sht-platform-engineer",
      "k8sht-it-security",
      "k8sht-storefront-lead",
      "k8sht-storefront-developer",
      "k8sht-payments-lead",
      "k8sht-payments-developer",
    ])
    error_message = "group_ids needs one entry for each of the six k8sht- groups and no other key."
  }
}

variable "region" {
  description = "Region of the cluster, for the AWS CLI call that sets the capability's group on its access entry."
  type        = string
}

variable "aws_profile" {
  description = "AWS CLI profile of the provisioner (the unit's provider profile), for the same call."
  type        = string
}
