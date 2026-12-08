variable "cluster_name" {
  description = "Name of the session's EKS cluster, for the provider's token."
  type        = string
}

variable "endpoint" {
  description = "The cluster's Kubernetes API endpoint."
  type        = string
}

variable "certificate_authority_data" {
  description = "Base64-encoded CA certificate of the API endpoint."
  type        = string
}

variable "region" {
  description = "The cluster Region (root.hcl), for the provider's token."
  type        = string
}

variable "aws_profile" {
  description = "The local AWS profile the provider's token is fetched through (root.hcl)."
  type        = string
}

variable "private_subnet_ids" {
  description = "The private subnets the NodeClass pins every node to."
  type        = list(string)
}

variable "cluster_security_group_id" {
  description = "The security group EKS created for the cluster, attached to every node."
  type        = string
}

variable "node_role_name" {
  description = "The Auto Mode node role, as its path without the leading slash, then its name."
  type        = string
}

variable "node_storage_key_arn" {
  description = "ARN of the `node-storage` KMS key that encrypts the nodes' ephemeral storage."
  type        = string
}

variable "unit" {
  description = "This unit's path (root.hcl), tagged on what Auto Mode launches."
  type        = string
}
