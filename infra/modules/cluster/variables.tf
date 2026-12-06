variable "cluster_name" {
  description = "Name of the session's EKS cluster (root.hcl)."
  type        = string
}

variable "session_iam_path" {
  description = "IAM path of every per-session role, which the orphan check lists them by (root.hcl)."
  type        = string
}

variable "private_subnet_ids" {
  description = "The network unit's private subnets, one per AZ, for the control plane's network interfaces."
  type        = list(string)
}

# Sensitive so OpenTofu never prints it; the precondition that compares it names only its key.
variable "expected_workstation_ip" {
  description = "The `workstation-ip` confidential value, which the looked-up egress IP must match."
  type        = string
  sensitive   = true
}
