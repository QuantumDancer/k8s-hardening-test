variable "cluster_name" {
  description = "Name of the session's EKS cluster, which the associations are created in."
  type        = string
}

variable "session_iam_path" {
  description = "The per-session IAM path (root.hcl), on which the orphan check lists the roles."
  type        = string
}

variable "team_access" {
  description = "Team name (the team's namespace), then ServiceAccount name, then an optional permission policy as JSON. Each entry gets one IAM role and one Pod Identity association."
  type        = map(map(object({ policy = optional(string) })))
}
