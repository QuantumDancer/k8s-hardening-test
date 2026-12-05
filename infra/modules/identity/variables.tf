variable "identity_center_region" {
  description = "Home Region of the organization's Identity Center instance. Set in an untracked terraform.auto.tfvars."
  type        = string
}

variable "test_user_emails" {
  description = "Email of each group's test user, keyed by group name. Set in an untracked terraform.auto.tfvars."
  type        = map(string)
}
