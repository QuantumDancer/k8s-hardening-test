output "role_names" {
  description = "Name of each entry's IAM role, keyed by `<team>/<ServiceAccount>`."
  value       = { for key, role in aws_iam_role.this : key => role.name }
}
