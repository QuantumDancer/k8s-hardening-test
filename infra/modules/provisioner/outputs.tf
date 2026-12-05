output "role_arn" {
  description = "ARN of the provisioner role, which start.sh and stop.sh assume."
  value       = aws_iam_role.provisioner.arn
}
