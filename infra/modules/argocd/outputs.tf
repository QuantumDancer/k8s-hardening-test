output "capability_role_arn" {
  description = "ARN of the capability's IAM role, the principal of the access entry EKS creates for the capability."
  value       = aws_iam_role.capability.arn
}

output "capability_name" {
  description = "Name of the Argo CD capability, for `aws eks describe-capability`."
  value       = aws_eks_capability.argocd.capability_name
}

output "capability_group" {
  description = "Kubernetes group set on the capability's access entry, which the `flux` unit hands to the deploy RBAC."
  value       = local.capability_group
}
