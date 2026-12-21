output "group_ids" {
  description = "Identity Center group ID of each persona group, keyed by group name. The per-session `argocd` unit reads it through a Terragrunt dependency, so a session needs no shared-services credentials."
  value       = { for name, group in aws_identitystore_group.persona : name => group.group_id }
  # Confidential values (confidential-values.example): kept out of plan and apply output.
  sensitive = true
}

output "identity_center_region" {
  description = "Home Region of the Identity Center instance, which the Argo CD capability signs people in through. It lives in an untracked tfvars file, so the `argocd` unit reads it from here."
  value       = var.identity_center_region
}
