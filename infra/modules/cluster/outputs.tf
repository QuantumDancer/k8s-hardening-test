output "cluster_name" {
  description = "Name of the cluster, for access entries and the Kubernetes provider's token."
  value       = aws_eks_cluster.session.name
}

output "endpoint" {
  description = "The Kubernetes API endpoint."
  value       = aws_eks_cluster.session.endpoint
}

output "certificate_authority_data" {
  description = "Base64-encoded CA certificate of the API endpoint."
  value       = aws_eks_cluster.session.certificate_authority[0].data
}

output "cluster_security_group_id" {
  description = "The security group EKS creates for the cluster, which the NodeClass attaches to nodes."
  value       = aws_eks_cluster.session.vpc_config[0].cluster_security_group_id
}

output "private_subnet_ids" {
  description = "The private subnets the cluster lives in, which the NodeClass pins nodes to."
  value       = var.private_subnet_ids
}

output "node_role_name" {
  description = "Name of the Auto Mode node role, which the NodeClass's `role` takes."
  value       = aws_iam_role.node.name
}
