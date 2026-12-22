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

output "service_ipv4_cidr" {
  description = "The cluster's Service CIDR, which EKS picks when none is set. The node DNS address is its .10 (ADR 0011)."
  value       = aws_eks_cluster.session.kubernetes_network_config[0].service_ipv4_cidr
}

output "node_storage_key_arn" {
  description = "ARN of the `node-storage` KMS key, which the NodeClass encrypts ephemeral storage with."
  value       = aws_kms_key.node_storage.arn
}

output "node_role_name" {
  description = "The Auto Mode node role as the NodeClass's `role` takes it: its path, without the leading slash, then its name."
  # With the bare name, the NodeClass stays unready with `UnauthorizedNodeRole` ("Role
  # k8sht-eks-node is unauthorized to join nodes to the cluster"), because the node role's access
  # entry names the role on its path. The `default` NodeClass that EKS writes itself names it as
  # `k8sht-session/k8sht-eks-node` (seen live in #69).
  value = trimprefix("${aws_iam_role.node.path}${aws_iam_role.node.name}", "/")
}

output "cluster_arn" {
  description = "ARN of the cluster, which Argo CD identifies it by when the `tenants` layer registers it."
  value       = aws_eks_cluster.session.arn
}
