output "vpc_id" {
  description = "ID of the session's VPC."
  value       = aws_vpc.session.id
}

output "private_subnet_ids" {
  description = "IDs of the private subnets, one per AZ, where the cluster and every node live."
  value       = [for subnet in aws_subnet.private : subnet.id]
}

output "private_subnet_cidrs" {
  description = "CIDR blocks of the private subnets: where the control-plane network interfaces live, and every pod address too."
  value       = [for subnet in aws_subnet.private : subnet.cidr_block]
}
