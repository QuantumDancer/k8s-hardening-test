output "vpc_id" {
  description = "ID of the session's VPC."
  value       = aws_vpc.session.id
}

output "private_subnet_ids" {
  description = "IDs of the private subnets, one per AZ, where the cluster and every node live."
  value       = [for subnet in aws_subnet.private : subnet.id]
}
