# The session's VPC (ADR 0004): two AZs, the minimum EKS accepts, each with a public and a private
# subnet. Nodes live only in the private subnets, without public IPs; egress goes through one NAT
# gateway plus the free S3 gateway endpoint. Flow logs record all traffic for the session and are
# destroyed with it.
#
# Controls: OWASP-K8S-2025 K10 (the VPC flow logs), CIS-EKSAM-1.1.0 5.4.3 (the private subnets the NodeClass pins every node to)

terraform {
  required_version = ">= 1.11"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

data "aws_region" "current" {}
data "aws_caller_identity" "current" {}

locals {
  region = data.aws_region.current.region

  # AZ a and b of the cluster Region. Private subnets are /18s: with the VPC CNI under Auto Mode
  # every pod takes a VPC address, so the nodes' subnets get the bulk of the /16. Public subnets
  # hold only the NAT gateway and get a /24 each.
  azs = {
    a = { private = cidrsubnet("10.0.0.0/16", 2, 0), public = cidrsubnet("10.0.0.0/16", 8, 128) }
    b = { private = cidrsubnet("10.0.0.0/16", 2, 1), public = cidrsubnet("10.0.0.0/16", 8, 129) }
  }
}

resource "aws_vpc" "session" {
  cidr_block = "10.0.0.0/16"

  # EKS requires both for the private endpoint and node registration (EKS user guide, "View Amazon
  # EKS networking requirements for VPC and subnets").
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = { Name = "k8sht-session" }
}

# ---------------------------------------------------------------------------------------------
# Public side: the internet gateway and the NAT gateway's subnets
# ---------------------------------------------------------------------------------------------

resource "aws_internet_gateway" "session" {
  vpc_id = aws_vpc.session.id
  tags   = { Name = "k8sht-session" }
}

# No `kubernetes.io/role/elb` tag: ADR 0004 creates no internet-facing AWS load balancer, and
# without the tag Auto Mode finds no subnet to put one in. Nothing here assigns public IPs; the NAT
# gateway takes its Elastic IP explicitly.
resource "aws_subnet" "public" {
  for_each = local.azs

  vpc_id            = aws_vpc.session.id
  availability_zone = "${local.region}${each.key}"
  cidr_block        = each.value.public

  tags = { Name = "k8sht-session-public-${each.key}" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.session.id
  tags   = { Name = "k8sht-session-public" }
}

resource "aws_route" "public_internet" {
  route_table_id         = aws_route_table.public.id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.session.id
}

resource "aws_route_table_association" "public" {
  for_each = aws_subnet.public

  subnet_id      = each.value.id
  route_table_id = aws_route_table.public.id
}

# One NAT gateway in AZ a for both AZs (ADR 0004): an AZ a outage cuts AZ b's egress too, which a
# session can live with. Production alternative: one NAT gateway per AZ, each private route table
# pointing at its own.
resource "aws_eip" "nat" {
  domain = "vpc"
  tags   = { Name = "k8sht-session-nat" }
}

resource "aws_nat_gateway" "session" {
  allocation_id = aws_eip.nat.id
  subnet_id     = aws_subnet.public["a"].id
  tags          = { Name = "k8sht-session" }

  depends_on = [aws_internet_gateway.session]
}

# ---------------------------------------------------------------------------------------------
# Private side: where the cluster and every node live
# ---------------------------------------------------------------------------------------------

# `kubernetes.io/role/internal-elb` is the tag EKS Auto Mode documents for private subnets (EKS
# user guide, automode/tag-subnets-auto.adoc). The NodeClass (node-pools unit) selects these
# subnets by ID, which is what keeps every node private, and turns public IPs off itself.
# `map_public_ip_on_launch` stays at its default, false.
resource "aws_subnet" "private" {
  for_each = local.azs

  vpc_id            = aws_vpc.session.id
  availability_zone = "${local.region}${each.key}"
  cidr_block        = each.value.private

  tags = {
    Name                              = "k8sht-session-private-${each.key}"
    "kubernetes.io/role/internal-elb" = "1"
  }
}

# One route table per private subnet, both through the one NAT gateway, so moving to a NAT gateway
# per AZ changes only the route.
resource "aws_route_table" "private" {
  for_each = local.azs

  vpc_id = aws_vpc.session.id
  tags   = { Name = "k8sht-session-private-${each.key}" }
}

resource "aws_route" "private_egress" {
  for_each = aws_route_table.private

  route_table_id         = each.value.id
  destination_cidr_block = "0.0.0.0/0"
  nat_gateway_id         = aws_nat_gateway.session.id
}

resource "aws_route_table_association" "private" {
  for_each = aws_subnet.private

  subnet_id      = each.value.id
  route_table_id = aws_route_table.private[each.key].id
}

# Free, and it keeps S3 traffic (ECR image layers among it) off the NAT gateway's per-GB charge.
resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.session.id
  service_name      = "com.amazonaws.${local.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [for table in aws_route_table.private : table.id]
  tags              = { Name = "k8sht-session-s3" }
}

# ---------------------------------------------------------------------------------------------
# Flow logs
# ---------------------------------------------------------------------------------------------

# One day is enough for a session that is torn down the same day; the group goes with the unit.
# The name sits under the per-session prefix the orphan check lists log groups by.
#
# No customer-managed key: one would be another per-session key for a log that lives a day.
# Production alternative: a customer-managed KMS key whose policy admits CloudWatch Logs.
#trivy:ignore:AWS-0017
resource "aws_cloudwatch_log_group" "flow_logs" {
  name              = "/k8sht-session/vpc-flow-logs"
  retention_in_days = 1
}

# The role and policy follow terraform-provider-aws v6.75.0, website/docs/r/flow_log.html.markdown,
# with the resources narrowed to the one log group and a confused-deputy condition on the account.
#
# The policy leaves out `logs:CreateLogGroup`, which the VPC user guide lists among the role's
# permissions (flow-logs-iam-role.html), because the unit creates the group itself. With it, a
# live stop showed flow-log delivery recreating the group 8 seconds after the destroy deleted it,
# untagged and without retention, and the orphan check rightly reported it. The guide does not say
# whether delivery into an existing group needs the permission.
# TODO: confirm at the next live start that the flow log's delivery status is SUCCESS and records
# arrive; if they do not, put the permission back and delete the flow log before the group instead.
resource "aws_iam_role" "flow_logs" {
  name = "k8sht-vpc-flow-logs"
  path = var.session_iam_path

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "vpc-flow-logs.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = { StringEquals = { "aws:SourceAccount" = data.aws_caller_identity.current.account_id } }
    }]
  })
}

resource "aws_iam_role_policy" "flow_logs" {
  name = "deliver-flow-logs"
  role = aws_iam_role.flow_logs.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = [
        "logs:CreateLogStream",
        "logs:PutLogEvents",
        "logs:DescribeLogGroups",
        "logs:DescribeLogStreams",
      ]
      Resource = [aws_cloudwatch_log_group.flow_logs.arn, "${aws_cloudwatch_log_group.flow_logs.arn}:*"]
    }]
  })
}

resource "aws_flow_log" "session" {
  vpc_id          = aws_vpc.session.id
  traffic_type    = "ALL"
  log_destination = aws_cloudwatch_log_group.flow_logs.arn
  iam_role_arn    = aws_iam_role.flow_logs.arn
}
