# One SNS topic with one email subscription per Region. EventBridge rules (the provisioner alert
# of ADR 0014, and later audit alarms) publish to the topic in their own Region, so delivery needs
# no cross-Region forwarding and no extra IAM role. us-east-1 exists because a call to the global
# STS endpoint is logged there.
#
# Every resource sets `region` (AWS provider v6, guides/enhanced-region-support) instead of using a
# second provider alias.
#
# Controls: OWASP-K8S-2025 K10 (the topics deliver the provisioner alert)

terraform {
  required_version = ">= 1.11"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

# The two alert Regions, defined only here: the provider's own Region (the cluster Region, set in
# root.hcl) and us-east-1. The provisioner unit takes its rule Regions from this unit's outputs.
data "aws_region" "current" {}

locals {
  regions = toset([data.aws_region.current.region, "us-east-1"])
}

# Unencrypted on purpose. EventBridge cannot publish to a topic encrypted with the AWS managed
# `aws/sns` key, because that key's policy cannot admit events.amazonaws.com (AWS SNS developer
# guide, "Enabling compatibility between event sources from AWS services and encrypted topics").
# A customer-managed key would work, but it is a standing cost for a topic that carries only an
# assumption notice. Production alternative: a customer-managed KMS key whose policy allows
# events.amazonaws.com `kms:GenerateDataKey*` and `kms:Decrypt`.
#trivy:ignore:AWS-0095
resource "aws_sns_topic" "alerts" {
  for_each = local.regions

  region = each.key
  name   = "k8sht-alerts"
}

# Setting a topic policy replaces the whole policy, including the default statement that lets the
# account manage the topic. The account's IAM policies still do, so only the EventBridge statement
# is written. It has no source-ARN condition, because the rules live in the provisioner unit,
# which depends on this one (AWS EventBridge user guide, "Amazon SNS permissions").
resource "aws_sns_topic_policy" "alerts" {
  for_each = local.regions

  region = each.key
  arn    = aws_sns_topic.alerts[each.key].arn
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AllowEventBridgePublish"
      Effect    = "Allow"
      Principal = { Service = "events.amazonaws.com" }
      Action    = "sns:Publish"
      Resource  = aws_sns_topic.alerts[each.key].arn
    }]
  })
}

# The subscription stays PendingConfirmation until the owner clicks the link in the email.
resource "aws_sns_topic_subscription" "email" {
  for_each = local.regions

  region    = each.key
  topic_arn = aws_sns_topic.alerts[each.key].arn
  protocol  = "email"
  endpoint  = var.alert_email
}
