output "topic_arns" {
  description = "Alert topic ARN by Region."
  value       = { for region, topic in aws_sns_topic.alerts : region => topic.arn }
}
