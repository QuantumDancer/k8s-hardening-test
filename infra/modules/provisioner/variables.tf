variable "alert_topic_arns" {
  description = "Alert topic ARN by Region, from the alerts unit. Each Region's rule targets its own Region's topic."
  type        = map(string)
}
