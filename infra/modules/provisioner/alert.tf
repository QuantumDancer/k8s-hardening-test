# The provisioner alert (ADR 0014): an email for every assumption of the provisioner. One rule
# per Region, each publishing to the alerts unit's topic in the same Region, so delivery needs no
# cross-Region forwarding and no IAM role on the target.
#
# eu-central-1 is the cluster Region, where the AWS CLI's regional STS endpoint logs `start.sh`'s
# call. us-east-1 catches a call to the global endpoint `sts.amazonaws.com`, which CloudTrail
# logs there (IAM user guide, "Logging IAM and AWS STS API calls with AWS CloudTrail", global
# endpoint note). An assumption through any other Region's endpoint is logged in that Region and
# not alerted; `lookup-events` and the organization trail still record it.
#
# This rests on the organization trail delivering the sandbox's management events to the
# sandbox's default event bus, which ADR 0014 left to be proven by the first live assumption
# (docs/account-bootstrap.md, "Prove the provisioner alert").
#
# Controls: OWASP-K8S-2025 K10

locals {
  # The alerts unit decides which Regions have a topic, so a rule exists exactly where a topic does.
  regions = toset(keys(var.alert_topic_arns))
}

# `AssumeRole` is a read-only management event (`readOnly: true`), and only a rule in state
# `ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS` matches those; plain `ENABLED` never fires
# (EventBridge user guide, "Receiving read-only management events from AWS services"). The
# pattern is AWS's own `AssumeRole` example from that page, narrowed by `eventSource` and by
# `requestParameters.roleArn`, the field that holds the assumed role's ARN in the CloudTrail
# record (IAM user guide, "Example AWS STS API events in CloudTrail log").
#
# There is no filter on the session name: anyone holding the owner's SSO session can choose any
# name, so filtering would only hide noise (ADR 0014).
#
# TODO: `roleArn` is the string the caller passed. If STS also accepts a variant spelling of the
# role's ARN (another letter case, or an added path), this exact match misses it. Not verified;
# test it on a live assumption, and if a variant gets through, match a canonical field instead.
resource "aws_cloudwatch_event_rule" "provisioner_assumed" {
  for_each = local.regions

  region      = each.key
  name        = "k8sht-provisioner-assumed"
  description = "Every sts:AssumeRole of the provisioner role (ADR 0014)."
  state       = "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS"

  event_pattern = jsonencode({
    source        = ["aws.sts"]
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["sts.amazonaws.com"]
      eventName   = ["AssumeRole"]
      requestParameters = {
        roleArn = [aws_iam_role.provisioner.arn]
      }
    }
  })
}

# The topic policy in the alerts unit lets events.amazonaws.com publish, so the target needs no
# `role_arn` (EventBridge user guide, "Amazon SNS permissions"). The email carries the raw event,
# which names the caller, the session name and the source IP.
resource "aws_cloudwatch_event_target" "alerts" {
  for_each = local.regions

  region = each.key
  rule   = aws_cloudwatch_event_rule.provisioner_assumed[each.key].name
  arn    = var.alert_topic_arns[each.key]
}
