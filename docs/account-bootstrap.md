# Account bootstrap runbook

The **account bootstrap** is the set of standing Terragrunt units applied once and torn down when
the experiment ends (see `GLOSSARY.md`). This runbook covers the steps only the owner can do. It
grows with each unit; today it covers the `alerts` and `provisioner` units.

## 1. Define the two AWS profiles

Units pick their account's credentials from the repo-chosen profile named in the account folder's
`account.hcl`. Define both in `~/.aws/config` as SSO profiles with an AdministratorAccess role.
The values stay in your local config, never in the repo or in issues.

```ini
[profile k8sht-sandbox]
sso_session = <sso-session>
sso_account_id = <sandbox-account-id>
sso_role_name = AdministratorAccess
region = eu-central-1

[profile k8sht-shared-services]
sso_session = <sso-session>
sso_account_id = <shared-services-account-id>
sso_role_name = AdministratorAccess
region = eu-central-1
```

Sign in with `aws sso login --profile k8sht-sandbox`. The shared-services profile is first used by
the `identity` unit.

## 2. Store the state passphrase

State and plan encryption reads one passphrase, for every unit in both accounts, from GNOME
Keyring (ADR 0001). The canonical copy lives in your password manager. It needs at least 16
characters, because the `pbkdf2` key provider rejects anything shorter.

```sh
secret-tool store --label='k8s-hardening-test state' project k8s-hardening-test purpose tofu-state
```

`secret-tool` prompts for the passphrase. Without the entry, any `tofu` or `terragrunt` command
fails with this command in the error message.

Rotating the passphrase needs a `fallback` method in the generated encryption block, so decrypt
with the old one and save with the new one. It is not a one-line change.

## 3. Set the alert address

```sh
cp infra/sandbox/_global/alerts/terraform.auto.tfvars.example infra/sandbox/_global/alerts/terraform.auto.tfvars
```

Set `alert_email` in the copy. `*.auto.tfvars` is untracked.

## 4. Apply `alerts` and confirm the subscriptions

```sh
cd infra/sandbox/_global/alerts
terragrunt apply
```

SNS sends one confirmation email per Region (eu-central-1 and us-east-1). Click **Confirm
subscription** in each. Until you do, the subscription is `PendingConfirmation` and no alert is
delivered.

Then re-plan with `terragrunt plan -detailed-exitcode`. Exit code 0 means no changes.

Encrypted state is still a JSON envelope. Check it holds no readable resources:
`jq -e 'has("resources") | not' "${XDG_STATE_HOME:-$HOME/.local/state}/k8s-hardening-test/sandbox/_global/alerts/terraform.tfstate"`.

## 5. Apply `provisioner`

`provisioner` reads the topic ARNs from `alerts`, so apply it after step 4.

```sh
cd infra/sandbox/_global/provisioner
terragrunt apply
terragrunt plan -detailed-exitcode
```

The re-plan must exit 0. The apply fails before creating anything unless exactly one
`AWSReservedSSO_AdministratorAccess_*` role exists in the sandbox. Signing in once with the
AdministratorAccess permission set is not needed; the role exists as soon as the permission set
is assigned to the sandbox.

The role's trust names that SSO role's exact ARN, suffix included. Identity Center gives the role
a new suffix if every assignment of the AdministratorAccess permission set to the sandbox is
removed and one is made again (IAM Identity Center user guide, "Referencing permission sets in
resource policies"). The trust then names a role that no longer exists, and assuming the
provisioner fails with `AccessDenied`. Re-apply this unit to pick up the new ARN.

## 6. Prove the provisioner alert

ADR 0014 rests on the organization trail delivering the sandbox's management events to the
sandbox's EventBridge. One assumption of the provisioner settles it. Run these from the repo root
with a fresh `aws sso login --profile k8sht-sandbox`, after confirming the eu-central-1
subscription (step 4).

Assume the role once, through the eu-central-1 STS endpoint, with the session name `start` that
`start.sh` will use. `--query` prints only the session ARN, never the credentials:

```sh
role_arn=$(aws iam get-role --profile k8sht-sandbox --role-name k8sht-provisioner --query Role.Arn --output text)
aws sts assume-role --profile k8sht-sandbox --region eu-central-1 \
  --role-arn "$role_arn" --role-session-name start --query AssumedRoleUser.Arn --output text
```

An email from the eu-central-1 topic should arrive within a few minutes; CloudTrail's event
history can lag by a few minutes too. Then read the record, keeping only fields that hold no
confidential value:

```sh
aws cloudtrail lookup-events --profile k8sht-sandbox --region eu-central-1 \
  --lookup-attributes AttributeKey=EventName,AttributeValue=AssumeRole \
  --start-time "$(date -u -d '-1 hour' +%Y-%m-%dT%H:%M:%SZ)" --output json |
  jq '.Events[].CloudTrailEvent | fromjson
      | select(.requestParameters.roleArn // "" | endswith(":role/k8sht-provisioner"))
      | {eventTime, awsRegion, eventSource, eventName, readOnly,
         roleArn: .requestParameters.roleArn,
         roleSessionName: .requestParameters.roleSessionName}'
```

And the rule's metrics. `MatchedEvents` shows the event reached the rule, and `Invocations` that
the rule called the topic. A non-zero `FailedInvocations` means the topic refused the publish.
Rules on the default bus carry only the `RuleName` dimension (EventBridge user guide, "Monitoring
Amazon EventBridge").

```sh
for metric in MatchedEvents Invocations FailedInvocations; do
  aws cloudwatch get-metric-statistics --profile k8sht-sandbox --region eu-central-1 \
    --namespace AWS/Events --metric-name "$metric" \
    --dimensions Name=RuleName,Value=k8sht-provisioner-assumed \
    --start-time "$(date -u -d '-1 hour' +%Y-%m-%dT%H:%M:%SZ)" \
    --end-time "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --period 3600 --statistics Sum --query "['$metric', Datapoints[].Sum]" --output text
done
```

Optionally repeat the assumption with `--region us-east-1` to exercise the us-east-1 rule, and
read its metrics with `--region us-east-1`. Each assumption sends one more email.

**Before pasting any of this into the PR or an issue, redact it.** Replace the 12-digit account
ID in every ARN with `<sandbox-account-id>`, for example by piping through
`sed -E 's/[0-9]{12}/<sandbox-account-id>/g'`. Never paste the full `CloudTrailEvent` or the alert
email: they carry the workstation's IP address (`sourceIPAddress`), the SSO session name, which
is the owner's sign-in name, and access key IDs. Say that the email arrived instead of quoting it.

If `lookup-events` shows the record but `MatchedEvents` stays empty after half an hour, the
organization trail does not feed the sandbox's EventBridge. Then ticket #53's fallback applies:
the rules are removed, the alert is recorded as an exception on the K10 row with `lookup-events`
as the only record, and ADR 0014 is amended.

## Teardown

Run `terragrunt run --all --queue-exclude-external destroy` from `infra/` when the experiment
ends. Destroy needs the keyring entry too, so keep it until then.
