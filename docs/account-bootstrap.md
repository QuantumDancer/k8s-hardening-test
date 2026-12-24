# Account bootstrap runbook

The **account bootstrap** is the set of standing Terragrunt units applied once and torn down when
the experiment ends (see `GLOSSARY.md`). This runbook covers the steps only the owner can do. It
grows with each unit; today it covers the `alerts`, `provisioner` and `identity` units, the
one-command apply, teardown and the increment's closing gate.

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

Every unit checks its profile against `confidential-values` at plan time: the account the profile
signs into must equal the ID in `sandbox-account-id` or `shared-services-account-id`, whichever
its account folder names, so a profile pointed at the management account fails too. A wrong
account, a missing file or a missing key fails the plan. The error message names the key, but for
a wrong account the OpenTofu diagnostic around it shows the two IDs it compared, so redact it
before pasting it anywhere public, as for all output.
Fill in the three account IDs (sandbox, shared-services, management) in `confidential-values`
(see `confidential-values.example`) before the first plan.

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

### The Cloudflare API token

The `tunnel` unit (ADR 0004) manages the Cloudflare side of the ingress path with one standing
token, made once by hand. In the Cloudflare dashboard, create a **custom API token** (My Profile,
API Tokens) with exactly these permissions:

| Scope   | Group                                                 | Permission |
| ------- | ----------------------------------------------------- | ---------- |
| Account | Cloudflare Tunnel                                     | Edit       |
| Account | Access: Apps and Policies                             | Edit       |
| Account | Access: Organizations, Identity Providers, and Groups | Read       |
| Zone    | DNS                                                   | Edit       |

Set the account resources to the one account, and the zone resources to the test domain's zone
only: not "All accounts" or "All zones". The Read scope is there for the one-time PIN: an Access
application without an explicit list of login methods accepts every method the account has, so the
unit looks up the one-time PIN login method's ID and allows that one alone, and `mise run evidence`
reads the list back to show it. Read is enough: the unit creates no identity provider and no group.

It relies on the Zero Trust organisation existing already, with the one-time PIN among its login
methods. A new organisation no longer gets it by default (its default is the Cloudflare identity
provider), so if the account has none, add it once in the dashboard: Zero Trust, Integrations,
Identity providers, Add new identity provider, One-time PIN. Without it, the `tunnel` unit's apply
stops and names this step. Managing the login method from OpenTofu would need the Edit permission
of that scope, which the token deliberately does not carry.

The canonical copy lives in your password manager. Store the working copy in GNOME Keyring, as
the state passphrase is, and export it into the shell that runs a session:

```sh
secret-tool store --label='k8s-hardening-test cloudflare' project k8s-hardening-test purpose cloudflare-api-token
export CLOUDFLARE_API_TOKEN=$(secret-tool lookup project k8s-hardening-test purpose cloudflare-api-token)
```

The Cloudflare provider reads `CLOUDFLARE_API_TOKEN` itself, so the token is in no tfvars file, no
state and never in the cluster. `start.sh`, `stop.sh` and `mise run evidence` refuse to run
without it. The account ID, the zone ID, the test domain and the owner's email come from
`confidential-values` (`cloudflare-account-id`, `cloudflare-zone-id`, `test-domain`,
`owner-email`; see `confidential-values.example`).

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

`mise run session:status` reports each Region's subscription afterwards, so one that stayed pending
or was removed later, through the unsubscribe link in an alert email for example, shows up there.
For a missing one, apply this unit again and confirm the new email.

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

## 7. Check the Identity Center prerequisites

The `identity` unit creates the personas' groups, test users, permission sets and sandbox
assignments in the organization's Identity Center (ADR 0002). It runs with the shared-services
profile and needs two things it cannot set up itself:

- **Delegated administration.** The shared-services account must be Identity Center's delegated
  administrator. Delegating is an organization change, made in the organization's own repo, not
  here.
- **The home Region.** Identity Center is administered in the Region where it was enabled. The
  unit reads it from `identity_center_region` in its tfvars and calls Identity Center there.

Check both from the shared-services account:

```sh
aws sso login --profile k8sht-shared-services
aws sso-admin list-instances --region-scope ALL_REGIONS --profile k8sht-shared-services \
  --query 'Instances[].[PrimaryRegion,Status,OwnerAccountId,InstanceArn]' --output text
```

Expect one `ACTIVE` line owned by the management account; its first column is the home Region
and its last the instance ARN. If no line appears and you know the home Region, repeat the call
with `--region <home-region>` in place of `--region-scope ALL_REGIONS`. A line owned by
shared-services itself is an account instance, which cannot grant access to other accounts
("Organization and account instances of IAM Identity Center" in the IAM Identity Center user
guide). The output holds an account ID: redact it before pasting it anywhere.

That line also shows for an account that is not the delegated administrator, so it does not
prove the delegation. Test that with a call only the delegated administrator may make:

```sh
aws sso-admin list-permission-sets --instance-arn <instance-arn> --region <home-region> \
  --profile k8sht-shared-services
```

Any answer, even an empty list, means the delegation is in place. `AccessDeniedException` means
it is missing.

Without either prerequisite, the plan stops at the instance lookup with an error naming both.

## 8. Set the test users and apply `identity`

```sh
cp infra/shared-services/_global/identity/terraform.auto.tfvars.example infra/shared-services/_global/identity/terraform.auto.tfvars
```

Set `identity_center_region` and one email per group in the copy. Each address must be unique in
the identity store; plus-addresses of one mailbox work.

The unit also reads the sandbox's account ID with the `k8sht-sandbox` profile, so sign in to both:

```sh
aws sso login --profile k8sht-sandbox
cd infra/shared-services/_global/identity
terragrunt apply
terragrunt plan -detailed-exitcode
```

The re-plan's exit code 0 means no changes.

The unit's `group_ids` output holds the six groups' IDs. Each session's `argocd` unit reads it
from this unit's local state, so a session needs no shared-services profile, but only after this
apply has added the output (an apply from before increment 6 has none: apply once more). Copy the
six IDs into the `*-group-id` keys of `confidential-values` (see `confidential-values.example`):
they are confidential, so evidence shows them as placeholders and the hooks block them.

```sh
terragrunt output -json group_ids
```

The unit creates six permission sets, one per group and named after it, each assigned to the
sandbox for its own group only. Every set carries the same 1-hour session and the same inline
policy. Identity Center gives each its own role in the sandbox, `AWSReservedSSO_<group>_<suffix>`,
so the two team leads, and the two developers, never share a role, and each gets its own EKS
access entry later (ADR 0002). Check that all six roles exist:

```sh
aws iam list-roles --profile k8sht-sandbox --path-prefix /aws-reserved/sso.amazonaws.com/ \
  --query "Roles[?starts_with(RoleName, 'AWSReservedSSO_k8sht-')].RoleName" --output text
```

Expect one role per group. The suffixes are account-specific: redact them, as account IDs, before
pasting the output anywhere public.

**The orphan check cannot find these by tag.** The `aws_identitystore_*` resources (groups, users,
memberships) take no tags, so the provider's `default_tags` never reach them. A later check for
leftovers by the `project` tag misses them. Look for them by name instead: the groups and users
are the ones named `k8sht-*`.

## 9. Give each test user a password and an MFA device

Users created through the Identity Store API have no password and get no invitation email. Either
Identity Center sends them a verification email at their first sign-in (the **Send email OTP**
setting), or an administrator generates a one-time password for each ("Email one-time password to
users created with API or CLI" in the IAM Identity Center user guide). The email setting applies
to the whole organization, so this runbook uses one-time passwords.

For each of the six `k8sht-*-test` users, in the IAM Identity Center console of the home Region:

1. **Users**, open the user, **Reset password**, then **Generate a one-time password and share
   the password with the user**. Sign in to the AWS access portal as that user with the user name
   (`k8sht-<group>-test`, not the email) and the one-time password, and set a new password. Keep it
   in your password manager.
2. Open the user again, **MFA devices** tab, **Register MFA device**, and register an authenticator
   app entry for that user ("Register an MFA device for users" in the user guide). Registering it as
   administrator works under any device enforcement setting; alternatively, the user enrols one at
   first sign-in if enforcement is **Require them to register an MFA device at sign in**.

## 10. Check that MFA is required at every sign-in

The API does not expose this setting. In the IAM Identity Center console: **Settings**,
**Authentication** tab, **Multi-factor authentication**, **Configure** ("Prompt users for MFA" and
"Configure MFA device enforcement" in the user guide). Check that:

- **Prompt users for MFA** is **Every time they sign in (always-on)**. The context-aware mode lets a
  user trust a device and skip MFA at later sign-ins from it.
- **If a user does not yet have a registered MFA device** is not **Allow them to sign in**.

Both settings apply to the whole organization. If either differs, changing it is an organization
decision: record it where the organization records its changes.

## 11. Sign in as a test user

Prove one persona end to end. Add a profile for one test user, with its own `sso-session` so that
signing in as the test user does not replace your administrator sign-in. The `sso_role_name` is
the permission set's name, which is the user's group name. Name the profile after the test user,
`<group>-test`, the name `mise run persona-check` looks for. The example uses the storefront lead:

```ini
[sso-session <test-sso-session>]
sso_start_url = <identity-center-start-url>
sso_region = <identity-center-home-region>

[profile k8sht-storefront-lead-test]
sso_session = <test-sso-session>
sso_account_id = <sandbox-account-id>
sso_role_name = k8sht-storefront-lead
region = eu-central-1
```

Sign in with `--no-browser`, and open the URL it prints in a private browser window where you
sign in as the test user. In a browser already signed in as the administrator, the sign-in
silently reuses that session: the token then reaches only `AdministratorAccess`, and the first
call fails with `GetRoleCredentials: No access`.

```sh
aws sso login --profile k8sht-storefront-lead-test --no-browser
aws sts get-caller-identity --profile k8sht-storefront-lead-test --query Arn --output text
aws eks list-clusters --profile k8sht-storefront-lead-test
aws s3 ls --profile k8sht-storefront-lead-test
```

The sign-in asks for the password and the MFA code. `get-caller-identity` names the group's own
role, `assumed-role/AWSReservedSSO_k8sht-storefront-lead_<suffix>/<session-name>`, where the
session name is the test user's sign-in name.
`list-clusters` returns a (possibly empty) cluster list; `s3 ls` fails with `AccessDenied`.
Anything else means the permission set grants more, or less, than `eks:DescribeCluster` and
`eks:ListClusters`.

## 12. Apply the whole bootstrap with one command

Steps 4, 5 and 8 apply the units one by one, which is how to meet each for the first time. Once
the profiles, the keyring entry and both tfvars files exist (steps 1, 2, 3 and 8), one command
applies all three in dependency order, across both accounts, without prompts:

```sh
aws sso login --profile k8sht-sandbox
aws sso login --profile k8sht-shared-services
mise run account-bootstrap
```

It selects the units in the accounts' `_global` folders only, so the per-session units that come
later are never part of it. It accepts only `apply` (the default) and `plan`: `mise run
account-bootstrap plan -detailed-exitcode` re-plans all three units, and exit code 0 means none
has changes. Anything else, `destroy` included, is refused (see Teardown). It is separate from
`start.sh` and `stop.sh`, because the bootstrap outlives sessions.

## Teardown

**Warning: this removes the six test users and the provisioner role, and with them the alerts.**
Anything that signs in as a test user or assumes the provisioner stops working until the next
`mise run account-bootstrap`; the users then come back without passwords or MFA devices, so
step 9 repeats.

Teardown is a command, not a task, so that nobody runs it by accident: `mise run
account-bootstrap destroy` is refused. From `infra/`:

```sh
cd infra
terragrunt run --all --non-interactive --filter './*/_global/*' -- destroy
```

Run it when the experiment ends. Destroy needs the keyring entry too, so keep it until then, and
both profiles signed in, because `identity` reads the sandbox's account ID while it plans the
destroy. Dependents go first: `provisioner`, then `alerts`. Repeating it after a partial failure
is safe.

## Closing gate

The increment is done when all of this holds, with the output redacted as in step 6 before it
goes into the PR. Run it from the repo root with both profiles signed in.

The gate runs against the live bootstrap and does not tear it down. The account bootstrap is the
long-lived base that the per-session cluster builds on: only what `start.sh` builds is destroyed
each session, by `stop.sh`. Destroying the bootstrap to prove an apply from empty would recreate the
test users without passwords or MFA devices and the subscriptions unconfirmed, for no evidence
that the first apply did not already give.

1. Apply: `mise run account-bootstrap`. Check that the units run in dependency order: the log
   lists `alerts` before `provisioner` in its "units will be run" tree.
2. Re-plan every unit: `mise run account-bootstrap plan -detailed-exitcode`. The exit code must
   be 0. Check it with `echo $?` right after.
3. Assume the provisioner and read the record: step 6. The alert email arrives, or, if the
   organization trail does not feed the sandbox's EventBridge, the exception named in step 6
   applies and `lookup-events` is the evidence.
