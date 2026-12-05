# Account bootstrap runbook

The **account bootstrap** is the set of standing Terragrunt units applied once and torn down when
the experiment ends (see `GLOSSARY.md`). This runbook covers the steps only the owner can do. It
grows with each unit; today it covers the `alerts` and `identity` units.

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

## 5. Check the Identity Center prerequisites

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
  --query 'Instances[].[PrimaryRegion,Status,OwnerAccountId]' --output text
```

Expect one `ACTIVE` line owned by the management account; its first column is the home Region.
If no line appears and you know the home Region, repeat the call with `--region <home-region>` in
place of `--region-scope ALL_REGIONS`; no line there either means the delegation is missing. A
line owned by shared-services itself is an account
instance, which cannot grant access to other accounts ("Organization and account instances of IAM
Identity Center" in the IAM Identity Center user guide). The output holds an account ID: redact it
before pasting it anywhere.

Without either prerequisite, the plan stops at the instance lookup with an error naming both.

## 6. Set the test users and apply `identity`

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

## 7. Give each test user a password and an MFA device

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

## 8. Check that MFA is required at every sign-in

The API does not expose this setting. In the IAM Identity Center console: **Settings**,
**Authentication** tab, **Multi-factor authentication**, **Configure** ("Prompt users for MFA" and
"Configure MFA device enforcement" in the user guide). Check that:

- **Prompt users for MFA** is **Every time they sign in (always-on)**. The context-aware mode lets a
  user trust a device and skip MFA at later sign-ins from it.
- **If a user does not yet have a registered MFA device** is not **Allow them to sign in**.

Both settings apply to the whole organization. If either differs, changing it is an organization
decision: record it where the organization records its changes.

## 9. Sign in as a test user

Prove one persona end to end. Add a profile for one test user, with its own `sso-session` so that
signing in as the test user does not replace your administrator sign-in:

```ini
[sso-session <test-sso-session>]
sso_start_url = <identity-center-start-url>
sso_region = <identity-center-home-region>

[profile <test-user-profile>]
sso_session = <test-sso-session>
sso_account_id = <sandbox-account-id>
sso_role_name = k8sht-platform-engineer
region = eu-central-1
```

```sh
aws sso login --profile <test-user-profile>
aws eks list-clusters --profile <test-user-profile>
aws s3 ls --profile <test-user-profile>
```

The sign-in asks for the password and the MFA code. `list-clusters` returns a (possibly empty)
cluster list; `s3 ls` fails with `AccessDenied`. Anything else means the permission set grants
more, or less, than `eks:DescribeCluster` and `eks:ListClusters`.

## Teardown

Run `terragrunt run --all --queue-exclude-external destroy` from `infra/` when the experiment
ends. Destroy needs the keyring entry too, so keep it until then, and both profiles signed in,
because `identity` reads the sandbox's account ID while it plans the destroy.
