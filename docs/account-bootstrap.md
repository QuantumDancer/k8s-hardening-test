# Account bootstrap runbook

The **account bootstrap** is the set of standing Terragrunt units applied once and torn down when
the experiment ends (see `GLOSSARY.md`). This runbook covers the steps only the owner can do. It
grows with each unit; today it covers the `alerts` unit.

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

## Teardown

Run `terragrunt run --all --queue-exclude-external destroy` from `infra/` when the experiment
ends. Destroy needs the keyring entry too, so keep it until then.
