# Session runbook

A **session** builds the per-session units at its start and tears them down at its end (see
`GLOSSARY.md`). This runbook covers the setup only the owner can do. It grows with each piece of
the session lifecycle; today it covers the provisioner profile. It assumes the account bootstrap
stands (`docs/account-bootstrap.md`).

## 1. Define the provisioner profile

The per-session units, kubectl, `start.sh` and `stop.sh` all act as the **provisioner** (ADR
0002), through one local AWS profile. Its `credential_process` is
`scripts/provisioner-credentials.sh`, which assumes the provisioner from the `k8sht-sandbox`
profile and caches the credentials, so every unit and command of the next hour reuses one
assumption. Every assumption sends an alert email (ADR 0014); the cache is what keeps that to
about one email per hour of work.

Add the profile to `~/.aws/config`, next to the two from the account bootstrap. Point it at the
main checkout, not at a linked worktree, which may be deleted:

```ini
[profile k8sht-provisioner]
credential_process = <repo-path>/scripts/provisioner-credentials.sh
region = eu-central-1
```

The profile holds no account ID: the script builds the role ARN from `sandbox-account-id` in
`confidential-values`, as the account guard does. Units under a Region folder
(`infra/<account>/<region>/`) use this profile; units under `_global/` keep their account's SSO
profile (`infra/root.hcl`).

How it behaves:

- **Sign-in.** The script assumes the role with the `k8sht-sandbox` SSO profile, so that profile's
  sign-in must be fresh: `aws sso login --profile k8sht-sandbox`. When it has expired, the script
  fails and says so.
- **Session name.** Each assumption carries the session name from `K8SHT_PROVISIONER_SESSION`,
  `apply` by default. `start.sh` and `stop.sh` set `start` and `stop`, and the break-glass runbook
  `break-glass`. The alert email shows it.
- **Cache.** One file, `$XDG_RUNTIME_DIR/k8sht-provisioner-credentials.json`, mode 0600, on the
  per-user tmpfs that is cleared at logout. Cached credentials are reused while more than 10
  minutes remain; after that the next call assumes again. The cache is reused whatever session
  name made it. To force a fresh assumption with a new name, delete the file first:

  ```sh
  rm -f "$XDG_RUNTIME_DIR/k8sht-provisioner-credentials.json"
  ```

## 2. Check the profile

Run it from the repo root. Call STS twice through the profile, then look for the assumptions
CloudTrail recorded:

```sh
rm -f "$XDG_RUNTIME_DIR/k8sht-provisioner-credentials.json"
aws sts get-caller-identity --profile k8sht-provisioner --query Arn --output text
aws sts get-caller-identity --profile k8sht-provisioner --query Arn --output text
```

Both print `arn:aws:sts::<sandbox-account-id>:assumed-role/k8sht-provisioner/apply`. After a few
minutes, the `lookup-events` command of `docs/account-bootstrap.md` step 6 lists one `AssumeRole`
with `roleSessionName` `apply` for the two calls, and one alert email arrives.

Redact the account ID before pasting any of it, as in that step.
