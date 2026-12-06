#!/usr/bin/env bash
# The `credential_process` of the local `k8sht-provisioner` AWS profile (ADR 0002, docs/session.md).
# The per-session units, kubectl, start.sh and stop.sh all reach the provisioner through it.
#
# Every assumption of the provisioner raises an alert email (ADR 0014), so the script caches the
# assumed credentials and assumes again only when they are about to expire: a session costs about
# one assumption per hour of work, not one per unit or command. The session name, which the alert
# shows, comes from K8SHT_PROVISIONER_SESSION: `start` and `stop` from the session scripts,
# `break-glass` from its runbook, and `apply` for everything else. The cache is reused whatever
# name made it; start.sh and stop.sh delete it first so that each makes its own assumption.
#
# Output format, read from botocore 1.44.4 (the AWS CLI v2.42.5's), credentials.py
# `ProcessProvider`: a JSON object with `Version` 1, `AccessKeyId`, `SecretAccessKey`,
# `SessionToken` and an ISO 8601 `Expiration`. With `Expiration` set, the SDK calls the process again
# once the credentials near it, which is how a run longer than an hour renews them. The AWS CLI's
# `sts assume-role` prints `Credentials.Expiration` in ISO 8601 with an offset, which RFC 3339
# parsers (the Go SDK under OpenTofu's AWS provider) accept as well.
set -euo pipefail

# The cache lives on the per-user tmpfs that systemd removes at logout, so the credentials never
# reach a disk. Without it there is no safe place, so the script refuses rather than fall back.
[[ -n "${XDG_RUNTIME_DIR:-}" ]] || {
  echo "provisioner-credentials: XDG_RUNTIME_DIR is not set; it must name the per-user runtime directory." >&2
  exit 1
}
script_dir=$(dirname "${BASH_SOURCE[0]}")
# shellcheck source=scripts/session-lib.sh
source "$script_dir/session-lib.sh"
cache=$(provisioner_cache)

# Cached credentials are handed out while more than 10 minutes remain. botocore refreshes
# credentials on every call once fewer than 10 minutes are left (its mandatory refresh window), so
# handing out credentials inside that window would only make it call this script again and again.
min_remaining_seconds=600

# ── Lock ────────────────────────────────────────────────────────────────────────────────────────
# Terragrunt runs independent units in parallel, and one unit can start the AWS provider and an
# `aws eks get-token` together. Without a lock, each would find no cache and assume the role, one
# alert email each. The lock is the cache file itself, opened without truncating it; umask 077
# makes a newly created cache mode 0600, and chmod covers one left by an older run.
umask 077
exec 9<>"$cache"
chmod 600 "$cache"
flock 9

# ── Reuse ───────────────────────────────────────────────────────────────────────────────────────
# An empty, unreadable or expiring cache is treated as missing.
if expiration=$(jq -er '.Expiration' "$cache" 2>/dev/null) &&
  expires_at=$(date -d "$expiration" +%s 2>/dev/null) &&
  ((expires_at - $(date +%s) > min_remaining_seconds)); then
  cat "$cache"
  exit 0
fi

# ── Assume ──────────────────────────────────────────────────────────────────────────────────────
# The role ARN is built from the sandbox account ID, read the way root.hcl's account guard reads
# it: the key that infra/sandbox/account.hcl names, looked up by confidential-value.sh, so no
# account-specific value is committed. confidential-value.sh finds the values file through Git,
# and a credential_process runs in its caller's directory, so it runs from this script's directory.
# The role name is fixed by infra/modules/provisioner. The role is assumed from the sandbox SSO
# profile (infra/sandbox/account.hcl), whose sign-in the owner keeps fresh.
account_id=$(cd "$script_dir" && ./confidential-value.sh sandbox-account-id)
role_arn="arn:aws:iam::${account_id}:role/k8sht-provisioner"

if ! response=$(aws sts assume-role --profile k8sht-sandbox --role-arn "$role_arn" \
  --role-session-name "${K8SHT_PROVISIONER_SESSION:-apply}" --output json); then
  echo "provisioner-credentials: could not assume k8sht-provisioner. If the SSO sign-in expired, run: aws sso login --profile k8sht-sandbox" >&2
  exit 1
fi

credentials=$(jq -c '.Credentials | {Version: 1, AccessKeyId, SecretAccessKey, SessionToken, Expiration}' <<<"$response")
printf '%s\n' "$credentials" >"$cache"
printf '%s\n' "$credentials"
