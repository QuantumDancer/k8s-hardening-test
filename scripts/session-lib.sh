# shellcheck shell=bash
# What the session scripts share: the session's names, the credential lifetime guard and the
# provisioner credential cache (docs/session.md). Sourced, not run, by start.sh, stop.sh,
# session-status.sh, evidence.sh, orphan-check.sh and provisioner-credentials.sh.

# ── Session constants ───────────────────────────────────────────────────────────────────────────
# The shell's one copy of the names the session is built on. HCL cannot source shell, so
# infra/root.hcl keeps its own copy of the cluster name, the Region, the provisioner profile and
# the IAM path (`cluster_name`, `region`, `profile`, `session_iam_path`); change both together.
# Sourcing scripts use these variables, though not every one needs all of them.
# shellcheck disable=SC2034
{
  session_cluster=k8sht
  session_region=eu-central-1
  session_provisioner_profile=k8sht-provisioner
  session_iam_path=/k8sht-session/

  # The platform's Flux layers (GLOSSARY.md), in ADR 0007's order, each a Flux Kustomization in
  # flux-system. `access` is the one start.sh waits for. The names are declared in
  # clusters/sandbox/; change both together.
  session_flux_layers=(access kyverno policies platform-services tenants)
  session_flux_wait_layer=access
  # The ref the `flux` unit syncs when K8SHT_FLUX_REF is unset. infra/sandbox/eu-central-1/flux
  # keeps its own copy of this default.
  session_flux_default_ref=main

  # The expected durations the guard compares the SSO token with, overridable per run by
  # K8SHT_START_EXPECTED_MINUTES and K8SHT_STOP_EXPECTED_MINUTES. Kept here, not in start.sh and
  # stop.sh, so that session-status.sh judges a run exactly as the guard will.
  #
  # Start, measured on 2026-12-06 from empty: all three units (network, cluster, node-pools)
  # 718 s, about 12 minutes; network and cluster 696 s; the network alone 125 s. The cluster
  # resource is nearly all of it.
  #
  # Stop, measured on 2026-12-06: all three units with two pool nodes running 770 s, about 13
  # minutes, the orphan check included; a second run 294 s for the destroy (node-pools 24 s,
  # cluster 189 s, network 81 s) plus 49 s for a clean orphan check; network and cluster 292 s;
  # the network alone 69 s; seconds with nothing to destroy.
  #
  # 20 minutes each leaves margin for a slow EKS create, more nodes and the units later increments
  # add, while a run still passes for the first 40 minutes of the token's hour; the guard below
  # explains why that hour is all it can see.
  session_start_expected_minutes=20
  session_stop_expected_minutes=20
}

# The provisioner credential cache that scripts/provisioner-credentials.sh keeps.
provisioner_cache() {
  printf '%s/%s-credentials.json' "${XDG_RUNTIME_DIR:?XDG_RUNTIME_DIR must name the per-user runtime directory}" "$session_provisioner_profile"
}

# ── Credential lifetime guard ───────────────────────────────────────────────────────────────────
# Usage: session_guard <script name> <expected minutes>
#
# The provisioner's credentials are renewed from the owner's sandbox SSO session while it lives
# (scripts/provisioner-credentials.sh), so a run outlasting the SSO token dies halfway: a teardown
# would strand the cluster and the VPC. The guard refuses up front instead, when the token expires
# sooner than the run is expected to take. Any failure to find or read the token is a refusal too,
# so a check that did not run is never taken for one that passed.
#
# Where the token lives, read from botocore (the AWS CLI v2.42.5's, utils.py `SSOTokenLoader` and
# tokens.py `SSOTokenProvider`): ~/.aws/sso/cache/<SHA-1 hex of the profile's sso_session>.json,
# with an ISO 8601 `expiresAt`. The CLI refreshes the access token with its refresh token once fewer
# than 15 minutes remain, so `expiresAt` moves on while the Identity Center session lives; the
# session's own end is not in the cache, nor anywhere else on the workstation. What the guard reads
# is the access token's hour after the last login or refresh, and a long run is carried by the
# CLI's own refreshes for as long as the Identity Center session lives. So in practice the guard
# means "you signed in recently enough" (owner's decision on #60): the expected durations in
# start.sh and stop.sh are measured times with margin, kept well under the hour. It errs towards
# refusing: it can refuse a run that a refresh would have carried, never pass one that the token
# cannot cover.
#
# So that it sees a refresh the CLI would do anyway, the guard first makes one cheap call through
# the profile (`sts get-caller-identity`) and only then reads `expiresAt`. This helps only partly:
# the CLI refreshes only under 15 minutes left, and the default expected duration is 20, so a token
# with 15 to 20 minutes left is still refused without the call having changed it.
#
# HYPOTHESIS, not verified: a login that reuses a browser's open access-portal session can get a
# token capped at that session's end. Seen live: a token that expired 23 minutes after the login.
# The refusal below advises `--no-browser` in a private window, where the login starts a session
# of its own; if a capped token still shows up that way, the hypothesis is wrong.
session_sso_fix="Sign in again with: aws sso login --profile k8sht-sandbox"

# Usage: sso_token_minutes
#
# Reads the SSO token as described above, after the refreshing call. Sets `sso_minutes_left`, or,
# returning 1, sets `sso_problem` to why the token could not be read. Variables rather than output,
# so a caller learns both without making the refreshing call twice.
sso_token_minutes() {
  sso_minutes_left='' sso_problem=''
  local sso_session token expires_at expires_epoch
  if ! sso_session=$(aws configure get sso_session --profile k8sht-sandbox) || [[ -z "$sso_session" ]]; then
    sso_problem="The k8sht-sandbox profile names no sso_session in the local AWS config (docs/account-bootstrap.md)."
    return 1
  fi
  # Output and failure are ignored: an expired sign-in fails the call, and the expiry read below
  # then reports it.
  aws sts get-caller-identity --profile k8sht-sandbox >/dev/null 2>&1 || true
  token="$HOME/.aws/sso/cache/$(printf '%s' "$sso_session" | sha1sum | cut -d' ' -f1).json"
  if ! expires_at=$(jq -er '.expiresAt' "$token" 2>/dev/null) ||
    ! expires_epoch=$(date -d "$expires_at" +%s 2>/dev/null); then
    sso_problem="Could not read the SSO token's expiry for sso_session $sso_session."
    return 1
  fi
  # shellcheck disable=SC2034 # read by the callers
  sso_minutes_left=$(((expires_epoch - $(date +%s)) / 60))
}

# The advice that goes with a token too short for a run.
session_short_token_advice() {
  echo "$session_sso_fix" \
    "If the token is shorter than an hour, the login may have reused an open access-portal session in the browser and been capped at that session's end:" \
    "sign in with --no-browser, opening the printed URL in a private window."
}

session_guard() {
  local script=$1 expected_minutes=$2
  local refusal="$script: Nothing was changed."

  if ! sso_token_minutes; then
    echo "$refusal $sso_problem $session_sso_fix" >&2
    return 1
  fi
  if ((sso_minutes_left < expected_minutes)); then
    echo "$refusal The SSO token expires in $sso_minutes_left minutes, and $script is expected to take up to $expected_minutes." \
      "$(session_short_token_advice)" >&2
    return 1
  fi
}

# ── Session start ───────────────────────────────────────────────────────────────────────────────
# Usage: session_begin <session name>
#
# The cache is cleared so that the run makes its own assumption, named after it in the alert email
# (ADR 0014), with a full hour of credentials ahead. The name reaches the credential process, which
# Terragrunt's OpenTofu and the AWS CLI start, through the environment.
session_begin() {
  rm -f "$(provisioner_cache)"
  export K8SHT_PROVISIONER_SESSION=$1
}
