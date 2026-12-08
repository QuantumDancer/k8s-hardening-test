#!/usr/bin/env bash
# Usage: session-status.sh
#
# Whether a live step can run now, for the owner or an agent about to take the live slot
# (docs/session.md): how long the SSO token lasts, whether start.sh's and stop.sh's guards would
# let them run, whether the cluster is up, and which AWS profile the `k8sht` kube context signs
# in with. Exits 1 when either guard would refuse, so it can gate a live step.
#
# Everything is read through the owner's k8sht-sandbox SSO profile or from local files, never
# through the provisioner: each assumption of the provisioner emails the owner (ADR 0014), and a
# status check is no session. The one exception is the FluxInstance's sync ref of a running
# cluster (see "Flux sync ref" below).
set -euo pipefail

script_dir=$(dirname "${BASH_SOURCE[0]}")
# shellcheck source=scripts/session-lib.sh
source "$script_dir/session-lib.sh"

status=0

# ── SSO token and the guards ───────────────────────────────────────────────────────────────────
# The same read and the same thresholds as session_guard, so "would run" here means the guard
# passes, give or take the minutes until the script is actually started.
if sso_token_minutes; then
  echo "SSO token: $sso_minutes_left minutes left"
  for run in "start.sh ${K8SHT_START_EXPECTED_MINUTES:-$session_start_expected_minutes}" \
    "stop.sh ${K8SHT_STOP_EXPECTED_MINUTES:-$session_stop_expected_minutes}"; do
    read -r script expected <<<"$run"
    if ((sso_minutes_left >= expected)); then
      echo "$script: would run (expects up to $expected minutes)"
    else
      echo "$script: would refuse (expects up to $expected minutes)"
      status=1
    fi
  done
  ((status == 0)) || session_short_token_advice
else
  echo "SSO token: $sso_problem $session_sso_fix"
  echo "start.sh: would refuse"
  echo "stop.sh: would refuse"
  status=1
fi

# ── Cluster ─────────────────────────────────────────────────────────────────────────────────────
# Listed rather than described, so "not running" needs no parsing of an error message; a failed
# call, such as after the sign-in expired, is reported as unknown.
cluster_up=false
if clusters=$(aws eks list-clusters --profile k8sht-sandbox --region "$session_region" --output json 2>/dev/null); then
  if jq -e --arg name "$session_cluster" '.clusters | index($name)' <<<"$clusters" >/dev/null; then
    echo "Cluster $session_cluster: up"
    cluster_up=true
  else
    echo "Cluster $session_cluster: not running"
  fi
else
  echo "Cluster $session_cluster: unknown, the list call failed"
fi

# ── Kube context ────────────────────────────────────────────────────────────────────────────────
# start.sh writes a `k8sht` context and user that sign in as the provisioner. A persona's
# `update-kubeconfig` without its own --user-alias once overwrote that user, and the evidence run
# then signed in as the persona; naming the profile shows it before a live step does.
# An unreadable kubeconfig, or no kubectl, is reported as unknown rather than as no context.
if ! profile=$(kubectl config view -o json 2>/dev/null | jq -r --arg name "$session_cluster" '
  (.contexts // [] | map(select(.name == $name)) | first | .context.user) as $user
  | if $user == null then "" else
      (.users // [] | map(select(.name == $user)) | first | .user.exec.env // []
       | map(select(.name == "AWS_PROFILE")) | first | .value) // "(no AWS_PROFILE)"
    end' 2>/dev/null); then
  echo "Kube context $session_cluster: unknown, the kubeconfig could not be read"
elif [[ -z "$profile" ]]; then
  echo "Kube context $session_cluster: none; start.sh writes it"
elif [[ "$profile" == "$session_provisioner_profile" ]]; then
  echo "Kube context $session_cluster: authenticates as $profile"
else
  echo "Kube context $session_cluster: authenticates as $profile, not the provisioner; start.sh rewrites it"
fi

# ── Flux sync ref ───────────────────────────────────────────────────────────────────────────────
# A session on a work branch must not be mistaken for a `main` session (ADR 0007). The first line
# is what the next apply of the `flux` unit will sync; the second, what a running cluster's
# FluxInstance syncs now, as the platform artifact tag (the branch with `/` as `-`), which differs
# when the variable changed after the apply. Asking the cluster is the one place this script
# signs in as the provisioner, which assumes the role and so emails the owner (ADR 0014): it
# happens only for a running cluster whose context is the provisioner's, and is named `status`.
# Anything else prints unknown, not an assumption.
echo "Flux sync ref: ${K8SHT_FLUX_REF:-$session_flux_default_ref}"
if [[ "$cluster_up" == true ]]; then
  if [[ "$profile" == "$session_provisioner_profile" ]] &&
    instance_ref=$(K8SHT_PROVISIONER_SESSION=status kubectl --context "$session_cluster" -n flux-system \
      get fluxinstance flux -o jsonpath='{.spec.sync.ref}' 2>/dev/null) && [[ -n "$instance_ref" ]]; then
    echo "FluxInstance syncs the platform artifact tag: $instance_ref"
  else
    echo "FluxInstance syncs the platform artifact tag: unknown (no FluxInstance yet, or the context is not the provisioner's)"
  fi
fi

# ── Platform artifact ───────────────────────────────────────────────────────────────────────────
# The comparison start.sh's staleness guard makes, printed and never turned into an exit status, so
# the owner sees before a start whether a dispatch is needed.
session_artifact_read
case $artifact_state in
  current | stale) echo "Platform artifact $artifact_branch: $artifact_commit ($artifact_state)" ;;
  missing) echo "Platform artifact $artifact_branch: missing; publish it with: $artifact_dispatch" ;;
  *) echo "Platform artifact $artifact_branch: unknown (the read failed; the package may not exist or may still be private)" ;;
esac
case $artifact_state in
  origin-unreachable) echo "Head on origin: unknown (it could not be read from GitHub)" ;;
  not-on-origin) echo "Head on origin: none (the branch is not on origin)" ;;
  *) echo "Head on origin: $origin_commit" ;;
esac
# Every state the guard refuses on, so the line never promises a start that would be refused.
[[ "$artifact_state" == current ]] ||
  echo "start.sh would refuse. $(session_artifact_refusal) Push the branch if needed, then publish it with: $artifact_dispatch"

exit "$status"
