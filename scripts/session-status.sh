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
# status check is no session.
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
if clusters=$(aws eks list-clusters --profile k8sht-sandbox --region "$session_region" --output json 2>/dev/null); then
  if jq -e --arg name "$session_cluster" '.clusters | index($name)' <<<"$clusters" >/dev/null; then
    echo "Cluster $session_cluster: up"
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

exit "$status"
