#!/usr/bin/env bash
# Everything is read through the owner's k8sht-sandbox SSO profile or from local files, never
# through the provisioner: each assumption of the provisioner emails the owner (ADR 0014), and a
# status check is no session. The one exception is the FluxInstance's sync ref of a running
# cluster (see "Flux sync ref" below).
#
# Controls: OWASP-K8S-2025 K10 (notices a provisioner alert that would not be delivered)
set -euo pipefail

script_dir=$(dirname "${BASH_SOURCE[0]}")
# shellcheck source=scripts/session-lib.sh
source "$script_dir/session-lib.sh"

status=0

newline=$'\n' refuses='start.sh would refuse. '
exec {images_report}< <(if report=$(session_image_check); then echo "$report"; else echo "$refuses${report//$newline/$newline$refuses}"; fi)

# `PendingConfirmation` in place of the ARN: AWS SDK code library, ListSubscriptions sample output.
# The topic name and the Regions are those of infra/modules/alerts; change them together.
alert_subscriptions() {
  local account region state error runbook='docs/account-bootstrap.md, step 4'
  local -a regions=("$session_region" us-east-1) reads=()
  account=$(aws sts get-caller-identity --profile k8sht-sandbox --query Account --output text 2>/dev/null) || account=''
  for region in "${regions[@]}"; do
    exec {state}< <(
      [[ -n "$account" ]] || exit 0
      if error=$(aws sns list-subscriptions-by-topic --topic-arn "arn:aws:sns:$region:$account:k8sht-alerts" \
        --profile k8sht-sandbox --region "$region" --output json 2>&1); then
        jq -r '[.Subscriptions[] | select(.Protocol == "email") | .SubscriptionArn]
          | if any(startswith("arn:")) then "confirmed"
            elif any(. == "PendingConfirmation") then "pending" else "missing" end' <<<"$error"
      elif [[ "$error" == *"(NotFound)"* ]]; then
        echo missing
      fi
    )
    reads+=("$state")
  done
  for n in "${!regions[@]}"; do
    case $(cat <&"${reads[n]}") in
      confirmed) state=confirmed ;;
      pending) state="not confirmed; confirm it from the email SNS sent ($runbook)" ;;
      missing) state="missing ($runbook)" ;;
      *) state='unknown, the call failed' ;;
    esac
    echo "Alert subscription ${regions[n]}: $state"
  done
}
exec {alerts_report}< <(alert_subscriptions)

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

ip_problem=$(session_workstation_ip_problem)
if [[ -z "$ip_problem" ]]; then
  echo "Workstation IP: matches confidential-values"
else
  echo "Workstation IP: start.sh would refuse. $ip_problem"
fi

missing_profiles=()
for persona in "${session_personas[@]}"; do
  aws configure get sso_session --profile "$persona-test" >/dev/null 2>&1 || missing_profiles+=("$persona-test")
done
if ((${#missing_profiles[@]} == 0)); then
  echo "Persona test profiles: all ${#session_personas[@]} present"
else
  echo "Persona test profiles: missing ${missing_profiles[*]}; their persona checks cannot run (docs/account-bootstrap.md, step 11)"
fi

cat <&"$alerts_report"

cluster_up=false
case $(session_cluster_state) in
  up)
    echo "Cluster $session_cluster: up"
    cluster_up=true
    ;;
  not-running) echo "Cluster $session_cluster: not running" ;;
  *) echo "Cluster $session_cluster: unknown, the list call failed" ;;
esac

# The issues' messages are left out, so that the output holds no ARN.
if [[ "$cluster_up" == true ]]; then
  capability_read=(aws eks describe-capability --cluster-name "$session_cluster" --capability-name argocd
    --profile k8sht-sandbox --region "$session_region")
  if ! capability=$("${capability_read[@]}" --output json 2>/dev/null |
    jq -er '.capability | .status + ([.health.issues[]?.code] | if . == [] then "" else " (\(join(", ")))" end)'); then
    capability='unknown, the read failed'
  elif [[ "$capability" != ACTIVE ]]; then
    capability+="; read the issues with: ${capability_read[*]} --query capability.health"
  fi
  echo "Argo CD capability: $capability"
fi

# A persona's `update-kubeconfig` without its own --user-alias once overwrote the `k8sht` user, and
# the evidence run then signed in as the persona; naming the profile shows it before a live step
# does.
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

# Asking the cluster is the one place this script signs in as the provisioner, which assumes the
# role and so emails the owner (ADR 0014): it happens only for a running cluster whose context is
# the provisioner's, and is named `status`. Anything else prints unknown, not an assumption.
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

session_artifact_read "$session_platform_artifact_name" "$session_platform_artifact_url" \
  "${session_platform_artifact_paths[@]}"
case $artifact_state in
  current)
    if [[ "$artifact_commit" == "$origin_commit" ]]; then
      echo "Platform artifact $artifact_branch: $artifact_commit (current)"
    else
      echo "Platform artifact $artifact_branch: $artifact_commit (current: clusters/ and platform/ unchanged since)"
    fi
    ;;
  stale) echo "Platform artifact $artifact_branch: $artifact_commit (stale)" ;;
  missing) echo "Platform artifact $artifact_branch: missing; publish it with: $artifact_dispatch" ;;
  *) echo "Platform artifact $artifact_branch: unknown (the read failed; the package may not exist or may still be private)" ;;
esac
case $artifact_state in
  origin-unreachable) echo "Head on origin: unknown (it could not be read from GitHub)" ;;
  not-on-origin) echo "Head on origin: none (the branch is not on origin)" ;;
  *) echo "Head on origin: $origin_commit" ;;
esac
[[ "$artifact_state" == current ]] ||
  echo "start.sh would refuse. $(session_artifact_refusal) Push the branch if needed, then publish it with: $artifact_dispatch"

for team in "${session_teams[@]}"; do
  session_team_artifact "$team"
  session_artifact_read "${session_team_artifact_args[@]}"
  echo "Team artifact $team, $artifact_branch: ${artifact_commit:-none} ($artifact_state)"
  [[ "$artifact_state" == current ]] ||
    echo "start.sh would refuse. $(session_artifact_refusal) Push the branch if needed, then publish it with: $artifact_dispatch"
done

cat <&"$images_report"

exit "$status"
