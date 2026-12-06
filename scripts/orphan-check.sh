#!/usr/bin/env bash
# The orphan check: finds anything a session left behind (GLOSSARY.md). stop.sh runs it after
# every destroy, failed or not; run it on its own to check the account at any time. It prints each
# leftover's ARN and exits 1, exits 0 when nothing is left, and exits 2 when it could not check.
#
# It reads with the owner's `k8sht-sandbox` SSO profile, not the provisioner: it changes nothing,
# and a standalone run then makes no provisioner assumption and sends no alert email (ADR 0014).
#
# What it searches, in eu-central-1 (the cluster Region) and us-east-1 (the alerts):
#
# - The Resource Groups Tagging API, once per tag key, since several filters in one call are ANDed:
#   - `project=k8s-hardening-test`, which the provider's default tags put on everything OpenTofu
#     creates (infra/root.hcl) and the NodeClass puts on what Auto Mode launches.
#   - `eks:eks-cluster-name`, which Auto Mode puts on the instances, volumes, network interfaces,
#     launch templates, load balancers and security groups it creates, and `aws:eks:cluster-name`,
#     which EKS puts on the cluster security group. Both keys are filtered without a value, which
#     matches any cluster name, so the check needs no cluster name. They find what was created
#     outside the OpenTofu state even when our tags miss it. Sources: EKS user guide,
#     auto-cluster-iam-role.html ("Custom AWS tags for EKS Auto resources") and sec-group-reqs.html.
# - IAM roles on the per-session path (`session_iam_path` in infra/root.hcl), because the tagging
#   API does not report IAM.
# - Log groups under the per-session prefixes, because a log group deleted while its writer still
#   runs (flow logs, the control plane) is recreated untagged:
#   - `/k8sht-session/`, the flow logs and any log group the units name themselves;
#   - `/aws/eks/`, which covers the control plane's `/aws/eks/<cluster-name>/cluster`, whose name
#     EKS fixes. The prefix is wider than our cluster, but the sandbox holds no other cluster.
#
# Blind spot: a resource type that neither the tagging API reports nor a listing above covers goes
# unseen, even if it carries our tags. Known ones: IAM instance profiles (Auto Mode creates its
# own for the node role), OIDC providers and customer-managed policies, all off the role listing;
# KMS aliases and other untaggable resources; anything outside the two Regions; and anything
# created untagged by something other than OpenTofu, EKS or Auto Mode.
#
# Vendor formats, from the AWS API references: GetResources returns
# `ResourceTagMappingList[].{ResourceARN, Tags[].{Key, Value}}`, and a filter key without values
# matches any value; ListRoles returns `Roles[].Arn`; DescribeLogGroups returns both `arn`, with a
# trailing `:*`, and `logGroupArn`, without it and in the tagging API's form, so the two searches
# yield the same ARN for one log group; DescribeKey returns `KeyMetadata.KeyState`.
set -euo pipefail

regions=(eu-central-1 us-east-1)
session_iam_path=/k8sht-session/

# Every `aws` call below checks its own exit status. Inside a command substitution, Bash does not
# stop at a failed command, so without the checks a call that failed (an expired sign-in, say)
# would look like an empty account, and the check would pass.

# Prints one `{"arn": ..., "tags": [{Key, Value}]}` per resource found, a resource found twice once
# per search.
find_resources() {
  local region filter prefix answer
  for region in "${regions[@]}"; do
    for filter in Key=project,Values=k8s-hardening-test Key=eks:eks-cluster-name Key=aws:eks:cluster-name; do
      answer=$(aws resourcegroupstaggingapi get-resources --profile k8sht-sandbox --region "$region" \
        --tag-filters "$filter" --output json) || return
      jq -c '.ResourceTagMappingList[] | {arn: .ResourceARN, tags: .Tags}' <<<"$answer" || return
    done
    for prefix in /k8sht-session/ /aws/eks/; do
      answer=$(aws logs describe-log-groups --profile k8sht-sandbox --region "$region" \
        --log-group-name-prefix "$prefix" --output json) || return
      jq -c '.logGroups[] | {arn: .logGroupArn, tags: []}' <<<"$answer" || return
    done
  done
  answer=$(aws iam list-roles --profile k8sht-sandbox --path-prefix "$session_iam_path" --output json) || return
  jq -c '.Roles[] | {arn: .Arn, tags: []}' <<<"$answer"
}

# Prints the ARN of every leftover, one per line, after dropping the expected ones:
#
# - Anything whose `unit` tag is under an account's `_global/` folder: the account bootstrap,
#   which outlives every session.
# - A KMS key in `PendingDeletion`. The per-session keys are scheduled for deletion with a 7-day
#   window at teardown, and the tagging API keeps listing them with their tags all that time
#   (checked live in #62), so only DescribeKey tells them apart (ADR 0013). A key whose state
#   cannot be read stays a leftover: a key gone for good drops out of the tagging API on a retry.
find_leftovers() {
  local resources candidates arn state
  resources=$(find_resources) || return
  candidates=$(jq -r 'select(any(.tags[]?; .Key == "unit" and (.Value | test("^[^/]+/_global/"))) | not) | .arn' \
    <<<"$resources" | sort -u) || return
  while read -r arn; do
    [[ -z "$arn" ]] && continue
    if [[ "$arn" == arn:aws:kms:*:key/* ]]; then
      state=$(aws kms describe-key --profile k8sht-sandbox --region "$(cut -d: -f4 <<<"$arn")" \
        --key-id "$arn" --output json | jq -r '.KeyMetadata.KeyState') || state=unknown
      [[ "$state" == PendingDeletion ]] && continue
    fi
    printf '%s\n' "$arn"
  done <<<"$candidates"
}

# ── Retry, then report ──────────────────────────────────────────────────────────────────────────
# The tagging API lists a resource for a while after its deletion: right after #65's destroy it
# still listed six. The check therefore looks again while anything remains, for up to about two
# minutes by default, and reports only what is still there at the last look. The wait is
# overridable for the tests.
attempts=5
wait_seconds=${K8SHT_ORPHAN_CHECK_WAIT_SECONDS:-30}
for ((attempt = 1; ; attempt++)); do
  if ! leftovers=$(find_leftovers); then
    echo "orphan-check.sh: could not search the account (see the AWS CLI error above), so leftovers may remain." \
      "Fix the cause (an expired sign-in is fixed by: aws sso login --profile k8sht-sandbox)," \
      "then run scripts/orphan-check.sh again." >&2
    exit 2
  fi
  [[ -z "$leftovers" ]] && exit 0
  ((attempt == attempts)) && break
  echo "orphan-check.sh: $(wc -l <<<"$leftovers") resources remain; looking again in ${wait_seconds}s ($attempt/$attempts)." >&2
  sleep "$wait_seconds"
done

echo "orphan-check.sh: the session left these behind; delete them by hand:" >&2
printf '%s\n' "$leftovers"
exit 1
