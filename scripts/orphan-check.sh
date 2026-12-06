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
#     which EKS puts on the cluster security group, both with our cluster's name as the value, so
#     another cluster's resources are not ours. They find what was created outside the OpenTofu
#     state even when our tags miss it. Sources: EKS user guide,
#     auto-cluster-iam-role.html ("Custom AWS tags for EKS Auto resources") and sec-group-reqs.html.
# - IAM roles on the per-session path (`session_iam_path` in infra/root.hcl), because the tagging
#   API does not report IAM.
# - Log groups under the per-session prefixes, because a log group deleted while its writer still
#   runs (flow logs, the control plane) is recreated untagged:
#   - `/k8sht-session/`, the flow logs and any log group the units name themselves;
#   - `/aws/eks/<cluster name>/`, the control plane's `/aws/eks/<cluster name>/cluster`, whose
#     name EKS fixes. Not all of `/aws/eks/`: the sandbox keeps another, older cluster's group.
#
# Blind spot: a resource type that neither the tagging API reports nor a listing above covers goes
# unseen, even if it carries our tags. Known ones: IAM instance profiles (Auto Mode creates its
# own for the node role), OIDC providers and customer-managed policies, all off the role listing;
# KMS aliases and other untaggable resources; anything outside the two Regions; and anything
# created untagged by something other than OpenTofu, EKS or Auto Mode.
#
# Vendor formats, from the AWS API references: GetResources returns
# `ResourceTagMappingList[].{ResourceARN, Tags[].{Key, Value}}`; ListRoles returns `Roles[].Arn`; DescribeLogGroups returns both `arn`, with a
# trailing `:*`, and `logGroupArn`, without it and in the tagging API's form, so the two searches
# yield the same ARN for one log group; DescribeKey returns `KeyMetadata.KeyState`.
set -euo pipefail

# The session's Region, IAM path and cluster come from session-lib.sh, the shell's copy of infra/root.hcl's.
script_dir=$(dirname "${BASH_SOURCE[0]}")
# shellcheck source=scripts/session-lib.sh
source "$script_dir/session-lib.sh"
regions=("$session_region" us-east-1)
cluster_name=$session_cluster

# Every `aws` call below checks its own exit status. Inside a command substitution, Bash does not
# stop at a failed command, so without the checks a call that failed (an expired sign-in, say)
# would look like an empty account, and the check would pass.

# Prints one `{"arn": ..., "tags": [{Key, Value}]}` per resource found, a resource found twice once
# per search.
find_resources() {
  local region filter prefix answer
  for region in "${regions[@]}"; do
    for filter in Key=project,Values=k8s-hardening-test "Key=eks:eks-cluster-name,Values=$cluster_name" \
      "Key=aws:eks:cluster-name,Values=$cluster_name"; do
      answer=$(aws resourcegroupstaggingapi get-resources --profile k8sht-sandbox --region "$region" \
        --tag-filters "$filter" --output json) || return
      jq -c '.ResourceTagMappingList[] | {arn: .ResourceARN, tags: .Tags}' <<<"$answer" || return
    done
    for prefix in "$session_iam_path" "/aws/eks/$cluster_name/"; do
      answer=$(aws logs describe-log-groups --profile k8sht-sandbox --region "$region" \
        --log-group-name-prefix "$prefix" --output json) || return
      jq -c '.logGroups[] | {arn: .logGroupArn, tags: []}' <<<"$answer" || return
    done
  done
  answer=$(aws iam list-roles --profile k8sht-sandbox --path-prefix "$session_iam_path" --output json) || return
  jq -c '.Roles[] | {arn: .Arn, tags: []}' <<<"$answer"
}

# Usage: ec2_gone <ARN>
# Succeeds when EC2 no longer lists the resource, or lists it in a terminal state.
#
# The tagging API keeps listing deleted EC2 resources (subnets, NAT gateways, VPC endpoints, flow
# logs) long after a destroy, beyond the retry window: a live run after a full stop.sh reported
# twelve. EC2's own Describe call is the authority. Each call filters by the resource's ID rather
# than naming it, so a resource that is gone yields an empty list instead of a NotFound error, and
# any error is a real failure. A type missing from the table, or a call that fails, keeps the
# resource a leftover: the check errs towards reporting.
#
# Sources: botocore's EC2 service model (2016-11-15) for the operations, the filter names, the
# singular `--filter` of DescribeNatGateways and DescribeFlowLogs, and the state enums; the Service
# Authorization Reference ("Resource types defined by Amazon EC2") for the ARN resource types: the
# table's machine-readable form, servicereference.us-east-1.amazonaws.com/v1/ec2/ec2.json, was
# checked on 2026-12-06 and defines every type handled here (instance, volume, network-interface,
# subnet, vpc, natgateway, vpc-endpoint, vpc-flow-log, route-table, internet-gateway,
# security-group, elastic-ip, spot-instances-request and fleet), each as
# `arn:${Partition}:ec2:${Region}:${Account}:<type>/<id>`. Only
# `instance` reaches `terminated`, and `natgateway`, `vpc-endpoint` and `volume` reach `deleted`;
# the others vanish from their Describe call. DescribeVpcEndpoints answers in lower case although
# the model's enum is capitalised, hence the comparison in lower case. DescribeLaunchTemplates has
# no ID filter, so launch templates stay out of the table.
ec2_gone() {
  local arn=$1 region resource type id operation filter_flag=--filters filter query state
  region=$(cut -d: -f4 <<<"$arn")
  resource=$(cut -d: -f6- <<<"$arn")
  type=${resource%%/*}
  id=${resource#*/}

  # Auto Mode launches each node through an EC2 Fleet of type `instant`, which stays `active` and
  # is never deleted: after a stop.sh the tagging API listed fourteen, each with one instance EC2
  # had already purged (seen live on 2026-12-06). An instant fleet holds no capacity of its own,
  # so it is gone when every instance it launched is; a fleet of another type keeps requesting
  # capacity while active and is gone only once deleted or failed. DescribeFleets has no ID
  # filter, and the `--fleet-ids` it takes instead must name instant fleets to list them at all
  # (botocore's EC2 model); an ID EC2 has forgotten answers `InvalidFleetId.NotFound` (checked
  # live), the one error that means gone.
  if [[ "$type" == fleet ]]; then
    local answer fleet_instance
    if ! answer=$(aws ec2 describe-fleets --profile k8sht-sandbox --region "$region" --fleet-ids "$id" \
      --output json 2>&1); then
      [[ "$answer" == *InvalidFleetId.NotFound* ]] && return 0
      echo "$answer" >&2
      return 1
    fi
    state=$(jq -r '.Fleets[] | .FleetState + " " + .Type' <<<"$answer") || return 1
    case "$state" in
      deleted\ * | failed\ *) return 0 ;;
      *\ instant) ;;
      *) return 1 ;;
    esac
    for fleet_instance in $(jq -r '.Fleets[].Instances[]?.InstanceIds[]?' <<<"$answer"); do
      ec2_gone "arn:aws:ec2:$region:$(cut -d: -f5 <<<"$arn"):instance/$fleet_instance" || return 1
    done
    return 0
  fi

  # Spot requests end `closed`, `cancelled` or `failed` (botocore's SpotInstanceState) and stay
  # listed for a while after; `disabled` is a persistent request whose instance is stopped.
  local gone_states="deleted terminated"
  case "$type" in
    instance) operation=describe-instances filter=instance-id query='.Reservations[].Instances[].State.Name' ;;
    volume) operation=describe-volumes filter=volume-id query='.Volumes[].State' ;;
    network-interface) operation=describe-network-interfaces filter=network-interface-id query='.NetworkInterfaces[].Status' ;;
    subnet) operation=describe-subnets filter=subnet-id query='.Subnets[].State' ;;
    vpc) operation=describe-vpcs filter=vpc-id query='.Vpcs[].State' ;;
    natgateway) operation=describe-nat-gateways filter_flag=--filter filter=nat-gateway-id query='.NatGateways[].State' ;;
    vpc-endpoint) operation=describe-vpc-endpoints filter=vpc-endpoint-id query='.VpcEndpoints[].State' ;;
    vpc-flow-log) operation=describe-flow-logs filter_flag=--filter filter=flow-log-id query='.FlowLogs[].FlowLogStatus' ;;
    route-table) operation=describe-route-tables filter=route-table-id query='.RouteTables[] | "present"' ;;
    internet-gateway) operation=describe-internet-gateways filter=internet-gateway-id query='.InternetGateways[] | "present"' ;;
    security-group) operation=describe-security-groups filter=group-id query='.SecurityGroups[] | "present"' ;;
    elastic-ip) operation=describe-addresses filter=allocation-id query='.Addresses[] | "present"' ;;
    spot-instances-request)
      operation=describe-spot-instance-requests filter=spot-instance-request-id query='.SpotInstanceRequests[].State'
      gone_states="closed cancelled failed"
      ;;
    *) return 1 ;;
  esac
  state=$(aws ec2 "$operation" --profile k8sht-sandbox --region "$region" \
    "$filter_flag" "Name=$filter,Values=$id" --output json | jq -r "$query | ascii_downcase") || return 1
  [[ -z "$state" || " $gone_states " == *" $state "* ]]
}

# Prints the ARN of every leftover, one per line, after dropping the expected ones:
#
# - Anything whose `unit` tag is under an account's `_global/` folder: the account bootstrap,
#   which outlives every session.
# - A KMS key in `PendingDeletion`. The per-session keys are scheduled for deletion with a 7-day
#   window at teardown, and the tagging API keeps listing them with their tags all that time
#   (checked live in #62), so only DescribeKey tells them apart (ADR 0013). A key whose state
#   cannot be read stays a leftover: a key gone for good drops out of the tagging API on a retry.
# - An EC2 resource that EC2 itself reports gone or terminal (ec2_gone above).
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
    if [[ "$arn" == arn:aws:ec2:* ]] && ec2_gone "$arn"; then
      continue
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
