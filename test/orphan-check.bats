#!/usr/bin/env bats
# The EC2 response shapes and the singular `--filter` of DescribeNatGateways and DescribeFlowLogs
# follow botocore's EC2 service model (2016-11-15).
#
# The Auto Mode tests replay recordings of 2026-12-24 (test/fixtures/README.md names the calls).
# Stub, not recorded: every other answer below is hand-written from the docs and botocore.
# Increment 2's live runs returned real ones, but only trimmed fragments were committed, no raw
# response. Replace them, under #76, with recordings in test/fixtures/aws/: the tagging API
# (one GetResources per key filter), ec2 describe-instances, -nat-gateways, -vpc-endpoints,
# -flow-logs, -subnets, -vpcs, -volumes, -security-groups, -spot-instance-requests and
# -fleets (with a deleted-state fleet and the not-found error), iam list-roles, logs
# describe-log-groups and kms describe-key (with the not-found error).

bats_require_minimum_version 1.5.0

CHECK="$BATS_TEST_DIRNAME/../scripts/orphan-check.sh"
RECORDINGS="$BATS_TEST_DIRNAME/fixtures/aws"
ACCOUNT="fake-account"

setup() {
  export CANNED="$BATS_TEST_TMPDIR/canned"
  mkdir -p "$CANNED/tagging/eu-central-1" "$CANNED/tagging/us-east-1" "$CANNED/logs" "$CANNED/kms" "$CANNED/ec2" "$CANNED/replay"
  export K8SHT_ORPHAN_CHECK_WAIT_SECONDS=0
  unset STUB_TAGGING_LAG

  mkdir -p "$BATS_TEST_TMPDIR/bin"
  cat >"$BATS_TEST_TMPDIR/bin/aws" <<'STUB'
#!/usr/bin/env bash
arg() {
  local flag=$1
  shift
  while (($#)); do
    [[ "$1" == "$flag" ]] && { printf '%s' "$2"; return; }
    shift
  done
}
region=$(arg --region "$@")
managed=""
if [[ " $* " == *" --include-managed-resources "* ]]; then
  case "$2" in
    describe-instances | describe-volumes | describe-network-interfaces) managed=1 ;;
    *)
      echo "aws: error: Unknown options: --include-managed-resources" >&2
      exit 252
      ;;
  esac
fi
case "$1 $2" in
  "resourcegroupstaggingapi get-resources")
    filter=$(arg --tag-filters "$@")
    key=${filter#Key=}
    key=${key%%,*}
    file="$CANNED/tagging/$region/$key.json"
    if [[ -e "$file" ]]; then
      if [[ "$filter" == *,Values=* ]]; then
        jq --arg key "$key" --arg values "${filter#*,Values=}" \
          '.ResourceTagMappingList |= map(select(any(.Tags[]; .Key == $key and (.Value | IN($values | split(",")[])))))' \
          "$file"
      else
        cat "$file"
      fi
      if [[ -n "${STUB_TAGGING_LAG:-}" ]]; then rm "$file"; fi
    else
      echo '{"ResourceTagMappingList":[]}'
    fi
    ;;
  "iam list-roles")
    cat "$CANNED/iam-roles.json" 2>/dev/null || echo '{"Roles":[]}'
    ;;
  "logs describe-log-groups")
    prefix=$(arg --log-group-name-prefix "$@")
    jq --arg prefix "$prefix" '{logGroups: [.logGroups[] | select(.logGroupName | startswith($prefix))]}' \
      "$CANNED/logs/$region.json" 2>/dev/null || echo '{"logGroups":[]}'
    ;;
  "kms describe-key")
    key_id=$(arg --key-id "$@")
    state_file="$CANNED/kms/${key_id##*/}"
    if [[ ! -e "$state_file" ]]; then
      echo "An error occurred (NotFoundException) when calling the DescribeKey operation" >&2
      exit 254
    fi
    jq -n --arg arn "$key_id" --arg state "$(<"$state_file")" '{KeyMetadata: {Arn: $arn, KeyState: $state}}'
    ;;
  "ec2 describe-fleets")
    # DescribeFleets has no ID filter: it takes the ID in --fleet-ids, and answers an ID it does
    # not know with an error (checked live on 2026-12-06).
    id=$(arg --fleet-ids "$@")
    if [[ -e "$CANNED/replay/$id.json" ]]; then
      cat "$CANNED/replay/$id.json"
      exit 0
    fi
    if [[ ! -e "$CANNED/ec2/$id" ]]; then
      echo "An error occurred (InvalidFleetId.NotFound) when calling the DescribeFleets operation" >&2
      exit 254
    fi
    instances=$(cat "$CANNED/ec2/$id.instances" 2>/dev/null || true)
    type=$(cat "$CANNED/ec2/$id.type" 2>/dev/null || echo instant)
    jq -n --arg id "$id" --arg state "$(<"$CANNED/ec2/$id")" --arg type "$type" --arg instances "$instances" \
      '{Fleets: [{FleetId: $id, FleetState: $state, Type: $type,
        Instances: [{InstanceIds: ($instances | split(" ") | map(select(. != "")))}]}]}'
    ;;
  "ec2 describe-"*)
    case "$2" in
      describe-nat-gateways | describe-flow-logs) filter=$(arg --filter "$@") ;;
      *) filter=$(arg --filters "$@") ;;
    esac
    if [[ -z "$filter" ]]; then
      echo "aws stub: $2 called without its ID filter: $*" >&2
      exit 252
    fi
    id=${filter##*Values=}
    # A recording is narrowed as EC2 would: to the ID asked for, without hidden resources unless
    # the call passes the flag (seen live on 2026-12-24, #192).
    if [[ -e "$CANNED/replay/$id.json" ]]; then
      jq --arg id "$id" --arg managed "$managed" '
        def listed: $managed != "" or .Operator.HiddenByDefault != true;
        if has("Reservations") then
          .Reservations |= (map(.Instances |= map(select(.InstanceId == $id and listed))) | map(select(.Instances != [])))
        elif has("Volumes") then .Volumes |= map(select(.VolumeId == $id and listed))
        else .NetworkInterfaces |= map(select(.NetworkInterfaceId == $id and listed))
        end' "$CANNED/replay/$id.json"
      exit 0
    fi
    state=""
    [[ -e "$CANNED/ec2/$id" ]] && state=$(<"$CANNED/ec2/$id")
    case "$2" in
      describe-instances) template='{Reservations: [{Instances: [{InstanceId: $id, State: {Name: $state}}]}]}' empty='{Reservations: []}' ;;
      describe-nat-gateways) template='{NatGateways: [{NatGatewayId: $id, State: $state}]}' empty='{NatGateways: []}' ;;
      describe-vpc-endpoints) template='{VpcEndpoints: [{VpcEndpointId: $id, State: $state}]}' empty='{VpcEndpoints: []}' ;;
      describe-flow-logs) template='{FlowLogs: [{FlowLogId: $id, FlowLogStatus: $state}]}' empty='{FlowLogs: []}' ;;
      describe-subnets) template='{Subnets: [{SubnetId: $id, State: $state}]}' empty='{Subnets: []}' ;;
      describe-vpcs) template='{Vpcs: [{VpcId: $id, State: $state}]}' empty='{Vpcs: []}' ;;
      describe-volumes) template='{Volumes: [{VolumeId: $id, State: $state}]}' empty='{Volumes: []}' ;;
      describe-security-groups) template='{SecurityGroups: [{GroupId: $id}]}' empty='{SecurityGroups: []}' ;;
      describe-spot-instance-requests) template='{SpotInstanceRequests: [{SpotInstanceRequestId: $id, State: $state}]}' empty='{SpotInstanceRequests: []}' ;;
      *) echo "aws stub: unexpected call: $*" >&2 && exit 1 ;;
    esac
    if [[ -n "$state" ]]; then jq -n --arg id "$id" --arg state "$state" "$template"; else jq -n "$empty"; fi
    ;;
  *)
    echo "aws stub: unexpected call: $*" >&2
    exit 1
    ;;
esac
STUB
  chmod +x "$BATS_TEST_TMPDIR/bin/aws"
  PATH="$BATS_TEST_TMPDIR/bin:$PATH"
}

tagged() {
  local region=$1 filter=$2 arn=$3
  shift 3
  local file="$CANNED/tagging/$region/$filter.json" tags='[]' pair
  for pair in "$@"; do
    tags=$(jq -c --arg k "${pair%%=*}" --arg v "${pair#*=}" '. + [{Key: $k, Value: $v}]' <<<"$tags")
  done
  [[ -e "$file" ]] || echo '{"ResourceTagMappingList":[]}' >"$file"
  jq --arg arn "$arn" --argjson tags "$tags" '.ResourceTagMappingList += [{ResourceARN: $arn, Tags: $tags}]' \
    "$file" >"$file.new"
  mv "$file.new" "$file"
}

replay() {
  local recording=$1 id=$2
  cp "$RECORDINGS/$recording.json" "$CANNED/replay/$id.json"
}

# A recording's account is a placeholder, so the ARN the check reads carries the test's own.
auto_mode_arn() {
  local type=$1 id=$2
  local arn="arn:aws:ec2:eu-central-1:$ACCOUNT:$type/$id"
  tagged eu-central-1 eks:eks-cluster-name "$arn" eks:eks-cluster-name=k8sht
  echo "$arn"
}

log_group() {
  local file="$CANNED/logs/$1.json"
  local arn="arn:aws:logs:$1:$ACCOUNT:log-group:$2"
  [[ -e "$file" ]] || echo '{"logGroups":[]}' >"$file"
  jq --arg name "$2" --arg arn "$arn" '.logGroups += [{logGroupName: $name, arn: ($arn + ":*"), logGroupArn: $arn}]' \
    "$file" >"$file.new"
  mv "$file.new" "$file"
}

@test "an empty account passes" {
  run "$CHECK"
  ((status == 0))
}

@test "a project-tagged per-session resource in either Region is reported by ARN" {
  tagged eu-central-1 project "arn:aws:ec2:eu-central-1:$ACCOUNT:vpc/vpc-0a1b2c3d" \
    project=k8s-hardening-test unit=sandbox/eu-central-1/network
  tagged us-east-1 project "arn:aws:sns:us-east-1:$ACCOUNT:k8sht-stray" \
    project=k8s-hardening-test unit=sandbox/eu-central-1/cluster
  echo available >"$CANNED/ec2/vpc-0a1b2c3d"
  run "$CHECK"
  ((status == 1))
  [[ "$output" == *"arn:aws:ec2:eu-central-1:$ACCOUNT:vpc/vpc-0a1b2c3d"* ]]
  [[ "$output" == *"arn:aws:sns:us-east-1:$ACCOUNT:k8sht-stray"* ]]
}

@test "the account bootstrap under any account's _global/ is not a leftover" {
  tagged us-east-1 project "arn:aws:sns:us-east-1:$ACCOUNT:k8sht-alerts" \
    project=k8s-hardening-test unit=sandbox/_global/alerts
  tagged eu-central-1 project "arn:aws:iam::$ACCOUNT:policy/example" \
    project=k8s-hardening-test unit=shared-services/_global/identity
  run "$CHECK"
  ((status == 0))
  [[ "$output" != *"arn:aws"* ]]
}

@test "a per-session KMS key pending deletion is not a leftover, one that is not pending is" {
  local pending="arn:aws:kms:eu-central-1:$ACCOUNT:key/11111111-aaaa-4bbb-8ccc-000000000001"
  local enabled="arn:aws:kms:eu-central-1:$ACCOUNT:key/11111111-aaaa-4bbb-8ccc-000000000002"
  tagged eu-central-1 project "$pending" project=k8s-hardening-test unit=sandbox/eu-central-1/cluster
  tagged eu-central-1 project "$enabled" project=k8s-hardening-test unit=sandbox/eu-central-1/cluster
  echo PendingDeletion >"$CANNED/kms/${pending##*/}"
  echo Enabled >"$CANNED/kms/${enabled##*/}"
  run "$CHECK"
  ((status == 1))
  [[ "$output" == *"$enabled"* ]]
  [[ "$output" != *"$pending"* ]]
}

@test "resources that carry only the cluster-name tags EKS and Auto Mode set are reported" {
  local volume="arn:aws:ec2:eu-central-1:$ACCOUNT:volume/vol-0a1b2c3d"
  local security_group="arn:aws:ec2:eu-central-1:$ACCOUNT:security-group/sg-0a1b2c3d"
  tagged eu-central-1 eks:eks-cluster-name "$volume" eks:eks-cluster-name=k8sht
  tagged eu-central-1 aws:eks:cluster-name "$security_group" aws:eks:cluster-name=k8sht
  echo in-use >"$CANNED/ec2/vol-0a1b2c3d"
  echo present >"$CANNED/ec2/sg-0a1b2c3d"
  local other_volume="arn:aws:ec2:eu-central-1:$ACCOUNT:volume/vol-0e0e0e0e"
  tagged eu-central-1 eks:eks-cluster-name "$other_volume" eks:eks-cluster-name=karpenter-blueprints
  echo in-use >"$CANNED/ec2/vol-0e0e0e0e"
  run "$CHECK"
  ((status == 1))
  [[ "$output" != *"$other_volume"* ]]
  [[ "$output" == *"$volume"* ]]
  [[ "$output" == *"$security_group"* ]]
}

@test "an IAM role on the per-session path is reported, though the tagging API does not list it" {
  local role="arn:aws:iam::$ACCOUNT:role/k8sht-session/k8sht-vpc-flow-logs"
  jq -n --arg arn "$role" '{Roles: [{Path: "/k8sht-session/", RoleName: "k8sht-vpc-flow-logs", Arn: $arn}]}' \
    >"$CANNED/iam-roles.json"
  run "$CHECK"
  ((status == 1))
  [[ "$output" == *"$role"* ]]
}

@test "log groups under the per-session prefixes are reported once, other log groups are not" {
  log_group eu-central-1 /k8sht-session/vpc-flow-logs
  log_group eu-central-1 /aws/eks/k8sht/cluster
  log_group eu-central-1 /aws/lambda/unrelated
  log_group eu-central-1 /aws/eks/karpenter-blueprints/cluster
  tagged eu-central-1 project "arn:aws:logs:eu-central-1:$ACCOUNT:log-group:/k8sht-session/vpc-flow-logs" \
    project=k8s-hardening-test unit=sandbox/eu-central-1/network
  run "$CHECK"
  ((status == 1))
  [[ "$(grep -c -F "arn:aws:logs:eu-central-1:$ACCOUNT:log-group:/k8sht-session/vpc-flow-logs" <<<"$output")" -eq 1 ]]
  [[ "$output" == *"arn:aws:logs:eu-central-1:$ACCOUNT:log-group:/aws/eks/k8sht/cluster"* ]]
  [[ "$output" != *"/aws/lambda/unrelated"* ]]
  [[ "$output" != *"/aws/eks/karpenter-blueprints/"* ]]
}

@test "a resource the tagging API lists only briefly after its deletion is not reported" {
  tagged eu-central-1 project "arn:aws:ec2:eu-central-1:$ACCOUNT:natgateway/nat-0a1b2c3d" \
    project=k8s-hardening-test unit=sandbox/eu-central-1/network
  STUB_TAGGING_LAG=1 run "$CHECK"
  ((status == 0))
}

@test "EC2 resources the tagging API still lists but EC2 reports gone or deleted are not reported" {
  local gone_subnet="arn:aws:ec2:eu-central-1:$ACCOUNT:subnet/subnet-0000000000000000a"
  local deleted_nat="arn:aws:ec2:eu-central-1:$ACCOUNT:natgateway/nat-0000000000000000a"
  local deleted_endpoint="arn:aws:ec2:eu-central-1:$ACCOUNT:vpc-endpoint/vpce-0000000000000000a"
  local gone_flow_log="arn:aws:ec2:eu-central-1:$ACCOUNT:vpc-flow-log/fl-0000000000000000a"
  local terminated="arn:aws:ec2:eu-central-1:$ACCOUNT:instance/i-0000000000000000a"
  local live_subnet="arn:aws:ec2:eu-central-1:$ACCOUNT:subnet/subnet-0000000000000000b"
  local live_nat="arn:aws:ec2:eu-central-1:$ACCOUNT:natgateway/nat-0000000000000000b"
  local live_flow_log="arn:aws:ec2:eu-central-1:$ACCOUNT:vpc-flow-log/fl-0000000000000000b"
  local arn
  for arn in "$gone_subnet" "$deleted_nat" "$deleted_endpoint" "$gone_flow_log" "$terminated" \
    "$live_subnet" "$live_nat" "$live_flow_log"; do
    tagged eu-central-1 project "$arn" project=k8s-hardening-test unit=sandbox/eu-central-1/network
  done
  echo deleted >"$CANNED/ec2/nat-0000000000000000a"
  # DescribeVpcEndpoints answers in lower case, though botocore's enum is capitalised.
  echo deleted >"$CANNED/ec2/vpce-0000000000000000a"
  echo terminated >"$CANNED/ec2/i-0000000000000000a"
  echo available >"$CANNED/ec2/subnet-0000000000000000b"
  echo available >"$CANNED/ec2/nat-0000000000000000b"
  echo ACTIVE >"$CANNED/ec2/fl-0000000000000000b"
  run "$CHECK"
  ((status == 1))
  [[ "$output" == *"$live_subnet"* && "$output" == *"$live_nat"* && "$output" == *"$live_flow_log"* ]]
  [[ "$output" != *"$gone_subnet"* && "$output" != *"$deleted_nat"* && "$output" != *"$deleted_endpoint"* ]]
  [[ "$output" != *"$gone_flow_log"* && "$output" != *"$terminated"* ]]
}

@test "spot requests Auto Mode made are leftovers only while open or active" {
  local closed="arn:aws:ec2:eu-central-1:$ACCOUNT:spot-instances-request/sir-0000000a"
  local cancelled="arn:aws:ec2:eu-central-1:$ACCOUNT:spot-instances-request/sir-0000000b"
  local purged="arn:aws:ec2:eu-central-1:$ACCOUNT:spot-instances-request/sir-0000000c"
  local active="arn:aws:ec2:eu-central-1:$ACCOUNT:spot-instances-request/sir-0000000d"
  local arn
  for arn in "$closed" "$cancelled" "$purged" "$active"; do
    tagged eu-central-1 eks:eks-cluster-name "$arn" eks:eks-cluster-name=k8sht
  done
  echo closed >"$CANNED/ec2/sir-0000000a"
  echo cancelled >"$CANNED/ec2/sir-0000000b"
  echo active >"$CANNED/ec2/sir-0000000d"
  run "$CHECK"
  ((status == 1))
  [[ "$output" == *"$active"* ]]
  [[ "$output" != *"$closed"* && "$output" != *"$cancelled"* && "$output" != *"$purged"* ]]
}

# Seen live on 2026-12-06: after a full stop.sh, the tagging API listed fourteen instant fleets
# that EC2 still reported `active`, each with one instance EC2 no longer listed.
@test "an instant fleet is a leftover only while one of its instances is" {
  local spent="arn:aws:ec2:eu-central-1:$ACCOUNT:fleet/fleet-0000000a"
  local running="arn:aws:ec2:eu-central-1:$ACCOUNT:fleet/fleet-0000000b"
  local unknown="arn:aws:ec2:eu-central-1:$ACCOUNT:fleet/fleet-0000000c"
  local deleted="arn:aws:ec2:eu-central-1:$ACCOUNT:fleet/fleet-0000000d"
  local maintained="arn:aws:ec2:eu-central-1:$ACCOUNT:fleet/fleet-0000000e"
  local arn
  for arn in "$spent" "$running" "$unknown" "$deleted" "$maintained"; do
    tagged eu-central-1 eks:eks-cluster-name "$arn" eks:eks-cluster-name=k8sht
  done
  echo active >"$CANNED/ec2/fleet-0000000a"
  echo "i-000000000000000a1 i-000000000000000a2" >"$CANNED/ec2/fleet-0000000a.instances"
  echo terminated >"$CANNED/ec2/i-000000000000000a2"
  echo active >"$CANNED/ec2/fleet-0000000b"
  echo "i-000000000000000b1 i-000000000000000b2" >"$CANNED/ec2/fleet-0000000b.instances"
  echo running >"$CANNED/ec2/i-000000000000000b2"
  echo deleted >"$CANNED/ec2/fleet-0000000d"
  echo active >"$CANNED/ec2/fleet-0000000e"
  echo maintain >"$CANNED/ec2/fleet-0000000e.type"
  run "$CHECK"
  ((status == 1))
  [[ "$output" == *"$running"* && "$output" == *"$maintained"* ]]
  [[ "$output" != *"$spent"* && "$output" != *"$unknown"* && "$output" != *"$deleted"* ]]
}

@test "an EC2 resource of a type the check cannot describe stays a leftover" {
  local template="arn:aws:ec2:eu-central-1:$ACCOUNT:launch-template/lt-0000000000000000a"
  tagged eu-central-1 eks:eks-cluster-name "$template" eks:eks-cluster-name=k8sht
  run "$CHECK"
  ((status == 1))
  [[ "$output" == *"$template"* ]]
}

@test "a check whose AWS calls fail does not pass, and says it could not check" {
  printf '#!/usr/bin/env bash\necho "Unable to locate credentials." >&2\nexit 253\n' >"$BATS_TEST_TMPDIR/bin/aws"
  run "$CHECK"
  ((status != 0))
  [[ "$output" == *"Unable to locate credentials."* ]]
  [[ "$output" == *"could not"* ]]
}

@test "a left-behind Argo CD capability and its role are both reported" {
  local capability="arn:aws:eks:eu-central-1:$ACCOUNT:capability/k8sht/argocd/argocd/0a1b2c3d"
  local role="arn:aws:iam::$ACCOUNT:role/k8sht-session/k8sht-argocd-capability"
  tagged eu-central-1 project "$capability" project=k8s-hardening-test unit=sandbox/eu-central-1/argocd
  jq -n --arg arn "$role" '{Roles: [{Path: "/k8sht-session/", RoleName: "k8sht-argocd-capability", Arn: $arn}]}' \
    >"$CANNED/iam-roles.json"
  run "$CHECK"
  ((status == 1))
  [[ "$output" == *"$capability"* ]]
  [[ "$output" == *"$role"* ]]
}

@test "Auto Mode's instances, volumes and network interfaces are leftovers while they run, not once a stop removed them" {
  local running="$RECORDINGS/ec2-describe-instances-managed-running.json"
  local instance volume eni
  instance=$(jq -r '.Reservations[0].Instances[0].InstanceId' "$running")
  volume=$(jq -r '.Volumes[0].VolumeId' "$RECORDINGS/ec2-describe-volumes-managed-in-use.json")
  eni=$(jq -r '.NetworkInterfaces[0].NetworkInterfaceId' "$RECORDINGS/ec2-describe-network-interfaces-managed-in-use.json")
  replay ec2-describe-instances-managed-running "$instance"
  replay ec2-describe-volumes-managed-in-use "$volume"
  replay ec2-describe-network-interfaces-managed-in-use "$eni"
  # The running node's recording lends its volume and interface IDs to two that are gone.
  local terminated gone_volume gone_eni
  terminated=$(jq -r --arg running "$instance" \
    'first(.Reservations[].Instances[].InstanceId | select(. != $running))' \
    "$RECORDINGS/ec2-describe-instances-managed-terminated.json")
  gone_volume=$(jq -r '.Reservations[0].Instances[0].BlockDeviceMappings[0].Ebs.VolumeId' "$running")
  gone_eni=$(jq -r '.Reservations[0].Instances[0].NetworkInterfaces[0].NetworkInterfaceId' "$running")
  replay ec2-describe-instances-managed-terminated "$terminated"
  replay ec2-describe-volumes-managed-gone "$gone_volume"
  replay ec2-describe-network-interfaces-managed-gone "$gone_eni"

  local live_arns gone_arns arn
  live_arns=("$(auto_mode_arn instance "$instance")" "$(auto_mode_arn volume "$volume")"
    "$(auto_mode_arn network-interface "$eni")")
  gone_arns=("$(auto_mode_arn instance "$terminated")" "$(auto_mode_arn volume "$gone_volume")"
    "$(auto_mode_arn network-interface "$gone_eni")")
  run "$CHECK"
  ((status == 1))
  for arn in "${live_arns[@]}"; do [[ "$output" == *"$arn"* ]] || return 1; done
  for arn in "${gone_arns[@]}"; do [[ "$output" != *"$arn"* ]] || return 1; done
}

@test "Auto Mode's instant fleet is a leftover while its managed instance runs, not once it is terminated" {
  local fleet instance arn
  fleet=$(jq -r '.Fleets[0].FleetId' "$RECORDINGS/ec2-describe-fleets-active-instant.json")
  instance=$(jq -r '.Fleets[0].Instances[0].InstanceIds[0]' "$RECORDINGS/ec2-describe-fleets-active-instant.json")
  replay ec2-describe-fleets-active-instant "$fleet"
  arn=$(auto_mode_arn fleet "$fleet")
  # The recorded instances are other fleets', so one of each state is given this fleet's ID.
  jq --arg id "$instance" '.Reservations[0].Instances[0].InstanceId = $id' \
    "$RECORDINGS/ec2-describe-instances-managed-running.json" >"$CANNED/replay/$instance.json"
  run "$CHECK"
  ((status == 1))
  [[ "$output" == *"$arn"* ]]

  jq --arg id "$instance" '.Reservations |= .[:1] | .Reservations[0].Instances |= .[:1]
    | .Reservations[0].Instances[0].InstanceId = $id' \
    "$RECORDINGS/ec2-describe-instances-managed-terminated.json" >"$CANNED/replay/$instance.json"
  run "$CHECK"
  ((status == 0))
}
