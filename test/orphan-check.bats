#!/usr/bin/env bats
# The EC2 response shapes and the singular `--filter` of DescribeNatGateways and DescribeFlowLogs
# follow botocore's EC2 service model (2016-11-15).
#
# The answers replay recordings of 2026-12-24 (test/fixtures/README.md names the calls). Each
# hand-written answer that is left carries `Stub, not recorded:` with its reason.

bats_require_minimum_version 1.5.0

CHECK="$BATS_TEST_DIRNAME/../scripts/orphan-check.sh"
RECORDINGS="$BATS_TEST_DIRNAME/fixtures/aws"
ACCOUNT="fake-account"

setup() {
  export CANNED="$BATS_TEST_TMPDIR/canned"
  mkdir -p "$CANNED/tagging/eu-central-1" "$CANNED/tagging/us-east-1" "$CANNED/logs" "$CANNED/kms" "$CANNED/ec2" "$CANNED/replay"
  export K8SHT_ORPHAN_CHECK_WAIT_SECONDS=0 RECORDINGS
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
      cat "$RECORDINGS/resourcegroupstaggingapi-get-resources-none.json"
    fi
    ;;
  "iam list-roles")
    cat "$CANNED/iam-roles.json" 2>/dev/null || cat "$RECORDINGS/iam-list-roles-session-none.json"
    ;;
  "logs describe-log-groups")
    prefix=$(arg --log-group-name-prefix "$@")
    jq --arg prefix "$prefix" '{logGroups: [.logGroups[] | select(.logGroupName | startswith($prefix))]}' \
      "$CANNED/logs/$region.json" 2>/dev/null || cat "$RECORDINGS/logs-describe-log-groups-none.json"
    ;;
  "kms describe-key")
    key_id=$(arg --key-id "$@")
    if [[ ! -e "$CANNED/replay/${key_id##*/}.json" ]]; then
      cat "$RECORDINGS/kms-describe-key-notfound.txt" >&2
      exit 254
    fi
    cat "$CANNED/replay/${key_id##*/}.json"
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
      cat "$RECORDINGS/ec2-describe-fleets-notfound.txt" >&2
      exit 254
    fi
    # Stub, not recorded: the states a test sets by hand (deleted, maintain, instances gone). No
    # session has held a deleted or a maintain fleet.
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
        def narrow(key; field): if has(key) then .[key] |= map(select(.[field] == $id and listed)) else . end;
        if has("Reservations") then
          .Reservations |= (map(.Instances |= map(select(.InstanceId == $id and listed))) | map(select(.Instances != [])))
        else
          narrow("Volumes"; "VolumeId") | narrow("NetworkInterfaces"; "NetworkInterfaceId")
          | narrow("NatGateways"; "NatGatewayId") | narrow("VpcEndpoints"; "VpcEndpointId")
          | narrow("FlowLogs"; "FlowLogId") | narrow("Subnets"; "SubnetId") | narrow("Vpcs"; "VpcId")
          | narrow("SecurityGroups"; "GroupId") | narrow("RouteTables"; "RouteTableId")
          | narrow("InternetGateways"; "InternetGatewayId") | narrow("Addresses"; "AllocationId")
          | narrow("SpotInstanceRequests"; "SpotInstanceRequestId")
        end' "$CANNED/replay/$id.json"
      exit 0
    fi
    state=""
    [[ -e "$CANNED/ec2/$id" ]] && state=$(<"$CANNED/ec2/$id")
    # What EC2 answered for a resource that was gone, where a session kept it.
    if [[ -z "$state" ]]; then
      case "$2" in
        describe-instances) gone=instances-gone ;;
        describe-volumes) gone=volumes-managed-gone ;;
        describe-network-interfaces) gone=network-interfaces-managed-gone ;;
        describe-nat-gateways | describe-spot-instance-requests) gone="" ;;
        *) gone=${2#describe-}-gone ;;
      esac
      [[ -z "$gone" ]] || { cat "$RECORDINGS/ec2-describe-$gone.json"; exit; }
    fi
    # Stub, not recorded: the states a test sets by hand (deleted endpoint, cancelled, a plain state
    # of a made-up ID), and the empty answer of a NAT gateway or spot request EC2 has purged: a
    # deleted NAT gateway and a closed spot request are still listed, and both are recorded.
    case "$2" in
      describe-instances) template='{Reservations: [{Instances: [{InstanceId: $id, State: {Name: $state}}]}]}' ;;
      describe-nat-gateways) template='{NatGateways: [{NatGatewayId: $id, State: $state}]}' empty='{NatGateways: []}' ;;
      describe-vpc-endpoints) template='{VpcEndpoints: [{VpcEndpointId: $id, State: $state}]}' ;;
      describe-flow-logs) template='{FlowLogs: [{FlowLogId: $id, FlowLogStatus: $state}]}' ;;
      describe-subnets) template='{Subnets: [{SubnetId: $id, State: $state}]}' ;;
      describe-vpcs) template='{Vpcs: [{VpcId: $id, State: $state}]}' ;;
      describe-volumes) template='{Volumes: [{VolumeId: $id, State: $state}]}' ;;
      describe-security-groups) template='{SecurityGroups: [{GroupId: $id}]}' ;;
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

as_instance() {
  jq --arg id "$2" '.Reservations |= .[:1] | .Reservations[0].Instances |= .[:1]
    | .Reservations[0].Instances[0].InstanceId = $id' "$RECORDINGS/$1.json" >"$CANNED/replay/$2.json"
}

# A recording's account is a placeholder, so an answer the check reads ARNs from carries the test's.
replay_listing() {
  local recording=$1 target=$2
  sed "s/<sandbox-account-id>/$ACCOUNT/g" "$RECORDINGS/$recording.json" >"$CANNED/$target"
}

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

# One running session's recordings, so the Describe calls answer for the tagging API's IDs.
@test "every resource of a running session is reported, and neither the account's own nor a key pending deletion" {
  replay_listing resourcegroupstaggingapi-get-resources-project tagging/eu-central-1/project.json
  replay_listing resourcegroupstaggingapi-get-resources-project-global tagging/us-east-1/project.json
  replay_listing resourcegroupstaggingapi-get-resources-eks-cluster-name tagging/eu-central-1/eks:eks-cluster-name.json
  replay_listing resourcegroupstaggingapi-get-resources-aws-eks-cluster-name tagging/eu-central-1/aws:eks:cluster-name.json
  replay_listing iam-list-roles-session iam-roles.json
  replay_listing logs-describe-log-groups-session logs/eu-central-1.json
  as_instance ec2-describe-instances-managed-running i-046e060e1de1dd754
  replay ec2-describe-volumes-managed-in-use vol-0f96a969c9b2bf61a
  replay ec2-describe-network-interfaces-managed-in-use eni-0acffe2693a8f75b4
  replay ec2-describe-fleets-active-instant fleet-0e3dbead-1286-4434-8e98-850847acc53e
  # The fleet's own instance is another one than the recorded running instance.
  local instance
  instance=$(jq -r '.Fleets[0].Instances[0].InstanceIds[0]' "$RECORDINGS/ec2-describe-fleets-active-instant.json")
  as_instance ec2-describe-instances-managed-running "$instance"
  replay ec2-describe-spot-instance-requests-active sir-ktjj79rh
  replay ec2-describe-subnets subnet-035a541e7e7b42d12
  replay ec2-describe-vpcs vpc-0256755792edfacc3
  replay ec2-describe-nat-gateways nat-0fdfee2399c0a85c1
  replay ec2-describe-vpc-endpoints vpce-00277949c818ea2b2
  replay ec2-describe-flow-logs fl-0e05cd45bc81e2e05
  replay ec2-describe-route-tables rtb-0363318cd3db45e53
  replay ec2-describe-internet-gateways igw-0bc3c2d42b504721f
  replay ec2-describe-addresses eipalloc-09b7397fb165aa5b1
  replay ec2-describe-security-groups sg-04a1c05572a24b77d
  replay kms-describe-key-enabled 74e31c3a-0a15-488f-8af6-64ce92dfc5b7
  replay kms-describe-key-pending-deletion 1c1d24db-3222-423b-bf84-d6cf2064e3ce

  run "$CHECK"
  ((status == 1))
  local arn expected
  # The alerts topic is the account bootstrap's (`unit` under `_global/`).
  local bootstrap="sns:eu-central-1:$ACCOUNT:k8sht-alerts" pending=key/1c1d24db-3222-423b-bf84-d6cf2064e3ce
  expected=$(jq -r --arg bootstrap "arn:aws:$bootstrap" --arg pending "$pending" \
    '.ResourceTagMappingList[].ResourceARN | select(. != $bootstrap and (endswith($pending) | not))' \
    "$CANNED"/tagging/eu-central-1/*.json && jq -r '.Roles[].Arn' "$CANNED/iam-roles.json")
  for arn in $expected; do [[ "$output" == *"$arn"* ]] || { echo "missing: $arn" && return 1; }; done
  [[ "$output" != *"$pending"* && "$output" != *"$bootstrap"* && "$output" != *:us-east-1:* ]]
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

@test "a per-session KMS key pending deletion is not a leftover, one that is not pending or cannot be read is" {
  local prefix="arn:aws:kms:eu-central-1:$ACCOUNT:key"
  local pending="$prefix/1c1d24db-3222-423b-bf84-d6cf2064e3ce"
  local enabled="$prefix/74e31c3a-0a15-488f-8af6-64ce92dfc5b7"
  local unreadable="$prefix/00000000-0000-4000-8000-000000000000"
  local arn
  for arn in "$pending" "$enabled" "$unreadable"; do
    tagged eu-central-1 project "$arn" project=k8s-hardening-test unit=sandbox/eu-central-1/cluster
  done
  replay kms-describe-key-pending-deletion "${pending##*/}"
  replay kms-describe-key-enabled "${enabled##*/}"
  run "$CHECK"
  ((status == 1))
  [[ "$output" == *"$enabled"* && "$output" == *"$unreadable"* ]]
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
  replay_listing iam-list-roles-session iam-roles.json
  run "$CHECK"
  ((status == 1))
  [[ "$output" == *"arn:aws:iam::$ACCOUNT:role/k8sht-session/k8sht-vpc-flow-logs"* ]]
}

@test "log groups under the per-session prefixes are reported once, other log groups are not" {
  replay_listing logs-describe-log-groups-session logs/eu-central-1.json
  # Stub, not recorded: the two groups under other prefixes; the session asked by prefix, so its
  # answers hold none.
  log_group eu-central-1 /aws/lambda/unrelated
  log_group eu-central-1 /aws/eks/karpenter-blueprints/cluster
  local cluster_group
  cluster_group=$(jq -r '.logGroups[0].logGroupArn' "$RECORDINGS/logs-describe-log-groups-eks.json" |
    sed "s/<sandbox-account-id>/$ACCOUNT/")
  jq --slurpfile eks <(sed "s/<sandbox-account-id>/$ACCOUNT/g" "$RECORDINGS/logs-describe-log-groups-eks.json") \
    '.logGroups += $eks[0].logGroups' "$CANNED/logs/eu-central-1.json" >"$CANNED/logs/eu-central-1.new"
  mv "$CANNED/logs/eu-central-1.new" "$CANNED/logs/eu-central-1.json"
  local flow_group="arn:aws:logs:eu-central-1:$ACCOUNT:log-group:/k8sht-session/vpc-flow-logs"
  tagged eu-central-1 project "$flow_group" project=k8s-hardening-test unit=sandbox/eu-central-1/network
  run "$CHECK"
  ((status == 1))
  [[ "$(grep -c -F "$flow_group" <<<"$output")" -eq 1 ]]
  [[ "$output" == *"$cluster_group"* ]]
  [[ "$output" != *"/aws/lambda/unrelated"* ]]
  [[ "$output" != *"/aws/eks/karpenter-blueprints/"* ]]
}

@test "a resource the tagging API lists only briefly after its deletion is not reported" {
  tagged eu-central-1 project "arn:aws:ec2:eu-central-1:$ACCOUNT:natgateway/nat-0a1b2c3d" \
    project=k8s-hardening-test unit=sandbox/eu-central-1/network
  STUB_TAGGING_LAG=1 run "$CHECK"
  ((status == 0))
}

# Stub, not recorded: the tagging lists `tagged` builds from here on (none was kept after a stop) and
# the states under `ec2/` that no session has held (maintain, cancelled, deleted fleet or endpoint).
@test "EC2 resources the tagging API still lists but EC2 reports gone or deleted are not reported" {
  local gone_subnet="arn:aws:ec2:eu-central-1:$ACCOUNT:subnet/subnet-0000000000000000a"
  local gone_vpc="arn:aws:ec2:eu-central-1:$ACCOUNT:vpc/vpc-0000000000000000a"
  local gone_group="arn:aws:ec2:eu-central-1:$ACCOUNT:security-group/sg-0000000000000000a"
  local gone_table="arn:aws:ec2:eu-central-1:$ACCOUNT:route-table/rtb-0000000000000000a"
  local gone_gateway="arn:aws:ec2:eu-central-1:$ACCOUNT:internet-gateway/igw-0000000000000000a"
  local gone_address="arn:aws:ec2:eu-central-1:$ACCOUNT:elastic-ip/eipalloc-0000000000000000a"
  local gone_endpoint="arn:aws:ec2:eu-central-1:$ACCOUNT:vpc-endpoint/vpce-0000000000000000c"
  local nat_id terminated_id
  nat_id=$(jq -r '.NatGateways[0].NatGatewayId' "$RECORDINGS/ec2-describe-nat-gateways-deleted.json")
  terminated_id=$(jq -r '.Reservations[0].Instances[0].InstanceId' "$RECORDINGS/ec2-describe-instances-managed-terminated.json")
  local deleted_nat="arn:aws:ec2:eu-central-1:$ACCOUNT:natgateway/$nat_id"
  local deleted_endpoint="arn:aws:ec2:eu-central-1:$ACCOUNT:vpc-endpoint/vpce-0000000000000000a"
  local gone_flow_log="arn:aws:ec2:eu-central-1:$ACCOUNT:vpc-flow-log/fl-0000000000000000a"
  local terminated="arn:aws:ec2:eu-central-1:$ACCOUNT:instance/$terminated_id"
  local live_subnet="arn:aws:ec2:eu-central-1:$ACCOUNT:subnet/subnet-0000000000000000b"
  local live_nat="arn:aws:ec2:eu-central-1:$ACCOUNT:natgateway/nat-0000000000000000b"
  local live_flow_log="arn:aws:ec2:eu-central-1:$ACCOUNT:vpc-flow-log/fl-0000000000000000b"
  local arn
  for arn in "$gone_subnet" "$deleted_nat" "$deleted_endpoint" "$gone_flow_log" "$terminated" \
    "$gone_vpc" "$gone_group" "$gone_table" "$gone_gateway" "$gone_address" "$gone_endpoint" \
    "$live_subnet" "$live_nat" "$live_flow_log"; do
    tagged eu-central-1 project "$arn" project=k8s-hardening-test unit=sandbox/eu-central-1/network
  done
  replay ec2-describe-nat-gateways-deleted "$nat_id"
  replay ec2-describe-instances-managed-terminated "$terminated_id"
  # DescribeVpcEndpoints answers in lower case, though botocore's enum is capitalised.
  echo deleted >"$CANNED/ec2/vpce-0000000000000000a"
  echo available >"$CANNED/ec2/subnet-0000000000000000b"
  echo available >"$CANNED/ec2/nat-0000000000000000b"
  echo ACTIVE >"$CANNED/ec2/fl-0000000000000000b"
  run "$CHECK"
  ((status == 1))
  [[ "$output" == *"$live_subnet"* && "$output" == *"$live_nat"* && "$output" == *"$live_flow_log"* ]]
  [[ "$output" != *"$gone_subnet"* && "$output" != *"$deleted_nat"* && "$output" != *"$deleted_endpoint"* ]]
  [[ "$output" != *"$gone_flow_log"* && "$output" != *"$terminated"* ]]
  for arn in "$gone_vpc" "$gone_group" "$gone_table" "$gone_gateway" "$gone_address" "$gone_endpoint"; do
    [[ "$output" != *"$arn"* ]] || return 1
  done
}

@test "spot requests Auto Mode made are leftovers only while open or active" {
  local closed_id
  closed_id=$(jq -r '.SpotInstanceRequests[0].SpotInstanceRequestId' "$RECORDINGS/ec2-describe-spot-instance-requests-closed.json")
  local closed="arn:aws:ec2:eu-central-1:$ACCOUNT:spot-instances-request/$closed_id"
  local cancelled="arn:aws:ec2:eu-central-1:$ACCOUNT:spot-instances-request/sir-0000000b"
  local purged="arn:aws:ec2:eu-central-1:$ACCOUNT:spot-instances-request/sir-0000000c"
  local active="arn:aws:ec2:eu-central-1:$ACCOUNT:spot-instances-request/sir-0000000d"
  local arn
  for arn in "$closed" "$cancelled" "$purged" "$active"; do
    tagged eu-central-1 eks:eks-cluster-name "$arn" eks:eks-cluster-name=k8sht
  done
  replay ec2-describe-spot-instance-requests-closed "$closed_id"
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
  # Stub, not recorded: an expired sign-in's error, which no run has kept.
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
  as_instance ec2-describe-instances-managed-running "$instance"
  run "$CHECK"
  ((status == 1))
  [[ "$output" == *"$arn"* ]]

  as_instance ec2-describe-instances-managed-terminated "$instance"
  run "$CHECK"
  ((status == 0))
}
