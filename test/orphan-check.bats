#!/usr/bin/env bats
# scripts/orphan-check.sh, run as stop.sh and the owner run it. `aws` is a stub on PATH that serves
# canned API responses from the test's directory, so no AWS account is read.
#
# The canned layout, one file per API answer, in the shapes the AWS docs give:
#   tagging/<region>/<tag key>.json  GetResources for that one key filter (ResourceTagMappingList)
#   iam-roles.json                   ListRoles (Roles[].Arn), already filtered by path, as IAM does
#   logs/<region>.json               every log group of the Region; the stub applies the name prefix
#   kms/<key id>                     the KeyState DescribeKey reports for the key
# A missing file is an empty answer, so an empty directory is an empty account. A missing KMS file
# is a key DescribeKey cannot find.
#
# With STUB_TAGGING_LAG set, each tagging file is served once and then gone, as a resource the
# tagging API still lists for a while after its deletion.

bats_require_minimum_version 1.5.0

CHECK="$BATS_TEST_DIRNAME/../scripts/orphan-check.sh"
ACCOUNT="fake-account"

setup() {
  export CANNED="$BATS_TEST_TMPDIR/canned"
  mkdir -p "$CANNED/tagging/eu-central-1" "$CANNED/tagging/us-east-1" "$CANNED/logs" "$CANNED/kms"
  # Retries happen at once in tests.
  export K8SHT_ORPHAN_CHECK_WAIT_SECONDS=0
  unset STUB_TAGGING_LAG

  mkdir -p "$BATS_TEST_TMPDIR/bin"
  cat >"$BATS_TEST_TMPDIR/bin/aws" <<'STUB'
#!/usr/bin/env bash
# Picks the value after a flag from the arguments.
arg() {
  local flag=$1
  shift
  while (($#)); do
    [[ "$1" == "$flag" ]] && { printf '%s' "$2"; return; }
    shift
  done
}
region=$(arg --region "$@")
case "$1 $2" in
  "resourcegroupstaggingapi get-resources")
    filter=$(arg --tag-filters "$@")
    key=${filter#Key=}
    key=${key%%,*}
    file="$CANNED/tagging/$region/$key.json"
    if [[ -e "$file" ]]; then
      cat "$file"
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
  *)
    echo "aws stub: unexpected call: $*" >&2
    exit 1
    ;;
esac
STUB
  chmod +x "$BATS_TEST_TMPDIR/bin/aws"
  PATH="$BATS_TEST_TMPDIR/bin:$PATH"
}

# Usage: tagged <region> <filter key> <ARN> [<tag key>=<value>]...
# Adds a resource to the canned GetResources answer for that Region and key filter.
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

# Usage: log_group <region> <name>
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
  run "$CHECK"
  ((status == 1))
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
  # Tagged as well: listed by both searches, reported once.
  tagged eu-central-1 project "arn:aws:logs:eu-central-1:$ACCOUNT:log-group:/k8sht-session/vpc-flow-logs" \
    project=k8s-hardening-test unit=sandbox/eu-central-1/network
  run "$CHECK"
  ((status == 1))
  [[ "$(grep -c -F "arn:aws:logs:eu-central-1:$ACCOUNT:log-group:/k8sht-session/vpc-flow-logs" <<<"$output")" -eq 1 ]]
  [[ "$output" == *"arn:aws:logs:eu-central-1:$ACCOUNT:log-group:/aws/eks/k8sht/cluster"* ]]
  [[ "$output" != *"/aws/lambda/unrelated"* ]]
}

@test "a resource the tagging API lists only briefly after its deletion is not reported" {
  tagged eu-central-1 project "arn:aws:ec2:eu-central-1:$ACCOUNT:natgateway/nat-0a1b2c3d" \
    project=k8s-hardening-test unit=sandbox/eu-central-1/network
  STUB_TAGGING_LAG=1 run "$CHECK"
  ((status == 0))
}

@test "a check whose AWS calls fail does not pass, and says it could not check" {
  printf '#!/usr/bin/env bash\necho "Unable to locate credentials." >&2\nexit 253\n' >"$BATS_TEST_TMPDIR/bin/aws"
  run "$CHECK"
  ((status != 0))
  [[ "$output" == *"Unable to locate credentials."* ]]
  [[ "$output" == *"could not"* ]]
}
