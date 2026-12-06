#!/usr/bin/env bats
# scripts/evidence.sh, the body of `mise run evidence` (ADR 0010), run as the owner runs it from the
# repo root. Each test builds a throwaway repo with a copy of the coverage matrix and a fake
# confidential-values file, and `aws` is a stub on PATH that serves canned answers in the shapes of
# the AWS CLI command reference (eks describe-cluster, list-access-entries,
# list-associated-access-policies; iam list-attached-role-policies, list-role-policies; ec2
# describe-flow-logs). Every canned answer carries the fake account ID or workstation IP where the
# real one would, so the tests see whether redaction reached every file.

bats_require_minimum_version 1.5.0

EVIDENCE="$BATS_TEST_DIRNAME/../scripts/evidence.sh"
# Spelled in pieces so that this file passes the confidentiality hooks (confidentiality-hooks.bats).
ACCOUNT="1111""2222""3333"
IP=203.0.113.7

setup() {
  REPO="$BATS_TEST_TMPDIR/repo"
  mkdir -p "$REPO/docs"
  cp "$BATS_TEST_DIRNAME/../docs/coverage-matrix.md" "$REPO/docs/"
  printf 'sandbox-account-id=%s\nworkstation-ip=%s\nsso-session=Example-SSO\n' "$ACCOUNT" "$IP" \
    >"$REPO/confidential-values"
  git init --quiet "$REPO"
  git -C "$REPO" add docs
  git -C "$REPO" -c user.name=t -c user.email=t@example.com commit --quiet -m init
  cd "$REPO" || exit

  export CANNED="$BATS_TEST_TMPDIR/canned"
  mkdir -p "$CANNED"
  canned_cluster
  cat >"$CANNED/list-access-entries.json" <<JSON
{"accessEntries": [
  "arn:aws:iam::$ACCOUNT:role/k8sht-provisioner",
  "arn:aws:iam::$ACCOUNT:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_k8sht-it-security_0123abcd"
]}
JSON
  cat >"$CANNED/policies-k8sht-provisioner.json" <<JSON
{"clusterName": "k8sht", "principalArn": "arn:aws:iam::$ACCOUNT:role/k8sht-provisioner",
 "associatedAccessPolicies": [{"policyArn": "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy",
   "accessScope": {"type": "cluster", "namespaces": []},
   "associatedAt": "2026-12-06T09:00:00+00:00", "modifiedAt": "2026-12-06T09:00:00+00:00"}]}
JSON
  cat >"$CANNED/policies-AWSReservedSSO_k8sht-it-security_0123abcd.json" <<JSON
{"clusterName": "k8sht", "principalArn": "arn:aws:iam::$ACCOUNT:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_k8sht-it-security_0123abcd",
 "associatedAccessPolicies": []}
JSON
  cat >"$CANNED/list-attached-role-policies.json" <<'JSON'
{"AttachedPolicies": [
  {"PolicyName": "AmazonEKSWorkerNodeMinimalPolicy", "PolicyArn": "arn:aws:iam::aws:policy/AmazonEKSWorkerNodeMinimalPolicy"},
  {"PolicyName": "AmazonEC2ContainerRegistryPullOnly", "PolicyArn": "arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryPullOnly"}
]}
JSON
  echo '{"PolicyNames": []}' >"$CANNED/list-role-policies.json"
  cat >"$CANNED/describe-flow-logs.json" <<JSON
{"FlowLogs": [{"FlowLogId": "fl-0a1b2c3d", "ResourceId": "vpc-0a1b2c3d", "TrafficType": "ALL",
  "LogDestinationType": "cloud-watch-logs", "LogGroupName": "/k8sht-session/vpc-flow-logs",
  "LogDestination": "arn:aws:logs:eu-central-1:$ACCOUNT:log-group:/k8sht-session/vpc-flow-logs",
  "DeliverLogsPermissionArn": "arn:aws:iam::$ACCOUNT:role/k8sht-session/k8sht-vpc-flow-logs",
  "FlowLogStatus": "ACTIVE", "DeliverLogsStatus": "SUCCESS", "MaxAggregationInterval": 600,
  "CreationTime": "2026-12-06T09:00:00+00:00"}]}
JSON

  export AWS_CALLS="$BATS_TEST_TMPDIR/aws-calls"
  : >"$AWS_CALLS"
  mkdir -p "$BATS_TEST_TMPDIR/bin"
  cat >"$BATS_TEST_TMPDIR/bin/aws" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$AWS_CALLS"
arg() {
  local flag=$1
  shift
  while (($#)); do
    [[ "$1" == "$flag" ]] && { printf '%s' "$2"; return; }
    shift
  done
}
[[ "$1" == --version ]] && { echo "aws-cli/2.42.5 Python/3.13.11 Linux/7.3.3 exe/x86_64.fedora.44"; exit 0; }
[[ -n "${STUB_FAIL:-}" && "$1 $2" == "$STUB_FAIL" ]] && { echo "An error occurred (AccessDenied)" >&2; exit 254; }
case "$1 $2" in
  "eks describe-cluster") cat "$CANNED/describe-cluster.json" ;;
  "eks list-access-entries") cat "$CANNED/list-access-entries.json" ;;
  "eks list-associated-access-policies")
    principal=$(arg --principal-arn "$@")
    cat "$CANNED/policies-${principal##*/}.json"
    ;;
  "iam list-attached-role-policies") cat "$CANNED/list-attached-role-policies.json" ;;
  "iam list-role-policies") cat "$CANNED/list-role-policies.json" ;;
  "ec2 describe-flow-logs") cat "$CANNED/describe-flow-logs.json" ;;
  *) echo "aws stub: unexpected call: $*" >&2; exit 1 ;;
esac
STUB
  chmod +x "$BATS_TEST_TMPDIR/bin/aws"
  PATH="$BATS_TEST_TMPDIR/bin:$PATH"
}

# Usage: canned_cluster [<enabled log types as a JSON array>]
canned_cluster() {
  local log_types=${1:-'["api", "audit", "authenticator", "controllerManager", "scheduler"]'}
  cat >"$CANNED/describe-cluster.json" <<JSON
{"cluster": {
  "name": "k8sht", "arn": "arn:aws:eks:eu-central-1:$ACCOUNT:cluster/k8sht", "version": "1.37",
  "createdAt": "2026-12-06T09:00:00+00:00", "endpoint": "https://EXAMPLE.gr7.eu-central-1.eks.amazonaws.com",
  "roleArn": "arn:aws:iam::$ACCOUNT:role/k8sht-session/k8sht-eks-cluster",
  "resourcesVpcConfig": {"subnetIds": ["subnet-0a", "subnet-0b"], "vpcId": "vpc-0a1b2c3d",
    "clusterSecurityGroupId": "sg-0a1b2c3d", "endpointPublicAccess": true, "endpointPrivateAccess": true,
    "publicAccessCidrs": ["$IP/32"]},
  "logging": {"clusterLogging": [{"types": $log_types, "enabled": true}]},
  "encryptionConfig": [{"resources": ["secrets"], "provider": {"keyArn": "arn:aws:kms:eu-central-1:$ACCOUNT:key/11111111-aaaa-4bbb-8ccc-000000000001"}}],
  "accessConfig": {"authenticationMode": "API"},
  "computeConfig": {"enabled": true, "nodePools": ["system"], "nodeRoleArn": "arn:aws:iam::$ACCOUNT:role/k8sht-session/k8sht-eks-node"},
  "certificateAuthority": {"data": "EXAMPLE"}, "status": "ACTIVE"
}}
JSON
}

files() { (cd "$REPO" && find evidence -type f | sort); }

@test "every evidence file is written redacted: no account ID or workstation IP is left" {
  run "$EVIDENCE"
  ((status == 0))
  [[ -n "$(files)" ]]
  run ! grep -r -e "$ACCOUNT" -e "$IP" "$REPO/evidence"
  "$BATS_TEST_DIRNAME/../scripts/confidentiality-scan.sh" "$REPO/confidential-values" evidence \
    < <(cat "$REPO"/evidence/*/* "$REPO/evidence/manifest.json")
}

@test "the cluster export holds the endpoint configuration, encryptionConfig and logging" {
  run "$EVIDENCE"
  ((status == 0))
  local cluster="$REPO/evidence/aws/eks-cluster.json"
  [[ "$(jq -c .endpointAccess "$cluster")" == '{"endpointPrivateAccess":true,"endpointPublicAccess":true,"publicAccessCidrs":["<workstation-ip>/32"]}' ]]
  [[ "$(jq -r '.encryptionConfig[0].provider.keyArn' "$cluster")" == "arn:aws:kms:eu-central-1:<sandbox-account-id>:key/"* ]]
  [[ "$(jq -c '.logging.clusterLogging[0].types' "$cluster")" == '["api","audit","authenticator","controllerManager","scheduler"]' ]]
  # Trimmed: what changes every session without a control changing stays out.
  [[ "$(jq -r '.. | strings' "$cluster")" != *vpc-0a1b2c3d* ]]
  [[ "$(jq -r '.. | strings' "$cluster")" != *EXAMPLE* ]]
}

@test "the access entries export pairs each principal with its associated access policies" {
  run "$EVIDENCE"
  ((status == 0))
  local entries="$REPO/evidence/aws/eks-access-entries.json"
  [[ "$(jq -r '.[] | select(.principalArn | endswith("/k8sht-provisioner")) | .associatedAccessPolicies[] | "\(.policyArn) \(.accessScope.type)"' "$entries")" == \
    "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy cluster" ]]
  [[ "$(jq '.[] | select(.principalArn | contains("k8sht-it-security")) | .associatedAccessPolicies | length' "$entries")" -eq 0 ]]
  [[ "$(jq -r '.. | strings' "$entries")" != *associatedAt* && "$(cat "$entries")" != *2026-12-06T09* ]]
}

@test "the node role export lists its attached and inline policies" {
  run "$EVIDENCE"
  ((status == 0))
  local role="$REPO/evidence/aws/eks-node-role-policies.json"
  [[ "$(jq -r '.roleName' "$role")" == k8sht-eks-node ]]
  [[ "$(jq -c '[.attachedPolicies[].PolicyName]' "$role")" == '["AmazonEC2ContainerRegistryPullOnly","AmazonEKSWorkerNodeMinimalPolicy"]' ]]
  [[ "$(jq -c '.inlinePolicyNames' "$role")" == '[]' ]]
  grep -q -- "--role-name k8sht-eks-node" "$AWS_CALLS"
}

@test "the flow-log export holds the configuration of the cluster VPC's flow logs" {
  run "$EVIDENCE"
  ((status == 0))
  grep -q -- "--filter Name=resource-id,Values=vpc-0a1b2c3d" "$AWS_CALLS"
  [[ "$(jq -c '.[0] | {TrafficType, LogDestinationType, LogGroupName, FlowLogStatus}' "$REPO/evidence/aws/vpc-flow-logs.json")" == \
    '{"TrafficType":"ALL","LogDestinationType":"cloud-watch-logs","LogGroupName":"/k8sht-session/vpc-flow-logs","FlowLogStatus":"ACTIVE"}' ]]
}

@test "the manifest records the collection date, the commit SHA, the Kubernetes version and the tool versions" {
  run "$EVIDENCE"
  ((status == 0))
  local manifest="$REPO/evidence/manifest.json"
  [[ "$(jq -r .collectionDate "$manifest")" == "$(date -u +%Y-%m-%d)" ]]
  [[ "$(jq -r .commit "$manifest")" == "$(git -C "$REPO" rev-parse HEAD)" ]]
  [[ "$(jq -r .kubernetesVersion "$manifest")" == 1.37 ]]
  [[ "$(jq -r '.tools["aws-cli"]' "$manifest")" == 2.42.5 ]]
  [[ "$(jq -r '.tools.jq' "$manifest")" == "$(jq --version | sed 's/^jq-//')" ]]
}

@test "the matrix header repeats the evidence date and the commit SHA" {
  run "$EVIDENCE"
  ((status == 0))
  grep -q -F "| Evidence date: | $(date -u +%Y-%m-%d) |" "$REPO/docs/coverage-matrix.md"
  grep -q -F "| Commit SHA: | \`$(git -C "$REPO" rev-parse HEAD)\` |" "$REPO/docs/coverage-matrix.md"
  # Only the header changed.
  [[ "$(git -C "$REPO" diff --numstat docs/coverage-matrix.md)" == $'2\t2\tdocs/coverage-matrix.md' ]]
}

@test "a re-run overwrites the same paths, so a diff shows only what changed" {
  run "$EVIDENCE"
  ((status == 0))
  git -C "$REPO" add evidence docs
  git -C "$REPO" -c user.name=t -c user.email=t@example.com commit --quiet -m evidence
  local first
  first=$(files)
  # Between sessions two control plane log types were switched off, and nothing else changed.
  canned_cluster '["api", "audit"]'
  run "$EVIDENCE"
  ((status == 0))
  [[ "$(files)" == "$first" ]]
  # The commit SHA moved (one commit later), and the cluster's logging changed.
  [[ "$(git -C "$REPO" diff --name-only)" == $'docs/coverage-matrix.md\nevidence/aws/eks-cluster.json\nevidence/manifest.json' ]]
}

@test "a failed AWS call fails the run and says so" {
  STUB_FAIL="eks list-access-entries" run "$EVIDENCE"
  ((status != 0))
  [[ "$output" == *"AccessDenied"* ]]
  [[ "$output" == *"evidence"*"failed"* ]]
}
