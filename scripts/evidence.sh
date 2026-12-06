#!/usr/bin/env bash
# Collects the **evidence** of a running session (ADR 0010); `mise run evidence` runs it. Run it
# before stop.sh in any session that changes a control, then commit what it wrote.
#
# Every file goes under a fixed `evidence/<tool>/` path that each run overwrites, through the one
# redaction step (scripts/evidence-lib.sh). It writes:
#
# - `evidence/aws/`: AWS CLI exports, trimmed by jq to what the controls need;
# - `evidence/manifest.json`: collection date, commit SHA, Kubernetes version, tool versions;
# - the coverage matrix header's evidence date and commit SHA.
#
# It reads as the provisioner, through the `k8sht-provisioner` profile (docs/session.md), so a run
# costs at most one assumption. TODO(increment 3 grill): run it as the IT security team persona
# instead, once RBAC lets that persona read what Kubescape needs; the grill also decides how to
# cover the Secret-related checks.
#
# Vendor formats are those of the AWS CLI v2 command reference: eks describe-cluster
# (`cluster.resourcesVpcConfig`, `encryptionConfig`, `logging`, `accessConfig`, `computeConfig`),
# eks list-access-entries (`accessEntries[]`, principal ARNs), eks list-associated-access-policies
# (`associatedAccessPolicies[].{policyArn, accessScope}`), iam list-attached-role-policies
# (`AttachedPolicies[]`), iam list-role-policies (`PolicyNames[]`) and ec2 describe-flow-logs
# (`FlowLogs[]`).
set -euo pipefail

script_dir=$(dirname "${BASH_SOURCE[0]}")
# shellcheck source=scripts/evidence-lib.sh
source "$script_dir/evidence-lib.sh"
repo_root=$(dirname "$evidence_root")

# A failed collection leaves a mix of new and old files, so it says so; the files of the last good
# run are in Git.
trap 'status=$?; ((status == 0)) || echo "evidence.sh: collection failed (see above); evidence/ may mix this run with the last. Fix the cause and run it again, or git restore evidence." >&2' EXIT

# The cluster is the `cluster_name` local of infra/root.hcl, in its `region`, as in start.sh.
cluster=k8sht
aws_provisioner() {
  aws "$@" --profile k8sht-provisioner --region eu-central-1 --output json
}

# ── AWS exports ─────────────────────────────────────────────────────────────────────────────────
# Each answer is captured before it is trimmed, so a failed call stops the run before anything is
# written from it. The trims keep the settings a control is about and drop what changes every
# session without a control changing (resource IDs, timestamps, the endpoint URL and CA data), so
# that a diff between sessions shows only real changes. Arrays are sorted for the same reason.

# The cluster: the public endpoint limited to the workstation (CIS-EKSAM-1.1.0 5.4.1, 5.4.2's
# exception), envelope encryption with the per-session key (5.3.1), the five control plane log
# types (CIS-EKS-2.1.0 2.1.1) and access entries as the only way in (4.1.7, 5.5.1).
cluster_json=$(aws_provisioner eks describe-cluster --name "$cluster")
jq '.cluster | {
      name,
      version,
      endpointAccess: (.resourcesVpcConfig | {endpointPrivateAccess, endpointPublicAccess, publicAccessCidrs}),
      encryptionConfig,
      logging,
      accessConfig
    }' <<<"$cluster_json" | evidence_write aws/eks-cluster.json

# The access entries, each with its associated access policies: only the provisioner holds one,
# AmazonEKSClusterAdminPolicy at cluster scope (CIS-EKSAM-1.1.0 4.1.1, ADR 0002).
entries_json=$(aws_provisioner eks list-access-entries --cluster-name "$cluster")
entries=()
while read -r principal; do
  entries+=("$(aws_provisioner eks list-associated-access-policies --cluster-name "$cluster" --principal-arn "$principal")")
done < <(jq -r '.accessEntries[]' <<<"$entries_json" | sort)
printf '%s\n' "${entries[@]}" |
  jq -s '[.[] | {principalArn, associatedAccessPolicies: ([.associatedAccessPolicies[] | {policyArn, accessScope}] | sort_by(.policyArn))}]' |
  evidence_write aws/eks-access-entries.json

# The Auto Mode node role, found through the cluster rather than by name: exactly the minimal
# worker node policy and ECR pull-only, and no inline policy (CIS-EKSAM-1.1.0 5.1.3).
node_role_arn=$(jq -r '.cluster.computeConfig.nodeRoleArn' <<<"$cluster_json")
node_role=${node_role_arn##*/}
attached_json=$(aws_provisioner iam list-attached-role-policies --role-name "$node_role")
inline_json=$(aws_provisioner iam list-role-policies --role-name "$node_role")
jq -n --arg roleArn "$node_role_arn" --arg roleName "$node_role" \
  --argjson attached "$attached_json" --argjson inline "$inline_json" '{
    roleName: $roleName,
    roleArn: $roleArn,
    attachedPolicies: ($attached.AttachedPolicies | sort_by(.PolicyName)),
    inlinePolicyNames: ($inline.PolicyNames | sort)
  }' | evidence_write aws/eks-node-role-policies.json

# The flow logs of the cluster's VPC: all traffic, delivered to the per-session log group.
vpc_id=$(jq -r '.cluster.resourcesVpcConfig.vpcId' <<<"$cluster_json")
flow_logs_json=$(aws_provisioner ec2 describe-flow-logs --filter "Name=resource-id,Values=$vpc_id")
jq '[.FlowLogs[] | {TrafficType, LogDestinationType, LogGroupName, DeliverLogsPermissionArn, FlowLogStatus, DeliverLogsStatus, MaxAggregationInterval}]
    | sort_by(.LogGroupName)' <<<"$flow_logs_json" | evidence_write aws/vpc-flow-logs.json

# ── Manifest ────────────────────────────────────────────────────────────────────────────────────
# Freshness is visible, not enforced (ADR 0010). The commit is HEAD when the evidence is collected,
# taken to be the one the cluster was built from: start.sh and any apply run from the same tree.
# Each tool that produced a file above names its version here. `aws --version` prints
# `aws-cli/<version> Python/...`, `jq --version` prints `jq-<version>`.
collection_date=$(date -u +%Y-%m-%d)
commit=$(git -C "$repo_root" rev-parse HEAD)
aws_version=$(aws --version | sed -E 's|^aws-cli/([^ ]+).*|\1|')
jq_version=$(jq --version | sed 's/^jq-//')
jq -n --arg date "$collection_date" --arg commit "$commit" \
  --arg kubernetes "$(jq -r '.cluster.version' <<<"$cluster_json")" \
  --arg aws "$aws_version" --arg jq "$jq_version" '{
    collectionDate: $date,
    commit: $commit,
    kubernetesVersion: $kubernetes,
    tools: {"aws-cli": $aws, jq: $jq}
  }' | evidence_write manifest.json

# ── Matrix header ───────────────────────────────────────────────────────────────────────────────
# The two header rows keep their labels; only the value cells are rewritten. A matrix without
# either row fails the run, since the header is part of the matrix's format contract.
matrix="$repo_root/docs/coverage-matrix.md"
updated=$(mktemp)
awk -v date="$collection_date" -v commit="$commit" '
  /^\| Evidence date: \|/ { print "| Evidence date: | " date " |"; seen_date = 1; next }
  /^\| Commit SHA: \|/ { print "| Commit SHA: | `" commit "` |"; seen_commit = 1; next }
  { print }
  END { if (!seen_date || !seen_commit) { print "evidence.sh: the matrix header lacks the Evidence date or Commit SHA row" > "/dev/stderr"; exit 1 } }
' "$matrix" >"$updated"
cat "$updated" >"$matrix"
rm -f "$updated"

echo "evidence.sh: wrote evidence/ and the matrix header for $commit; review the diff, then commit it."
