#!/usr/bin/env bash
# Collects the **evidence** of a running session (ADR 0010); `mise run evidence` runs it. Run it
# before stop.sh in any session that changes a control, then commit what it wrote.
#
# Every file goes under a fixed `evidence/<tool>/` path that each run overwrites, through the one
# redaction step (scripts/evidence-lib.sh). It writes:
#
# - `evidence/aws/`: AWS CLI exports, trimmed by jq to what the controls need;
# - `evidence/kubescape/`: the Kubescape `cis-eks-t1.8.0` results, one entry per control;
# - `evidence/kubectl/`: the NodeClass and NodePool specs, the platform's Admin
#   `ClusterNetworkPolicy`s, the mesh's `PeerAuthentication`s and `AuthorizationPolicy`s, and
#   `can-i-<group>.json`, each persona group's rights from `kubectl auth can-i --list` through
#   impersonation;
# - `evidence/network-policy/`: the segmentation probe's forbidden calls, each with the layer that
#   refused it (network policy, next to the probe node's `DENY` lines, or the mesh's
#   `AuthorizationPolicy`, next to ztunnel's log), and which of an Admin `Accept` and `Deny` the
#   agent evaluates first;
# - `evidence/kyverno/webhook-configuration.json`: Kyverno's webhooks' failure policy and namespace selectors;
# - `evidence/kyverno/policy-reports.json`: the results of Kyverno's background scans, per policy and resource;
# - `evidence/kyverno/dry-run-rejections.json`: server-side dry-runs that admission rejects, with the messages;
# - `evidence/node-probe/`: the subnet, network interfaces and public IP of a node in each pool;
# - `evidence/kube-bench/`: kube-bench's `eks-1.8.0` node checks and the kubelet config they read;
# - `evidence/manifest.json`: collection date, commit SHA, Kubernetes version, tool versions;
# - the coverage matrix header's evidence date and commit SHA.
#
# It reads as the provisioner, through the `k8sht-provisioner` profile (docs/session.md) and the
# `k8sht` kubeconfig context that start.sh writes with it, so a run costs at most one assumption.
# Its only writes are three throwaway namespaces, the node probe's two pods, the kube-bench Job, the
# segmentation probe's two pods in the team namespaces and the node-debug pod, and two throwaway
# Admin rules for the ordering experiment, all deleted again even when the run fails. It stays the provisioner, and not the IT security team
# persona, for two reasons: the run writes (the probe, the kube-bench Job and the dry-runs), which
# that persona must never be able to do, and a read-only identity would not see Secrets, so
# Kubescape would understate its findings. Each persona's own reach is exported separately, through
# impersonation (see Persona reach).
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
# shellcheck source=scripts/session-lib.sh
source "$script_dir/session-lib.sh"
repo_root=$(dirname "$evidence_root")

# ── Exit ────────────────────────────────────────────────────────────────────────────────────────
# Whatever ends the run, it removes the unredacted temporary files and the node probe's namespace
# (see Node probe). A failed collection leaves a mix of new and old files, so it says so; the
# files of the last good run are in Git. INT and TERM become an exit, so that the EXIT trap runs
# for them too.
cleanup_files=()
probe_started=
segmentation_started=
on_exit() {
  local status=$?
  rm -f "${cleanup_files[@]}"
  if [[ -n "$segmentation_started" ]] && ! delete_segmentation_objects; then
    echo "evidence.sh: the segmentation probe's pods or the ordering rules may be left behind; delete them with: kubectl --context $session_cluster delete pod $segmentation_probe_pod -n $segmentation_probe_namespace; kubectl --context $session_cluster delete pod $segmentation_target_pod -n $segmentation_target_namespace; kubectl --context $session_cluster delete clusternetworkpolicies.networking.k8s.aws $ordering_accept_policy $ordering_deny_policy" >&2
    status=1
  fi
  if [[ -n "$probe_started" ]] && ! delete_probe_namespace; then
    echo "evidence.sh: the node probe's namespaces may be left behind; delete them with: kubectl --context $session_cluster delete namespace $probe_namespace_name $kube_bench_namespace $netpol_namespace" >&2
    status=1
  fi
  ((status == 0)) || echo "evidence.sh: collection failed (see above); evidence/ may mix this run with the last. Fix the cause and run it again, or git restore evidence." >&2
  exit "$status"
}
trap on_exit EXIT
trap 'exit 130' INT TERM

# The cluster, its Region and the provisioner profile are session-lib.sh's constants, as in start.sh.
cluster=$session_cluster
aws_provisioner() {
  aws "$@" --profile "$session_provisioner_profile" --region "$session_region" --output json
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

# ── NodeClass and NodePools ─────────────────────────────────────────────────────────────────────
# The node settings as configured (ADR 0003): the NodeClass's private subnets, ephemeral-storage
# key and node role, and each NodePool's taint, capacity types, requirements and limits. Auto
# Mode's built-in objects are listed too, so the export shows which built-in pools are on. Kinds
# from the EKS user guide (automode/create-node-class.adoc, create-node-pool.adoc): NodeClass
# `eks.amazonaws.com/v1`, NodePool `karpenter.sh/v1`. The trim keeps the spec and drops status and
# server-set metadata.
for resource in nodeclasses.eks.amazonaws.com nodepools.karpenter.sh; do
  objects_json=$(kubectl_session get "$resource" -o json)
  # The NodeClass names its subnets, security groups and KMS key by ID, which change every session
  # (ADR 0010: a re-run's diff shows only what changed). Those IDs are replaced, keeping how many
  # there are and the key ARN's shape; the NodePools hold none, so the same filter leaves them be.
  jq '[.items[] | {apiVersion, kind, name: .metadata.name, spec}]
      | map((.spec | (.subnetSelectorTerms[]?.id, .securityGroupSelectorTerms[]?.id)) |= "(per session)"
            | if .spec.ephemeralStorage.kmsKeyID then .spec.ephemeralStorage.kmsKeyID |= sub("key/.+$"; "key/(per session)") else . end)
      | sort_by(.name)' <<<"$objects_json" |
    evidence_write "kubectl/${resource%%.*}.json"
done

# ── Persona reach ───────────────────────────────────────────────────────────────────────────────
# What each persona group can do, asked of the API server's own authorizer: `kubectl auth can-i
# --list` as the provisioner impersonating a synthetic user in that group (`--as`, `--as-group`,
# which the provisioner's cluster-admin allows). That is the answer RBAC gives the real persona,
# the Secrets rows and the write verbs included or, as designed, absent. The four team groups have
# no binding until increment 6, so their files show the rights every authenticated identity
# has without a binding; `platform-elevated` is the identity the platform engineer impersonates
# (ADR 0002). Group names are the ones the persona access entries carry (infra/modules/cluster).
#
# `can-i --list` prints a table (kubectl pkg/cmd/auth/cani.go): a header, then one row per rule
# with the columns Resources, Non-Resource URLs, Resource Names and Verbs, each list in brackets
# and blank Resources on non-resource rows. It has no JSON output, so each row becomes an object.
# Rows are sorted so a re-run's diff shows only a change of rights. A table with no row means the
# call did not work (kubectl prints its error on stderr or a header only), so it fails the run.
#
# Controls: CIS-EKSAM-1.1.0 4.1.2, CIS-EKSAM-1.1.0 4.1.3, CIS-EKSAM-1.1.0 4.1.8
can_i_json() {
  jq -R -s '[split("\n")[]
      | capture("^(?<resources>\\S*)\\s+\\[(?<urls>[^\\]]*)\\]\\s+\\[(?<names>[^\\]]*)\\]\\s+\\[(?<verbs>[^\\]]*)\\]\\s*$")?
      | {resources, nonResourceURLs: (.urls | split(" ") | map(select(. != ""))),
         resourceNames: (.names | split(" ") | map(select(. != ""))),
         verbs: (.verbs | split(" ") | map(select(. != "")))}]
    | if length == 0 then error("no can-i rows") else sort_by(.resources, .nonResourceURLs) end'
}
for persona_group in k8sht:platform-engineer k8sht:it-security k8sht:storefront:lead \
  k8sht:storefront:developer k8sht:payments:lead k8sht:payments:developer; do
  can_i=$(kubectl_session auth can-i --list "--as=evidence-${persona_group//:/-}" "--as-group=$persona_group")
  reach=$(can_i_json <<<"$can_i")
  evidence_write "kubectl/can-i-${persona_group//:/-}.json" <<<"$reach"
done
can_i=$(kubectl_session auth can-i --list --as=platform-elevated --as-group=platform-elevated)
reach=$(can_i_json <<<"$can_i")
evidence_write kubectl/can-i-platform-elevated.json <<<"$reach"

# ── Kyverno webhooks ────────────────────────────────────────────────────────────────────────────
# "Fails closed" evidenced, not only configured (ADR 0005; OWASP-K8S-2025 K04): every webhook of
# Kyverno's `kyverno-*` ValidatingWebhookConfigurations (names from kyverno pkg/config/config.go),
# with its failure policy and the namespace selector that keeps `kube-system`, `flux-system` and
# `kyverno` out. A ValidatingPolicy's webhook entry (`vpol.validate.kyverno.svc-fail*`) exists only
# once a policy does, and its failure policy is the policy's own, `Fail` unless set otherwise
# (kyverno 1.20, pkg/controllers/webhook/validating.go). Everything else, timestamps and the CA
# bundle included, is dropped, so a diff shows only a change of failure policy or exclusions.
# Controls: OWASP-K8S-2025 K04
webhooks_json=$(kubectl_session get validatingwebhookconfigurations -o json)
jq '[.items[] | select(.metadata.name | startswith("kyverno-"))
      | {name: .metadata.name,
         webhooks: ([.webhooks[]? | {name, failurePolicy, namespaceSelector}] | sort_by(.name))}]
    | sort_by(.name)' <<<"$webhooks_json" | evidence_write kyverno/webhook-configuration.json

# ── Policy reports ──────────────────────────────────────────────────────────────────────────────
# The cluster's current compliance with each policy, from Kyverno's background scans (the reports
# controller; ADR 0005): the `wgpolicyk8s.io/v1alpha2` PolicyReports (namespaced resources) and
# ClusterPolicyReports (cluster-scoped ones), fetched in one call as one mixed List. Every
# report's `results[]` is flattened into one entry per policy, rule and resource: the verdict
# (`pass`, `fail`, `skip` for an exempted resource, with the exception named in `properties`), the
# message of a failure, and the resource it is about (`scope`: kind, namespace, name). Dropped,
# per ADR 0010: report names, UIDs, owner references, timestamps and summaries, which change per
# session without a control changing. Sorted, so a re-run's diff shows only a change of verdict.
# Controls: OWASP-K8S-2025 K04
reports_json=$(kubectl_session get policyreports.wgpolicyk8s.io,clusterpolicyreports.wgpolicyk8s.io --all-namespaces -o json)
jq '[.items[] | .scope as $scope | .results[]?
      | {policy, rule, result, scope: ($scope | {kind, namespace, name}), message, properties}
      | with_entries(select(.value != null))
      | .scope |= with_entries(select(.value != null))]
    | sort_by(.policy, .rule, .scope.kind, (.scope.namespace // ""), .scope.name)' <<<"$reports_json" |
  evidence_write kyverno/policy-reports.json

# The labels every namespace the run creates carries: they are platform namespaces, which the
# namespace classification policy (platform/policies/require-namespace-classification.yaml) demands
# of every namespace (OWASP-K8S-2025 K07); without them it would refuse the throwaway namespaces
# below. The Namespace dry-runs use them too, so that only the policy a case is about objects.
classification_labels='{"k8s-hardening-test/namespace-type": "platform", "k8s-hardening-test/owner": "platform-engineering"}'

# ── Dry-run rejections ──────────────────────────────────────────────────────────────────────────
# Enforcement shown against the real API server (ADR 0005): each case is a manifest sent with
# `kubectl apply --dry-run=server`, which runs the whole admission chain, webhooks included, and
# stores nothing. The file records the request and the message that came back. A case the API
# server admits fails the run, since the evidence would then claim a rejection that did not
# happen. Add a case with one `dry_run_rejection` call, naming what it demonstrates, the text
# the rejection must contain and the manifest as JSON; the message is Kubernetes' own line, whose
# `Policy <name> failed:` part is Kyverno's and whose rest, the control tokens and the fix, is
# the policy's. A rejection by Pod Security Admission, which runs before any webhook, has PSA's
# own wording instead.
#
# The expected text (a control token, or PSA's `violates PodSecurity`) is checked because Kyverno
# serves its policies through several webhook entries and the API server stops at the first one
# that denies: a case that two policies would reject names only one of them, and may not be the
# one it is there to demonstrate. Such a case fails the run; make the manifest comply with every
# other policy.
#
# The privileged Pod is meant for PSA, so `default` must carry its `restricted` label (the
# `policies` layer applies it). The Deployment, which PSA only warns about, reaches Kyverno, and
# must comply with the other policies so that only its namespace is objectionable.
# Controls: OWASP-K8S-2025 K01, OWASP-K8S-2025 K06, OWASP-K8S-2025 K07, CIS-EKSAM-1.1.0 4.5.2
dry_run_cases=()
dry_run_rejection() {
  local case_name=$1 expected=$2 manifest=$3 message
  if message=$(kubectl_session apply --dry-run=server -f - <<<"$manifest" 2>&1); then
    echo "evidence.sh: the dry-run '$case_name' was admitted, not rejected; nothing was written for the dry-runs." >&2
    exit 1
  fi
  if [[ "$message" != *"$expected"* ]]; then
    echo "evidence.sh: the dry-run '$case_name' was rejected without '$expected' in the message, so it does not demonstrate that control; nothing was written for the dry-runs. Message: $message" >&2
    exit 1
  fi
  dry_run_cases+=("$(jq -n --arg case "$case_name" --argjson request "$manifest" --arg message "$message" \
    '{case: $case, request: $request, message: $message}')")
}
dry_run_rejection "a NodePort Service in default" "OWASP-K8S-2025 K06" '{
  "apiVersion": "v1", "kind": "Service",
  "metadata": {"name": "nodeport-service", "namespace": "default"},
  "spec": {"type": "NodePort", "selector": {"app": "web"}, "ports": [{"port": 80}]}
}'
# Each Namespace case carries the labels the other namespace policy asks for, so that only the
# policy the case is about rejects it (see the expected-text note above).
dry_run_rejection "a Namespace without a PSA level" "OWASP-K8S-2025 K01" '{
  "apiVersion": "v1", "kind": "Namespace",
  "metadata": {"name": "unlabelled-namespace", "labels": '"$classification_labels"'}
}'
dry_run_rejection "a Namespace without a type and owner" "OWASP-K8S-2025 K07" '{
  "apiVersion": "v1", "kind": "Namespace",
  "metadata": {"name": "unclassified-namespace", "labels": {"pod-security.kubernetes.io/enforce": "restricted", "pod-security.kubernetes.io/enforce-version": "latest"}}
}'
dry_run_rejection "a Deployment in default" "CIS-EKSAM-1.1.0 4.5.2" '{
  "apiVersion": "apps/v1", "kind": "Deployment",
  "metadata": {"name": "web-in-default", "namespace": "default"},
  "spec": {
    "replicas": 1,
    "selector": {"matchLabels": {"app": "web"}},
    "template": {
      "metadata": {"labels": {"app": "web"}},
      "spec": {
        "securityContext": {"runAsNonRoot": true, "runAsUser": 65535, "seccompProfile": {"type": "RuntimeDefault"}},
        "containers": [{"name": "web", "image": "registry.k8s.io/pause:3.10.1",
          "securityContext": {"allowPrivilegeEscalation": false, "capabilities": {"drop": ["ALL"]}}}]
      }
    }
  }
}'
dry_run_rejection "a privileged Pod in default" "violates PodSecurity" '{
  "apiVersion": "v1", "kind": "Pod",
  "metadata": {"name": "privileged-pod", "namespace": "default"},
  "spec": {"containers": [{"name": "app", "image": "registry.k8s.io/pause:3.10.1", "securityContext": {"privileged": true}}]}
}'
# The file is written after the last case, in the kube-bench section: that case needs the
# kube-bench namespace, which exists only while the Job runs.

# ── Node probe ──────────────────────────────────────────────────────────────────────────────────
# CIS-EKSAM-1.1.0 5.4.3 evidenced by real nodes, not only by configuration: one pod per pool makes
# Auto Mode launch a node there, and the node's EC2 instance shows its subnet, its network
# interfaces and that it has no public IP. Its nodes also carry the Kubescape scan below.
# The export drops the instance, subnet and interface IDs, which change every session (the AWS
# exports above do the same); the subnet keeps its Name tag, and each interface records whether it
# sits in the node's subnet.
#
# The pods meet the PSA `restricted` profile (Pod Security Standards, kubernetes.io), enforced on
# their own namespace, so they keep working when increment 3 enforces admission cluster-wide. The
# image is the pause container, which does nothing and runs as UID 65535; its digest is that of
# the multi-arch index of registry.k8s.io/pause:3.10.1. Pools are targeted by the
# `karpenter.sh/nodepool` label Auto Mode sets on every node (automode/associate-workload.adoc);
# only the `platform` pool's pod tolerates that pool's taint.
#
# The namespace goes whatever happens: on_exit deletes it while probe_started is set, and
# deleting a namespace deletes its pods. The normal path deletes it before the manifest, so a
# deletion that hangs fails the run while the cause is still visible.
probe_namespace_name=k8sht-evidence-probe
# Also the segmentation probe's target (below); its caller runs `session_curl_image`.
pause_image=registry.k8s.io/pause:3.10.1@sha256:278fb9dbcca9518083ad1e11276933a2e96f23de604a3a08cc3c80002767d24c
probe_pools=(platform product)
# kube-bench (below) runs in a namespace of its own while the probe's nodes stand; the same
# cleanup takes both namespaces.
kube_bench_namespace=k8sht-evidence-kube-bench
# The segmentation probe's node-debug pod (below) runs in a third one.
netpol_namespace=k8sht-evidence-netpol
delete_probe_namespace() {
  kubectl_session delete namespace "$probe_namespace_name" "$kube_bench_namespace" "$netpol_namespace" \
    --ignore-not-found --wait=true --timeout=5m
}

probe_started=1
jq -n --argjson classification "$classification_labels" --arg namespace "$probe_namespace_name" --arg image "$pause_image" '{
    apiVersion: "v1",
    kind: "List",
    items: ([{
      apiVersion: "v1",
      kind: "Namespace",
      metadata: {name: $namespace, labels: ({"pod-security.kubernetes.io/enforce": "restricted", "pod-security.kubernetes.io/enforce-version": "latest"} + $classification)}
    }] + [$ARGS.positional[] as $pool | {
      apiVersion: "v1",
      kind: "Pod",
      metadata: {name: "probe-\($pool)", namespace: $namespace},
      spec: ({
        nodeSelector: {"karpenter.sh/nodepool": $pool},
        automountServiceAccountToken: false,
        securityContext: {runAsNonRoot: true, runAsUser: 65535, runAsGroup: 65535, seccompProfile: {type: "RuntimeDefault"}},
        containers: [{
          name: "pause",
          image: $image,
          resources: {requests: {cpu: "10m", memory: "16Mi"}, limits: {memory: "16Mi"}},
          securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: ["ALL"]}}
        }]
      } + if $pool == "platform" then
        {tolerations: [{key: "k8s-hardening-test/pool", operator: "Equal", value: "platform", effect: "NoSchedule"}]}
      else {} end)
    }])
  }' --args "${probe_pools[@]}" | kubectl_session apply -f -

# A node launch takes a few minutes; ten is generous without hiding a pod that can never schedule.
kubectl_session wait --for=condition=Ready pod --all -n "$probe_namespace_name" --timeout=10m

# The node's `spec.providerID` is `aws:///<az>/<instance-id>`. EC2 omits PublicIpAddress, and a
# network interface's Association, when there is no public IP; the trim turns both into null.
probe_nodes=()
for pool in "${probe_pools[@]}"; do
  pod_json=$(kubectl_session get pod "probe-$pool" -n "$probe_namespace_name" -o json)
  node_json=$(kubectl_session get node "$(jq -r '.spec.nodeName' <<<"$pod_json")" -o json)
  instance_id=$(jq -r '.spec.providerID | split("/") | last' <<<"$node_json")
  instance_json=$(aws_provisioner ec2 describe-instances --instance-ids "$instance_id")
  subnet_json=$(aws_provisioner ec2 describe-subnets \
    --subnet-ids "$(jq -r '.Reservations[0].Instances[0].SubnetId' <<<"$instance_json")")
  probe_nodes+=("$(jq -n --arg pool "$pool" --argjson node "$node_json" \
    --argjson instance "$instance_json" --argjson subnet "$subnet_json" '
      $instance.Reservations[0].Instances[0] as $i | $subnet.Subnets[0] as $s | {
        pool: $pool,
        nodePool: $node.metadata.labels["karpenter.sh/nodepool"],
        nodeExternalIps: [$node.status.addresses[] | select(.type == "ExternalIP") | .address],
        subnet: {
          name: ([$s.Tags[]? | select(.Key == "Name") | .Value][0] // null),
          mapPublicIpOnLaunch: $s.MapPublicIpOnLaunch
        },
        publicIp: ($i.PublicIpAddress // null),
        networkInterfaces: ([$i.NetworkInterfaces[] | {
          inNodeSubnet: (.SubnetId == $s.SubnetId),
          publicIp: (.Association.PublicIp // null)
        }])
      }')")
done
printf '%s\n' "${probe_nodes[@]}" | jq -s 'sort_by(.pool)' | evidence_write node-probe/nodes.json

# ── Kubescape ───────────────────────────────────────────────────────────────────────────────────
# The main CIS evidence (ADR 0010): the `cis-eks-t1.8.0` framework (kubescape/regolibrary,
# frameworks/cis-eks-t1.8.0.json), scanned from the workstation through the `k8sht` context that
# start.sh writes. --keep-local keeps the results off Kubescape's SaaS backend. Without a threshold
# flag Kubescape's exit status does not depend on failed controls, so a non-zero exit is a scan
# that did not run (kubescape docs/cli-reference.md, `kubescape scan framework --help` of v4.0.21).
#
# It runs while the probe's nodes stand, because it needs a node: Kubescape learns the cloud
# provider from the nodes' providerID (core/pkg/resourcehandler/k8sresources.go), and on a cluster
# without nodes it skipped the whole EKS framework (seen live on 2026-12-06). Auto Mode runs no
# node until a pod needs one, and consolidates the probe's nodes about 100 s after the pods go.
# --exclude-namespaces keeps the probe itself out of the results.
#
# The controls are pinned like the binary (ADR 0008): without --controls-version Kubescape
# downloads the newest regolibrary release at every run, so the same cluster could get a different
# verdict between sessions with nothing changed. Bump the tag deliberately, next to the binary,
# and re-check the matrix header's crosswalk against its frameworks/cis-eks-t1.8.0.json.
kubescape_controls_version=v2.0.39
#
# The raw report goes to a private temporary file, never under evidence/, because it holds
# unredacted resource dumps. The trim keeps one entry per control under Kubescape's own IDs and
# names (`C-0xxx`, `CIS-<v1.8.0 id> <title>`): its status, the reason a skipped control was not
# evaluated, the resource counters and the IDs of the resources that failed it. The framework's
# compliance score is rounded to two decimals: two scans of an unchanged cluster differed in its
# sixth significant digit (2026-12-06), which is float noise, not a change. The matrix
# header's crosswalk translates the IDs. Report shape: kubescape/opa-utils
# reporthandling/results/v1/reportsummary (`summaryDetails.controls` keyed by control ID,
# `statusInfo.{status, info}`, `ResourceCounters`) and resourcesresults (`results[].resourceID`,
# `results[].controls[].status.status`).
#
# The file name ends in `.json` because Kubescape appends the extension to an --output path that
# lacks it (seen live with v4.0.21 on 2026-12-06): with a bare mktemp name it wrote the report next
# to the file it was given, the trim read an empty file, and the evidence came out empty.
kubescape_report=$(mktemp --suffix=.json)
cleanup_files+=("$kubescape_report")
#
# The controls that read the cluster's AWS description (C-0227, C-0228, C-0229, C-0285 and the
# ECR ones) need AWS credentials, which Kubescape takes from the SDK's defaults: without them it
# skipped those controls as `cloud-describe-unavailable`. AWS_PROFILE hands it the provisioner.
# The cost, measured on 2026-12-06: about eight minutes of IAM calls (ListEntitiesForPolicies,
# PolicyVersion) per scan, during which the probe's nodes keep standing (7 min 42 s on 2026-12-08).
# Only two controls read that IAM data (regolibrary v2.0.39 rule metadata): C-0222, whose rule
# fails whenever any policy version exists and so says nothing (coverage matrix, 5.1.2), and
# C-0223, which checks the node role's ECR access. The cluster-describe controls are cheap and
# are why AWS_PROFILE stays.
# TODO: at the next cluster session, try `--exclude-controls C-0222,C-0223` (kubescape v4.0.21,
# `scan framework --help`) and measure whether Kubescape then skips the IAM download. If it does,
# keep the exclusion and back C-0223 with the node role's managed policies in code instead.
AWS_PROFILE=$session_provisioner_profile AWS_REGION=$session_region \
  kubescape scan framework cis-eks-t1.8.0 --kube-context "$session_cluster" --keep-local \
  --exclude-namespaces "$probe_namespace_name" \
  --controls-version "$kubescape_controls_version" --format json --output "$kubescape_report"
# A scan can exit 0 having scanned nothing ("Kubescape did not scan any resources", seen live on
# 2026-12-06), and then the report holds no framework. The trim would turn that into an empty
# file, so it is refused here instead of committed as evidence.
if ! jq -e '.summaryDetails.frameworks[]? | select(.name == "cis-eks-t1.8.0")' "$kubescape_report" >/dev/null; then
  echo "evidence.sh: the Kubescape report holds no cis-eks-t1.8.0 results; the scan did not run. Nothing was written for it." >&2
  exit 1
fi
jq '([.results[]? | .resourceID as $resource | .controls[]? | select(.status.status == "failed")
      | {controlID, $resource}] | group_by(.controlID)
      | map({key: .[0].controlID, value: (map(.resource) | sort)}) | from_entries) as $failed
    | {
        framework: (.summaryDetails.frameworks[] | select(.name == "cis-eks-t1.8.0")
          | {name, version, complianceScore: (.complianceScore * 100 | round / 100)}),
        controls: ([.summaryDetails.controls[] | {
          controlID,
          name,
          status: (.statusInfo.status // .status),
          info: (.statusInfo.info // null),
          resourceCounters: (.ResourceCounters | {passed: .passedResources, failed: .failedResources, skipped: .skippedResources}),
          failedResources: ($failed[.controlID] // [])
        }] | sort_by(.controlID))
      }' "$kubescape_report" | evidence_write kubescape/cis-eks-t1.8.0.json

# ── kube-bench ──────────────────────────────────────────────────────────────────────────────────
# The `CIS-EKS-2.1.0` §3 kubelet rows' evidence. Kubescape skips them from the workstation (its
# host data comes only from the in-cluster Kubescape operator), so kube-bench checks them on a real node:
# its `eks-1.8.0` node checks, which number §3 as the matrix header's crosswalk does. ADR 0010
# planned it as a one-off; it runs on every collection instead, because a per-session cluster
# gets a fresh node image each time, and the evidence should say what that image does.
#
# It runs here, inside the collection, rather than as a task of its own: the probe has just made
# Auto Mode start nodes, the cleanup already covers its namespace, and the manifest's commit and
# date then hold for every file. It runs on the `product` probe node; both pools share one
# NodeClass and so one node image and kubelet config.
#
# The Job follows kube-bench v0.17.0's job-eks.yaml: hostPID and the kubelet's files mounted
# read-only. That needs the PSA `privileged` level, so it gets a namespace of its own, and the
# probe's namespace stays `restricted`. The image is pinned by digest (ADR 0008): the index
# docker.io served for aquasec/kube-bench:v0.17.0 on 2026-12-06. --json gives per-check results;
# the trim keeps each check's ID, title, status, whether it is scored and what it expected, and
# drops the remediation text and `actual_value`, which is the node's whole kubelet config,
# providerID included. The config itself is exported beside it, from the API.
#
# Controls: CIS-EKS-2.1.0 3.1.1, CIS-EKS-2.1.0 3.1.2, CIS-EKS-2.1.0 3.1.3, CIS-EKS-2.1.0 3.1.4, CIS-EKS-2.1.0 3.2.1, CIS-EKS-2.1.0 3.2.2, CIS-EKS-2.1.0 3.2.3, CIS-EKS-2.1.0 3.2.4, CIS-EKS-2.1.0 3.2.5, CIS-EKS-2.1.0 3.2.6, CIS-EKS-2.1.0 3.2.7, CIS-EKS-2.1.0 3.2.8
# (the matrix rows are `AWS-managed`: nothing here implements them, this collects their evidence,
# so it is their Where)
kube_bench_version=0.17.0
kube_bench_image=docker.io/aquasec/kube-bench:v$kube_bench_version@sha256:6ec44f70a156bc2b622a421c6848b280bfd514fd28ae198d8e78ea1c943984ea
kube_bench_node=$(kubectl_session get pod probe-product -n "$probe_namespace_name" -o json | jq -er '.spec.nodeName')
jq -n --argjson classification "$classification_labels" --arg namespace "$kube_bench_namespace" --arg image "$kube_bench_image" --arg node "$kube_bench_node" '{
    apiVersion: "v1",
    kind: "List",
    items: [{
      apiVersion: "v1",
      kind: "Namespace",
      metadata: {name: $namespace, labels: ({"pod-security.kubernetes.io/enforce": "privileged", "pod-security.kubernetes.io/enforce-version": "latest"} + $classification)}
    }, {
      apiVersion: "batch/v1",
      kind: "Job",
      metadata: {name: "kube-bench", namespace: $namespace},
      spec: {
        backoffLimit: 0,
        template: {spec: {
          hostPID: true,
          automountServiceAccountToken: false,
          nodeSelector: {"kubernetes.io/hostname": $node},
          restartPolicy: "Never",
          containers: [{
            name: "kube-bench",
            image: $image,
            command: ["kube-bench", "run", "--targets", "node", "--benchmark", "eks-1.8.0", "--json"],
            securityContext: {allowPrivilegeEscalation: false},
            volumeMounts: [
              {name: "var-lib-kubelet", mountPath: "/var/lib/kubelet", readOnly: true},
              {name: "etc-systemd", mountPath: "/etc/systemd", readOnly: true},
              {name: "etc-kubernetes", mountPath: "/etc/kubernetes", readOnly: true}
            ]
          }],
          volumes: [
            {name: "var-lib-kubelet", hostPath: {path: "/var/lib/kubelet"}},
            {name: "etc-systemd", hostPath: {path: "/etc/systemd"}},
            {name: "etc-kubernetes", hostPath: {path: "/etc/kubernetes"}}
          ]
        }}
      }
    }]
  }' | kubectl_session apply -f -
kubectl_session wait --for=condition=Complete job/kube-bench -n "$kube_bench_namespace" --timeout=5m

# The live evidence for Kyverno's 4.2.x policies (#89): PSA `privileged` lets a hostPID Pod through in
# this namespace, so only Kyverno can reject it, and it does because the policy exemption
# (platform/policies/exceptions/kube-bench-host-pid.yaml) names the kube-bench Job and its Pod,
# not this one. The container sets allowPrivilegeEscalation, so the host PID policy is the only
# one that objects.
# Controls: CIS-EKSAM-1.1.0 4.2.2
dry_run_rejection "a hostPID Pod under another name in the kube-bench namespace" "CIS-EKSAM-1.1.0 4.2.2" '{
  "apiVersion": "v1", "kind": "Pod",
  "metadata": {"name": "host-pid-probe", "namespace": "'"$kube_bench_namespace"'"},
  "spec": {"hostPID": true, "containers": [{"name": "probe", "image": "registry.k8s.io/pause:3.10.1", "securityContext": {"allowPrivilegeEscalation": false}}]}
}'

# The live evidence for `require-no-privilege-escalation` (CIS-EKSAM-1.1.0 4.2.5): the policy
# matches Pods, yet a Deployment's pod template is judged too (seen live on 2026-12-08, #90: a
# Deployment without the field was rejected by this policy). PSA is `privileged` in this namespace, so PSA
# cannot object, and the pod sets and avoids everything the other policies look at (no host
# namespaces, not privileged, not in `default`) but `allowPrivilegeEscalation`. Only 4.2.5 can
# reject it, as the expected control token checks.
# Controls: CIS-EKSAM-1.1.0 4.2.5
dry_run_rejection "a Deployment without allowPrivilegeEscalation in the kube-bench namespace" "CIS-EKSAM-1.1.0 4.2.5" '{
  "apiVersion": "apps/v1", "kind": "Deployment",
  "metadata": {"name": "no-escalation-probe", "namespace": "'"$kube_bench_namespace"'"},
  "spec": {
    "replicas": 1,
    "selector": {"matchLabels": {"app": "no-escalation-probe"}},
    "template": {
      "metadata": {"labels": {"app": "no-escalation-probe"}},
      "spec": {"containers": [{"name": "probe", "image": "registry.k8s.io/pause:3.10.1"}]}
    }
  }
}'
# The live evidence for the ApplicationNetworkPolicy shape checks (#112; ADR 0011, "Team
# policies"): one rejected shape per check, in the team namespace `storefront` (the `tenants`
# layer creates it). Each manifest breaks exactly one check and passes the other three, so the
# expected text, which names the rejecting policy, shows the check the case is there for. The
# exact AWS host is rejected for want of the Pod Identity opt-in, which no namespace has yet
# (increment 6 sets it); the shapes that pass (an exact host, a `*.` wildcard, an AWS host with the
# opt-in) are in the offline fixtures only. The API server validates each request against the ANP
# CRD first, which Auto Mode serves once the network policy controller is on.
# Controls: OWASP-K8S-2025 K07, OWASP-K8S-2025 K08
anp_case() {
  local case_name=$1 expected=$2 name=$3 peer=$4
  dry_run_rejection "$case_name" "$expected" '{
    "apiVersion": "networking.k8s.aws/v1alpha1", "kind": "ApplicationNetworkPolicy",
    "metadata": {"name": "'"$name"'", "namespace": "storefront"},
    "spec": {"podSelector": {}, "policyTypes": ["Egress"], "egress": [{"to": ['"$peer"']}]}
  }'
}
anp_case "an ApplicationNetworkPolicy with an ipBlock in a team namespace" \
  "Policy disallow-anp-ipblock failed: OWASP-K8S-2025 K07" anp-ipblock '{"ipBlock": {"cidr": "0.0.0.0/0"}}'
# `*` and `*.com` are the two shapes the CRD's own OpenAPI pattern on domainNames already refuses
# (live, 2026-12-12: the API server answered `The ApplicationNetworkPolicy "..." is invalid:
# spec.egress[0].to[0].domainNames[0]: Invalid value: ...` and Kyverno never saw the request). The
# pattern wants at least two labels after an optional `*.`. So these two cases record the schema's
# rejection under its own name, not Kyverno's message, which the policy still gives in the offline
# fixtures (restrict-anp-domain-names is defence in depth for them). Every other case here passes
# the pattern, and so must come from the named policy.
anp_case "an ApplicationNetworkPolicy with the domain name * in a team namespace (rejected by the CRD schema)" \
  'The ApplicationNetworkPolicy "anp-star" is invalid: spec.egress[0].to[0].domainNames[0]: Invalid value: "*"' anp-star '{"domainNames": ["*"]}'
anp_case "an ApplicationNetworkPolicy with the domain name *.com in a team namespace (rejected by the CRD schema)" \
  'The ApplicationNetworkPolicy "anp-star-com" is invalid: spec.egress[0].to[0].domainNames[0]: Invalid value: "*.com"' anp-star-com '{"domainNames": ["*.com"]}'
anp_case "an ApplicationNetworkPolicy with *.amazonaws.com in a team namespace" \
  "Policy restrict-anp-aws-endpoints failed: OWASP-K8S-2025 K08" anp-aws-wildcard '{"domainNames": ["*.amazonaws.com"]}'
anp_case "an ApplicationNetworkPolicy with an AWS host and no Pod Identity opt-in in a team namespace" \
  "Policy restrict-anp-aws-endpoints failed: OWASP-K8S-2025 K08" anp-aws-host '{"domainNames": ["dynamodb.eu-central-1.amazonaws.com"]}'
anp_case "an ApplicationNetworkPolicy named platform-egress in a team namespace" \
  "Policy disallow-anp-platform-name failed: OWASP-K8S-2025 K07" platform-egress '{"domainNames": ["api.example.com"]}'
# The mesh opt-out (#114; ADR 0011, "Istio ambient"): a pod of a team namespace that takes itself
# out of the mesh. It meets PSA `restricted` and the platform's pod policies, so that only the
# opt-out is objectionable (see the expected-text note above).
# Controls: OWASP-K8S-2025 K07
dry_run_rejection "a Pod that opts out of the mesh in a team namespace" "Policy disallow-mesh-opt-out failed: OWASP-K8S-2025 K07" '{
  "apiVersion": "v1", "kind": "Pod",
  "metadata": {"name": "mesh-opt-out", "namespace": "storefront", "labels": {"istio.io/dataplane-mode": "none"}},
  "spec": {
    "securityContext": {"runAsNonRoot": true, "runAsUser": 65535, "seccompProfile": {"type": "RuntimeDefault"}},
    "containers": [{"name": "app", "image": "registry.k8s.io/pause:3.10.1",
      "securityContext": {"allowPrivilegeEscalation": false, "capabilities": {"drop": ["ALL"]}}}]
  }
}'
jq -s 'sort_by(.case)' <<<"${dry_run_cases[*]}" | evidence_write kyverno/dry-run-rejections.json

# `kubectl logs` merges kube-bench's stderr into its stdout, so warnings can come before the
# report, which is one line of JSON (live on 2026-12-06 the log's first line was not JSON;
# presumably a warning about the Kubernetes version, which it cannot read without a service
# account token). The report is the line that starts with `{`.
kube_bench_logs=$(kubectl_session logs job/kube-bench -n "$kube_bench_namespace")
kube_bench_json=$(grep -m1 '^{' <<<"$kube_bench_logs" || true)
jq -e '[.Controls[]?.tests[]?.results[]?] | length > 0' <<<"$kube_bench_json" >/dev/null ||
  { echo "evidence.sh: kube-bench reported no checks; nothing was written for it." >&2; exit 1; }
jq '{
    benchmark: (.Controls[0] | {id, version, text}),
    totals: .Totals,
    checks: [.Controls[].tests[].results[] | {id: .test_number, title: .test_desc, status, scored, expected: .expected_result}]
  }' <<<"$kube_bench_json" | evidence_write kube-bench/eks-1.8.0-node.json

# The kubelet's live configuration, from the API server's node proxy (`/configz`), as the evidence
# behind kube-bench's verdicts, and against its 3.2.9 false positive: kube-bench wants the
# RotateKubeletServerCertificate feature gate set explicitly, while the kubelet has it on by
# default and the config sets serverTLSBootstrap. Dropped: the node's providerID, and maxPods and
# kubeReserved, which follow the instance type Auto Mode happened to pick.
kubelet_config_json=$(kubectl_session get --raw "/api/v1/nodes/$kube_bench_node/proxy/configz")
jq '.kubeletconfig | del(.providerID, .maxPods, .kubeReserved)' <<<"$kubelet_config_json" |
  evidence_write kube-bench/kubelet-config.json

# ── Network segmentation ────────────────────────────────────────────────────────────────────────
# Whether the platform's network rules hold on a running cluster, evidenced and not only configured
# (ADR 0011; OWASP-K8S-2025 K07; CIS-EKSAM-1.1.0 4.3.1, 4.3.2). It needs the `tenants` layer's two
# team namespaces, which start.sh builds, and runs while the probe's nodes stand, for the same
# reason as the scan above.
#
# - `evidence/kubectl/clusternetworkpolicies.json`: the platform's Admin rules, as the cluster
#   holds them (OpenTofu's and Flux's), and the NodeClass with `DefaultDeny` is the export above.
# - `evidence/kubectl/peerauthentications.json` and `authorizationpolicies.json`: the mesh's
#   configuration, as the cluster holds it: `STRICT` mTLS mesh-wide, and the allow-nothing policy
#   in each team namespace (the team's own `AuthorizationPolicy`s, once teams write them, appear
#   there too).
# - `evidence/network-policy/segmentation-probe.json`: a probe pod in `storefront`, meshed like
#   every pod of a team namespace, tries four calls the platform forbids, and each failure is
#   written next to the `DENY` lines the probe node's network policy agent logged for it. A fifth
#   entry opens the network layer for the cross-team call and shows the mesh refusing it.
# - `evidence/network-policy/admin-rule-ordering.json`: which of an Admin `Accept` and an Admin
#   `Deny` the agent evaluates first.
#
# Controls: CIS-EKSAM-1.1.0 4.3.1, CIS-EKSAM-1.1.0 4.3.2, OWASP-K8S-2025 K07
cnp_json=$(kubectl_session get clusternetworkpolicies.networking.k8s.aws -o json)
jq '[.items[] | select(.metadata.name | startswith("platform-")) | {apiVersion, kind, name: .metadata.name, spec}]
    | sort_by(.name)' <<<"$cnp_json" | evidence_write kubectl/clusternetworkpolicies.json

# The mesh's configuration (ADR 0011; OWASP-K8S-2025 K07): the `PeerAuthentication` that makes mTLS
# `STRICT`, and the `AuthorizationPolicy`s, of which the platform's allow-nothing one in each team
# namespace is what refuses an unlisted caller. Both kinds are exported in full across namespaces,
# trimmed to their identity and spec, so a diff shows a change of mode or of rules.
for resource in peerauthentications authorizationpolicies; do
  mesh_json=$(kubectl_session get "$resource.security.istio.io" --all-namespaces -o json)
  jq '[.items[] | {apiVersion, kind, namespace: .metadata.namespace, name: .metadata.name, spec}]
      | sort_by(.namespace, .name)' <<<"$mesh_json" | evidence_write "kubectl/$resource.json"
done

# The probe and its target are bare pods, one in each team namespace, on the `product` pool where
# team pods run (`session_restricted_pod`). The probe, the caller, runs curl's image
# (`session_curl_image`, pinned by digest, session-lib.sh). The target is the pause container, which listens on nothing: a call that reaches it is refused at once, one
# the policy drops times out, and that difference is what the verdicts below read. The agent
# identifies a bare pod by its namespace and the part of its name before the last hyphen
# (EKS user guide, networking/cni-network-policy.adoc), so the two names differ from every other
# pod's in their namespaces.
segmentation_probe_namespace=storefront
segmentation_target_namespace=payments
segmentation_probe_pod=netpol-probe
segmentation_target_pod=netpol-target
ordering_accept_policy=evidence-ordering-accept
ordering_deny_policy=evidence-ordering-deny
# The two pods and the ordering rules are deleted on every exit (the namespaces, and with them the
# node-debug pod, by delete_probe_namespace); the normal path deletes them at the end of this
# section.
delete_segmentation_objects() {
  kubectl_session delete clusternetworkpolicies.networking.k8s.aws "$ordering_accept_policy" "$ordering_deny_policy" --ignore-not-found &&
    kubectl_session delete pod "$segmentation_probe_pod" -n "$segmentation_probe_namespace" --ignore-not-found --wait=true --timeout=5m &&
    kubectl_session delete pod "$segmentation_target_pod" -n "$segmentation_target_namespace" --ignore-not-found --wait=true --timeout=5m
}

segmentation_started=1
{
  jq -n --argjson classification "$classification_labels" --arg netpol_namespace "$netpol_namespace" '{
    apiVersion: "v1", kind: "Namespace",
    metadata: {name: $netpol_namespace, labels: ({"pod-security.kubernetes.io/enforce": "privileged", "pod-security.kubernetes.io/enforce-version": "latest"} + $classification)}}'
  session_restricted_pod "$segmentation_probe_pod" "$segmentation_probe_namespace" "$session_curl_image" 100 '["sleep", "3600"]'
  session_restricted_pod "$segmentation_target_pod" "$segmentation_target_namespace" "$pause_image" 65535 null
} | jq -s '{apiVersion: "v1", kind: "List", items: .}' | kubectl_session apply -f -
kubectl_session wait --for=condition=Ready "pod/$segmentation_probe_pod" -n "$segmentation_probe_namespace" --timeout=10m
kubectl_session wait --for=condition=Ready "pod/$segmentation_target_pod" -n "$segmentation_target_namespace" --timeout=10m

probe_json=$(kubectl_session get pod "$segmentation_probe_pod" -n "$segmentation_probe_namespace" -o json)
probe_pod_ip=$(jq -er '.status.podIP' <<<"$probe_json")
probe_pod_node=$(jq -er '.spec.nodeName' <<<"$probe_json")
target_json=$(kubectl_session get pod "$segmentation_target_pod" -n "$segmentation_target_namespace" -o json)
target_pod_ip=$(jq -er '.status.podIP' <<<"$target_json")
# Both pods are meshed by their namespaces' enrolment, with no label of their own. istio-cni
# annotates a pod `ambient.istio.io/redirection: enabled` once it has set up the redirection to
# ztunnel (Istio docs, "Ambient traffic redirection"); a pod that started before istio-cni was
# ready on its node lacks it (ADR 0011, "New nodes"), and a probe that bypassed ztunnel would
# evidence the network layer alone, so the run stops instead.
for pod_json in "$probe_json" "$target_json"; do
  if [[ "$(jq -r '.metadata.annotations["ambient.istio.io/redirection"] // "absent"' <<<"$pod_json")" != enabled ]]; then
    echo "evidence.sh: the pod $(jq -r '.metadata.namespace + "/" + .metadata.name' <<<"$pod_json") is not redirected to ztunnel (no ambient.istio.io/redirection: enabled annotation), so the probe would not run meshed; nothing was written for the probe." >&2
    exit 1
  fi
done
# The platform namespace's pod is Kyverno's admission controller: it always runs, in a platform
# namespace, and listens on 9443 (platform/kyverno/networkpolicy.yaml).
kyverno_pod_ip=$(kubectl_session get pods -n kyverno -l app.kubernetes.io/component=admission-controller -o json | jq -er '.items[0].status.podIP')

# Each call is made from inside the probe pod with curl (`session_curl_exit`), whose exit status
# says what happened. A call is blocked when no response reached the probe, whichever way it
# failed; the code says which way, and the evidence records it:
#   28  a timeout: the network layer dropped the packet, the usual look of a blocked call;
#   7   a refused connection;
#   35, 52, 55, 56  a handshake that failed, an empty reply, a failed send, a failed receive: the
#       probe is meshed, so its own ztunnel may take the connection and then reset it, which a
#       blocked call can look like from inside the pod. Live (closing gate, 2026-12-12), the
#       mesh's `AuthorizationPolicy` refusal came as 56; 35, 52 and 55 were not seen, and stay
#       listed as the same kind of failure.
# Only an answer (exit 0, whatever its HTTP status) means the platform let the call through, and the
# run fails before it writes anything, as an admitted dry-run does. Exit 6, a failed name lookup,
# says nothing about the network (DNS being accepted everywhere should prevent it), nor does any
# code outside the list, so those fail the run too, with their own message.
blocked_exit_codes=" 7 28 35 52 55 56 "
# The network layer's drop alone. With the ordering experiment's Accept in place, a call that still
# gets this far was dropped by network policy; the rest of the blocked codes, a connection the
# probe's ztunnel took and then closed, are the mesh's refusal (see the ordering section).
network_drop_exit=28
curl_exit() {
  session_curl_exit "$segmentation_probe_pod" "$segmentation_probe_namespace" "$1"
}
call_names=() call_destinations=() call_ips=() call_ports=() call_net_ports=() call_exits=()
probe_call() {
  local name=$1 destination=$2 dest_ip=$3 port=$4 net_port=$5 url=$6 result
  result=$(curl_exit "$url")
  if [[ "$result" == 0 ]]; then
    echo "evidence.sh: the probe's '$name' unexpectedly succeeded (curl exit 0); the platform's network rules did not hold, so nothing was written for the probe." >&2
    exit 1
  elif [[ "$blocked_exit_codes" != *" $result "* ]]; then
    echo "evidence.sh: the probe's '$name' did not fail as a blocked call does (curl exit $result, not one of$blocked_exit_codes), so it says nothing about the network rules and nothing was written for the probe." >&2
    exit 1
  fi
  call_names+=("$name") call_destinations+=("$destination") call_ips+=("$dest_ip") call_ports+=("$port") call_net_ports+=("$net_port") call_exits+=("$result")
}
# The probe is meshed, which changes what the network layer sees of the first call only. A call to
# a pod that is in the mesh too leaves the probe's ztunnel as HBONE, to the target's port 15008
# (ADR 0011, "Port 15008"), so the agent drops a packet to 15008 and the app port 8080 never
# appears in its log; that is the port the call is attributed by (`networkPort` below). The other
# three go to destinations outside the mesh, which ztunnel passes through unchanged.
#
# The first call is the cross-team one: both namespaces are team namespaces, so the Admin `Deny`
# does not match it, and `platform-default-deny` is what drops it. The platform call is the Admin
# `Deny`'s. IMDS is out of any policy's reach anyway (Auto Mode fixes the hop limit at 1, ADR
# 0011), and `DefaultDeny` drops it first. The host has no rule at all: with no
# `ApplicationNetworkPolicy` anywhere, a name nobody allowed is as unreachable as any other. Its
# name lookup goes through ztunnel's DNS capture (the pod's DNS queries are redirected to ztunnel),
# and the call still gets as far as the dropped connection, not a failed lookup (curl exit 6).
probe_call "a call to a pod in another team namespace" "a pod in $segmentation_target_namespace" "$target_pod_ip" 8080 15008 "http://$target_pod_ip:8080/"
probe_call "a call to the instance metadata service" "169.254.169.254" 169.254.169.254 80 80 "http://169.254.169.254/latest/meta-data/"
probe_call "a call to a pod in a platform namespace" "the Kyverno admission controller in kyverno" "$kyverno_pod_ip" 9443 9443 "https://$kyverno_pod_ip:9443/"
probe_call "a call to a host no policy allows" "example.com" "" 443 443 "https://example.com/"

# The probe node's `DENY` lines, read with scripts/netpol-node-log.sh from a debug pod in the
# throwaway evidence namespace (PolicyException: platform/policies/exceptions/netpol-node-debug.yaml).
# A call is attributed to network policy (`refusedBy`) when the log holds a `DENY` from the probe's
# address on the port the network layer sees for it (`networkPort`: 15008 for the meshed call, the
# call's own port otherwise), to its address where the call names one (the host's address changes,
# so that call matches the port alone). A blocked call with no such line is recorded as not
# attributable and reported, but does not fail the run: the call did fail, and the evidence says
# it cannot say why. The lines are trimmed to protocol, port and verdict, and the addresses, which
# change every session, are left out (ADR 0010).
deny_lines=$(K8SHT_DEBUG_NAMESPACE=$netpol_namespace "$script_dir/netpol-node-log.sh" deny --json "$probe_pod_node" |
  jq -Rsc '[split("\n")[] | fromjson? | select(type == "object")]')
probe_results=()
for index in "${!call_names[@]}"; do
  probe_results+=("$(jq -n --arg call "${call_names[index]}" --arg destination "${call_destinations[index]}" \
    --arg dest "${call_ips[index]}" --argjson port "${call_ports[index]}" --argjson net_port "${call_net_ports[index]}" \
    --argjson exit "${call_exits[index]}" --arg src "$probe_pod_ip" --argjson denies "$deny_lines" '
      [$denies[] | select(."Src IP" == $src and ."Dest Port" == $net_port and ($dest == "" or ."Dest IP" == $dest))
        | {proto: .Proto, destPort: ."Dest Port", verdict: .Verdict}] | unique as $lines
      | {call: $call, destination: $destination, port: $port, networkPort: $net_port, curlExitCode: $exit, result: "blocked",
         refusedBy: "network policy", attributable: ($lines | length > 0), nodeDenyLines: $lines}')")
  if [[ "$(jq -r .attributable <<<"${probe_results[-1]}")" != true ]]; then
    echo "evidence.sh: the probe's '${call_names[index]}' failed but the node logged no DENY line for it, so the failure is not attributable to network policy (recorded as such in evidence/network-policy/segmentation-probe.json)." >&2
  fi
done

# ── Admin rule ordering ─────────────────────────────────────────────────────────────────────────
# ADR 0011 assumed, and the EKS user guide says ("Evaluation order": every `Deny` before any
# `Accept`, whatever the priorities), that the agent evaluates an Admin `Deny` first; the
# platform's rules are disjoint, so they do not depend on it. This observes it. Live (closing
# gate, 2026-12-12) the `Accept` won: priority alone decides, so the guide is wrong or outdated
# for this agent. Two throwaway
# rules match the same call, probe to target, which the probes' mesh carries as HBONE on TCP 15008
# (the target listens on nothing): an `Accept` at priority 5 (with the matching ingress rule,
# because the target's own `platform-default-deny` would otherwise drop the call after the
# `Accept`), and then a `Deny` at priority 6. The `Accept` alone must let the call through the
# network layer or the experiment shows nothing; then the target's ztunnel judges it, and the
# allow-nothing `AuthorizationPolicy` refuses it (curl exit other than 28: the connection is
# accepted by the probe's own ztunnel and then closed). With the `Deny` added, a call that times
# out again (28) means the `Deny` was evaluated first although its priority number is higher; a
# call still refused by the mesh means priority alone decides. A rule takes a moment to reach the
# node, so each phase polls up to 12 times; "priority alone" is therefore the answer only if the
# call was refused throughout.
#
# The first phase doubles as the mesh's evidence: the call is refused with the network layer
# open, so the only layer left to refuse it is the `AuthorizationPolicy`, and ztunnel's log on the
# target's node says so (the `policy rejection` line). That entry is appended to the probe's
# results, and the file is written here, after the phase, rather than with the four network
# entries: an Accept that lets nothing through shows nothing about the mesh either, and fails the
# run before anything is written.
#
# Controls: CIS-EKSAM-1.1.0 4.3.2, OWASP-K8S-2025 K07
poll_interval=${K8SHT_EVIDENCE_POLL_INTERVAL:-5}
ordering_url="http://$target_pod_ip:8080/"
ordering_policy() {
  jq -n --arg name "$1" --argjson priority "$2" --arg action "$3" --arg probe_namespace "$segmentation_probe_namespace" \
    --arg target_namespace "$segmentation_target_namespace" '
      def namespace($name): {namespaces: {matchLabels: {"kubernetes.io/metadata.name": $name}}};
      def ports: [{portNumber: {protocol: "TCP", port: 15008}}];
      {apiVersion: "v1", kind: "List", items: [
        {apiVersion: "networking.k8s.aws/v1alpha1", kind: "ClusterNetworkPolicy", metadata: {name: $name},
         spec: ({
           tier: "Admin",
           priority: $priority,
           subject: {namespaces: {matchExpressions: [{key: "kubernetes.io/metadata.name", operator: "In", values: [$probe_namespace, $target_namespace]}]}},
           egress: [{name: "ordering-egress", action: $action, to: [namespace($target_namespace)], ports: ports}]
         } + if $action == "Accept" then {ingress: [{name: "ordering-ingress", action: "Accept", from: [namespace($probe_namespace)]}]} else {} end)}]}'
}
ordering_policy "$ordering_accept_policy" 5 Accept | kubectl_session apply -f -
# Which exit code means which layer: `network_drop_exit` (28) is the network layer dropping the
# call; any other blocked code is the call passing the network layer and failing after it, in the
# mesh (the probe's ztunnel takes the connection, then the target's refuses it and the probe's
# closes it); 0 is a call nothing stopped, and any code outside the blocked list is no evidence.
accept_exit=$network_drop_exit
for ((attempt = 1; attempt <= 12; attempt++)); do
  accept_exit=$(curl_exit "$ordering_url")
  [[ "$accept_exit" != "$network_drop_exit" ]] && break
  sleep "$poll_interval"
done
if [[ "$accept_exit" == "$network_drop_exit" ]]; then
  echo "evidence.sh: the ordering experiment's Accept never let the probe reach the target, so it shows nothing about the order or about the mesh's refusal; nothing was written for either." >&2
  exit 1
elif [[ "$blocked_exit_codes" != *" $accept_exit "* ]]; then
  echo "evidence.sh: with the ordering experiment's Accept in place the call got through the network layer, but the mesh did not refuse it (curl exit $accept_exit, not one of$blocked_exit_codes), so it shows nothing about the mesh's refusal; nothing was written for either." >&2
  exit 1
fi

# ztunnel's access log, on every node (a DaemonSet in `istio-system`, a platform namespace that
# `kubectl logs` reaches through the kubelet, not the pod network): the inbound connection the
# target's ztunnel closed with `error="connection closed due to policy rejection: ..."`, between
# a source of `storefront` and a destination of `payments`. Names and namespaces only, no
# addresses (ADR 0010). `--tail=-1` because a selector's default is 10 lines per pod. A line takes
# a moment to appear, so it polls like the phases above. The line's exact field names are those
# of ztunnel's access log (Istio docs, "Observability"; unverified against this version, see
# test/fixtures/README.md), and the match is deliberately loose: `policy rejection` and the two
# namespaces, from the field or from the SPIFFE identity.
mesh_refusals='[]'
for ((attempt = 1; attempt <= 12; attempt++)); do
  mesh_refusals=$(kubectl_session logs -n istio-system -l app=ztunnel --tail=-1 --since=15m |
    jq -Rsc --arg src "$segmentation_probe_namespace" --arg dst "$segmentation_target_namespace" --arg dst_pod "$segmentation_target_pod" '
      [split("\n")[]
        | select(contains("policy rejection")
                 and test("src\\.namespace=\"?\($src)\"?( |$)|/ns/\($src)/")
                 and test("dst\\.namespace=\"?\($dst)\"?( |$)|dst\\.workload=\"?\($dst_pod)\"?( |$)|/ns/\($dst)/"))
        | {direction: ((capture("direction=\"?(?<d>[a-z]+)")? // {d: null}).d),
           error: ((capture("error=\"(?<e>[^\"]*)\"")? // {e: null}).e)}] | unique')
  [[ "$mesh_refusals" != '[]' ]] && break
  sleep "$poll_interval"
done
probe_results+=("$(jq -n --arg destination "a pod in $segmentation_target_namespace" --argjson exit "$accept_exit" --argjson lines "$mesh_refusals" '
  {call: "a call to a pod in another team namespace, with the network policy opened", destination: $destination,
   port: 8080, networkPort: 15008, curlExitCode: $exit, result: "refused", refusedBy: "mesh AuthorizationPolicy",
   attributable: ($lines | length > 0), ztunnelLines: $lines}')")
if [[ "$mesh_refusals" == '[]' ]]; then
  echo "evidence.sh: the probe's call with the network policy opened failed (curl exit $accept_exit) but ztunnel logged no policy rejection for it, so the failure is not attributable to the AuthorizationPolicy (recorded as such in evidence/network-policy/segmentation-probe.json)." >&2
fi
printf '%s\n' "${probe_results[@]}" | jq -s 'sort_by(.call)' | evidence_write network-policy/segmentation-probe.json
ordering_policy "$ordering_deny_policy" 6 Deny | kubectl_session apply -f -
deny_exit=$accept_exit
for ((attempt = 1; attempt <= 12; attempt++)); do
  sleep "$poll_interval"
  deny_exit=$(curl_exit "$ordering_url")
  [[ "$deny_exit" == "$network_drop_exit" ]] && break
done
jq -n --argjson accept_exit "$accept_exit" --argjson deny_exit "$deny_exit" --argjson drop "$network_drop_exit" '{
    case: "an Admin Accept at priority 5 and an Admin Deny at priority 6 match the same call",
    callWithAcceptAlone: {curlExitCode: $accept_exit, reached: ($accept_exit != $drop)},
    callWithBoth: {curlExitCode: $deny_exit, reached: ($deny_exit != $drop)},
    evaluatedFirst: (if $deny_exit == $drop then "Deny" else "Accept" end),
    reading: (if $deny_exit == $drop
      then "the Deny won although its priority number is higher: Deny rules are evaluated before Accept rules"
      else "the Accept won: priority alone decides, as the call still got through the network layer after every poll (the mesh refused it, as with the Accept alone)" end)
  }' | evidence_write network-policy/admin-rule-ordering.json

delete_segmentation_objects
segmentation_started=

delete_probe_namespace
probe_started=

# ── Manifest ────────────────────────────────────────────────────────────────────────────────────
# Freshness is visible, not enforced (ADR 0010). The commit is HEAD when the evidence is collected,
# taken to be the one the cluster was built from: start.sh and any apply run from the same tree.
# Each tool that produced a file above names its version here. `aws --version` prints
# `aws-cli/<version> Python/...`, `jq --version` prints `jq-<version>`, `kubescape version
# --format json` prints `{"version": "v<version>", ...}` (kubescape cmd/version/version.go) and
# `kubectl version --client -o json` prints `{"clientVersion": {"gitVersion": "v<version>"}}`.
collection_date=$(date -u +%Y-%m-%d)
commit=$(git -C "$repo_root" rev-parse HEAD)
aws_version=$(aws --version | sed -E 's|^aws-cli/([^ ]+).*|\1|')
jq_version=$(jq --version | sed 's/^jq-//')
kubescape_version=$(kubescape version --format json | jq -r '.version | ltrimstr("v")')
kubectl_version=$(kubectl version --client -o json | jq -r '.clientVersion.gitVersion | ltrimstr("v")')
jq -n --arg date "$collection_date" --arg commit "$commit" \
  --arg kubernetes "$(jq -r '.cluster.version' <<<"$cluster_json")" \
  --arg aws "$aws_version" --arg jq "$jq_version" \
  --arg kubescape "$kubescape_version" --arg kubectl "$kubectl_version" \
  --arg kube_bench "$kube_bench_version" '{
    collectionDate: $date,
    commit: $commit,
    kubernetesVersion: $kubernetes,
    tools: {"aws-cli": $aws, jq: $jq, kubescape: $kubescape, kubectl: $kubectl, "kube-bench": $kube_bench}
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
