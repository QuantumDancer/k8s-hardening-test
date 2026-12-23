#!/usr/bin/env bats
# shellcheck disable=SC2031 # the harness prepares the default run in a subshell, on purpose
bats_require_minimum_version 1.5.0

# shellcheck source=test/evidence-harness.sh
source "$BATS_TEST_DIRNAME/evidence-harness.sh"

setup_file() {
  # Rendered here, while `kubectl` is still the real one.
  local layer
  for layer in "$BATS_TEST_DIRNAME"/../platform/*/; do
    kubectl kustomize "$layer"
    echo ---
  done | yq -o=json 'select(.kind == "Namespace" or .kind == "LimitRange")' | jq -s . >"$BATS_FILE_TMPDIR/platform-objects.json"
  share_default_run
}

# The Job must run under the 4.2.x policies as shipped: the only one it breaks is host PID, which
# the policy exemption excuses. The Pod the Job controller would create is derived from the
# Job's template, as the controller does.
@test "the kube-bench Job and its Pod are admitted by the 4.2.x policies with the kube-bench exemption" {
  default_run
  ((status == 0))
  jq -c '.items[] | select(.kind == "Job")' "$KUBECTL_APPLIED" |
    jq -s '{apiVersion: "v1", kind: "List", items: [.[0], (.[0] | {apiVersion: "v1", kind: "Pod", metadata: {name: "kube-bench-x7k2p", namespace: .metadata.namespace, ownerReferences: [{apiVersion: "batch/v1", kind: "Job", name: "kube-bench", uid: "u1"}]}, spec: .spec.template.spec})]}' \
      >"$BATS_TEST_TMPDIR/job-and-pod.json"
  local -a policies=()
  local file
  for file in "$BATS_TEST_DIRNAME"/../platform/policies/{disallow-privileged-containers,disallow-host-pid,disallow-host-ipc,disallow-host-network,require-no-privilege-escalation}.yaml; do
    policies+=("$file")
  done
  run kyverno apply "${policies[@]}" --exceptions "$BATS_TEST_DIRNAME/../platform/policies/exceptions/kube-bench-host-pid.yaml" \
    --resource "$BATS_TEST_TMPDIR/job-and-pod.json" --remove-color
  ((status == 0))
  [[ "$output" == *"fail: 0, warn: 0, error: 0, skip: 2"* ]]
}

@test "the probe's, kube-bench's, the network and the flux-web evidence namespaces are admitted by require-namespace-psa-level and the classification policy" {
  default_run
  ((status == 0))
  jq -c '.items[] | select(.kind == "Namespace")' "$KUBECTL_APPLIED" | jq -s '{apiVersion: "v1", kind: "List", items: .}' >"$BATS_TEST_TMPDIR/namespaces.json"
  [[ "$(jq '.items | length' "$BATS_TEST_TMPDIR/namespaces.json")" -eq 4 ]]
  run kyverno apply "$BATS_TEST_DIRNAME/../platform/policies/require-namespace-psa-level.yaml" "$BATS_TEST_DIRNAME/../platform/policies/require-namespace-classification.yaml" \
    --resource "$BATS_TEST_TMPDIR/namespaces.json" --remove-color
  ((status == 0))
  [[ "$output" == *"pass: 8, fail: 0"* ]]
}

# Every object the run creates or dry-runs, judged by all shipped policies and exceptions. A policy
# added later that also hits a probe fails here, not in a live run, as happened in increment 6. What
# the API server fills in, and the policies read, is added: the namespace name label and a pod
# template's `metadata`.
judge_probes() {
  jq --slurpfile created <(jq -c '.items[] | select(.kind == "Namespace")' "$KUBECTL_APPLIED") '
    {apiVersion: "cli.kyverno.io/v1alpha1", kind: "Value", metadata: {name: "values"},
     namespaces: [(.[] | select(.kind == "Namespace")), $created[]
       | {apiVersion, kind, metadata: {name: .metadata.name,
          labels: (.metadata.labels + {"kubernetes.io/metadata.name": .metadata.name})}}]}' \
    "$BATS_FILE_TMPDIR/platform-objects.json" >"$BATS_TEST_TMPDIR/namespaces.json"
  jq -s '{apiVersion: "v1", kind: "List", items: map(if .spec.template then .spec.template.metadata += {} else . end)}' \
    >"$BATS_TEST_TMPDIR/probes.json"
  local file
  local -a arguments=()
  for file in "$BATS_TEST_DIRNAME"/../platform/policies/*.yaml; do
    [[ "$file" == */kustomization.yaml ]] || grep -q '^kind: ImageValidatingPolicy$' "$file" || arguments+=("$file")
  done
  for file in "$BATS_TEST_DIRNAME"/../platform/policies/exceptions/*.yaml; do
    arguments+=(--exceptions "$file")
  done
  run kyverno apply "${arguments[@]}" --resource "$BATS_TEST_TMPDIR/probes.json" \
    --values-file "$BATS_TEST_TMPDIR/namespaces.json" --remove-color
  echo "$output"
  [[ "$output" == *"to $(jq '.items | length' "$BATS_TEST_TMPDIR/probes.json") resource(s)"* && "$output" == *"error: 0"* ]]
}

@test "every object the run creates is admitted by every platform policy" {
  default_run
  jq -c '.items[]' "$KUBECTL_APPLIED" >"$BATS_TEST_TMPDIR/applied.jsonl"
  [[ -s "$BATS_TEST_TMPDIR/applied.jsonl" ]]
  judge_probes <"$BATS_TEST_TMPDIR/applied.jsonl"
  [[ "$output" == *"fail: 0"* ]]
}

@test "every object scripts/mesh-check.sh creates is admitted by every platform policy" {
  STUB_REACH=example.com K8SHT_MESH_CHECK_POLL_INTERVAL=0 run "$BATS_TEST_DIRNAME/../scripts/mesh-check.sh"
  echo "$output"
  ((status == 0))
  jq -c '.items[]' "$KUBECTL_APPLIED" >"$BATS_TEST_TMPDIR/applied.jsonl"
  judge_probes <"$BATS_TEST_TMPDIR/applied.jsonl"
  [[ "$output" == *"fail: 0"* ]]
}

# The API server stops at the first webhook that denies, so a case two policies reject may name the
# wrong one. The cases PSA or a CRD schema refuses never reach Kyverno and are left out.
@test "every dry-run Kyverno is to reject is rejected by the policy it demonstrates and by no other" {
  default_run
  local object rejection expected=()
  while IFS= read -r object; do
    rejection="$CANNED/rejection-$(jq -r '"\(.kind)-\(.metadata.name)"' <<<"$object").txt"
    [[ "$(<"$rejection")" =~ Policy\ ([a-z-]+)\ failed ]] || continue
    printf '%s\n' "$object" >>"$BATS_TEST_TMPDIR/dry-runs.jsonl"
    [[ "$(jq -r .metadata.name <<<"$object")" != untagged-image-probe ]] ||
      expected+=("restrict-team-image-repositories storefront/Deployment/untagged-image-probe")
    # An image policy needs the registry; its untagged answer's other refuser is checked above.
    [[ ${BASH_REMATCH[1]} != require-team-image-* ]] || continue
    expected+=("${BASH_REMATCH[1]} $(jq -r '"\(.metadata.namespace // "")/\(.kind)/\(.metadata.name)"' <<<"$object")")
  done <"$KUBECTL_DRY_RUNS"
  ((${#expected[@]} >= 16))
  judge_probes <"$BATS_TEST_TMPDIR/dry-runs.jsonl"
  diff <(printf '%s\n' "${expected[@]}" | sort) \
    <(sed -nE 's/^policy ([^ ]+) -> resource ([^ ]+) failed:$/\1 \2/p' <<<"$output" | sort)
}

# LimitRange and ResourceQuota judge bare Pods before any webhook, so a dry-run Pod outside the
# bounds would never show Kyverno's answer (seen live in increment 6). Kyverno's CLI knows neither.
@test "every bare Pod in a team namespace sets what the quota asks for, within the platform LimitRange" {
  default_run
  { jq -c '.items[]' "$KUBECTL_APPLIED"; cat "$KUBECTL_DRY_RUNS"; } |
    jq -s --slurpfile platform "$BATS_FILE_TMPDIR/platform-objects.json" '
      def quantity: capture("^(?<n>[0-9.]+)(?<unit>m|Ki|Mi|Gi|)$")
        | (.n | tonumber) * ({"": 1, m: 0.001, Ki: 1024, Mi: 1048576, Gi: 1073741824}[.unit]);
      ($platform[0] | map(select(.kind == "LimitRange"))) as $ranges
      | [.[] | select(.kind == "Pod" and (.metadata.namespace | IN($ranges[].metadata.namespace)))
        | . as $pod
        | $ranges[] | select(.metadata.namespace == $pod.metadata.namespace) | .spec.limits[] | select(.type == "Pod") as $limit
        | def total($kind; $resource): [$pod.spec.containers[].resources[$kind][$resource] // "0" | quantity] | add;
          {pod: "\($pod.metadata.namespace)/\($pod.metadata.name)",
           fits: (all($pod.spec.containers[].resources; .requests.cpu and .requests.memory and .limits.memory)
             and all($limit.min | to_entries[]; total("requests"; .key) >= (.value | quantity))
             and all($limit.max | to_entries[]; total("limits"; .key) <= (.value | quantity)))}]' >"$BATS_TEST_TMPDIR/fits.json"
  cat "$BATS_TEST_TMPDIR/fits.json"
  jq -e 'length >= 1 and all(.[]; .fits)' "$BATS_TEST_TMPDIR/fits.json"
}
