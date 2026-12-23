#!/usr/bin/env bash
# The two live checks of ADR 0011's "First-session checks" that the segmentation probe
# (scripts/evidence.sh) does not make, for a live phase on a running session (docs/session.md).
#
# 1. Ambient rewrites a kubelet probe's source to 169.254.7.127, which `platform-mesh-probes`
#    admits; without that policy the meshed pod would never become Ready.
# 2. A meshed pod's DNS queries are redirected to ztunnel's DNS proxy, while Auto Mode's FQDN
#    policy learns names from the node's DNS proxy, so a name the pod resolved through ztunnel
#    might never reach the allow list.
#
# `kubectl exec` goes through the API server and the kubelet, not the pod network, so network
# policy does not touch it. A pod that never becomes Ready would show as a FAIL of check 1, so look at
# the pod's log before blaming the mesh.
#
# Controls: OWASP-K8S-2025 K07, CIS-EKSAM-1.1.0 4.3.2
set -euo pipefail

script_dir=$(dirname "${BASH_SOURCE[0]}")
# shellcheck source=scripts/session-lib.sh
source "$script_dir/session-lib.sh"

namespace=storefront
pod=mesh-check
policy=mesh-check-fqdn
allowed_host=example.com
other_host=example.org
poll_interval=${K8SHT_MESH_CHECK_POLL_INTERVAL:-5}

# shellcheck disable=SC2329 # run by the trap
cleanup() {
  kubectl_session delete applicationnetworkpolicies.networking.k8s.aws "$policy" -n "$namespace" --ignore-not-found >/dev/null || true
  kubectl_session delete pod "$pod" -n "$namespace" --ignore-not-found --wait=true --timeout=2m >/dev/null || true
  kubectl_session delete serviceaccount "$pod" -n "$namespace" --ignore-not-found >/dev/null || true
}
trap cleanup EXIT

failed=0
verdict() {
  local result=$1
  shift
  echo "$result: $*"
  [[ "$result" == PASS ]] || failed=1
}

# Admission takes only the team's own images in storefront (restrict-team-image-repositories).
toolbox_image=$(<"$session_artifact_repo_root/teams/toolbox-image")

# No mesh label, and a ServiceAccount of its own: admission refuses a team pod otherwise.
{
  jq -n --arg name "$pod" --arg namespace "$namespace" \
    '{apiVersion: "v1", kind: "ServiceAccount", metadata: {name: $name, namespace: $namespace}, automountServiceAccountToken: false}'
  session_restricted_pod "$pod" "$namespace" "$toolbox_image" 65532 \
    '["sh", "-c", "while true; do nc -l -p 8080 >/dev/null 2>&1; done"]' \
    '{"readinessProbe": {"tcpSocket": {"port": 8080}, "periodSeconds": 2, "failureThreshold": 3}}' |
    jq --arg sa "$pod" '.spec.serviceAccountName = $sa'
  jq -n --arg name "$policy" --arg namespace "$namespace" --arg pod "$pod" --arg host "$allowed_host" '{
    apiVersion: "networking.k8s.aws/v1alpha1", kind: "ApplicationNetworkPolicy",
    metadata: {name: $name, namespace: $namespace},
    spec: {podSelector: {matchLabels: {app: $pod}}, policyTypes: ["Egress"],
           egress: [{to: [{domainNames: [$host]}], ports: [{protocol: "TCP", port: 443}]}]}}'
} | jq -s '{apiVersion: "v1", kind: "List", items: .}' | kubectl_session apply -f - >/dev/null

# The redirection annotation is what shows the pod is meshed at all: an unmeshed pod would pass
# for the wrong reason.
if kubectl_session wait --for=condition=Ready "pod/$pod" -n "$namespace" --timeout=3m >/dev/null; then
  redirection=$(kubectl_session get pod "$pod" -n "$namespace" -o json | jq -r '.metadata.annotations["ambient.istio.io/redirection"] // "absent"')
  if [[ "$redirection" == enabled ]]; then
    verdict PASS "a meshed team pod became Ready under platform-default-deny and the allow-nothing AuthorizationPolicy, so its kubelet probes got through (ambient.istio.io/redirection: enabled)"
  else
    verdict FAIL "the pod became Ready but is not meshed (ambient.istio.io/redirection: $redirection), so the probe check says nothing about the mesh"
  fi
else
  verdict FAIL "the pod never became Ready: its kubelet probe was dropped (is platform-mesh-probes applied, and does the agent admit 169.254.7.127?) or its nc listener did not start (see: kubectl --context $session_cluster logs $pod -n $namespace)"
  echo "FAIL: the FQDN check needs a running pod, so it did not run" >&2
  exit 1
fi

# Exit 0 is the opened host answering (any HTTP status); the other host must time out (28, a
# dropped packet, not 6, a failed lookup: a failed lookup would mean the DNS capture, not the
# policy, stopped it). A policy takes a moment to reach the node, and the node learns an address
# only from a lookup it sees, so each side polls up to 12 times.
curl_exit() {
  session_curl_exit "$pod" "$namespace" "https://$1/"
}
allowed_exit=28
for ((attempt = 1; attempt <= 12; attempt++)); do
  allowed_exit=$(curl_exit "$allowed_host")
  [[ "$allowed_exit" == 0 ]] && break
  sleep "$poll_interval"
done
other_exit=$(curl_exit "$other_host")
if [[ "$allowed_exit" == 0 && "$other_exit" == 28 ]]; then
  verdict PASS "an FQDN egress policy works alongside ztunnel's DNS capture: $allowed_host reached (curl exit 0), $other_host dropped (curl exit 28)"
elif [[ "$allowed_exit" != 0 ]]; then
  verdict FAIL "the FQDN policy opened $allowed_host but the meshed pod could not reach it (curl exit $allowed_exit; 28 is a drop, 6 a failed lookup), so ztunnel's DNS capture and the node's FQDN policy do not work together as they stand; compare with a pod outside the mesh before concluding"
else
  verdict FAIL "$other_host was not dropped (curl exit $other_exit), so the FQDN policy did not restrict the meshed pod to $allowed_host"
fi

exit "$failed"
