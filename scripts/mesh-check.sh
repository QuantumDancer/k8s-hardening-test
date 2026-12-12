#!/usr/bin/env bash
# Usage: mesh-check.sh
#
# The two live checks of ADR 0011's "First-session checks" that the segmentation probe
# (scripts/evidence.sh) does not make, for a live phase on a running session (docs/session.md):
#
# 1. Kubelet probes pass for a meshed team pod under `DefaultDeny`, the namespace's
#    `platform-default-deny` and its allow-nothing `AuthorizationPolicy`. Ambient rewrites a probe's
#    source to 169.254.7.127, which `platform-mesh-probes` admits; without that policy the pod would
#    never become Ready. The check starts a pod with a readiness probe (a TCP probe on a port a
#    busybox `nc` loop listens on) in `storefront`, and waits for it to be Ready.
# 2. An FQDN egress policy works alongside ztunnel's DNS capture. A meshed pod's DNS queries are
#    redirected to ztunnel's DNS proxy, while Auto Mode's FQDN policy learns names from the node's
#    DNS proxy, so a name the pod resolved through ztunnel might never reach the allow list. The
#    check applies an `ApplicationNetworkPolicy` that opens example.com on 443 for that pod, and
#    expects the pod to reach example.com and not example.org (resolvable, and opened by nobody).
#
# It prints one `PASS` or `FAIL` line per check and exits 1 if any failed, so a live phase can
# copy the lines into the ticket and ADR 0011's first-session checks. It stands on the `tenants`
# layer (the namespace, its enrolment and its policies) and writes two objects, a pod and a policy
# in `storefront`, which it deletes again on every exit. It reads as the provisioner through the
# `k8sht` context (docs/session.md); `kubectl exec` goes through the API server and the kubelet,
# not the pod network, so network policy does not touch it.
#
# The image is the segmentation probe's (scripts/evidence.sh, pinned by digest, ADR 0008); keep the
# two in step. Whether its busybox has `nc` with `-l -p` is unverified: a pod that never becomes
# Ready for want of it would show as a FAIL of check 1, so look at the pod's log before blaming
# the mesh.
#
# Controls: OWASP-K8S-2025 K07, CIS-EKSAM-1.1.0 4.3.2
set -euo pipefail

script_dir=$(dirname "${BASH_SOURCE[0]}")
# shellcheck source=scripts/session-lib.sh
source "$script_dir/session-lib.sh"

namespace=storefront
pod=mesh-check
policy=mesh-check-fqdn
image=docker.io/curlimages/curl:8.24.0@sha256:7e4453d5b75226300a567e6b7b865d8c0da503d1550bbf5cd57849d69c8d9d4c
allowed_host=example.com
other_host=example.org
poll_interval=${K8SHT_MESH_CHECK_POLL_INTERVAL:-5}

kubectl_session() {
  kubectl --context "$session_cluster" "$@"
}

# Both objects go on every exit; a failed delete is not worth hiding the verdicts behind.
# shellcheck disable=SC2064 # the names are fixed now, deliberately
trap "kubectl --context $session_cluster delete applicationnetworkpolicies.networking.k8s.aws $policy -n $namespace --ignore-not-found >/dev/null || true; kubectl --context $session_cluster delete pod $pod -n $namespace --ignore-not-found --wait=true --timeout=2m >/dev/null || true" EXIT

failed=0
verdict() {
  local result=$1
  shift
  echo "$result: $*"
  [[ "$result" == PASS ]] || failed=1
}

# The pod: PSA `restricted`, run as the image's own user, with the readiness probe. The label is
# what the policy selects; the pod carries no mesh label, as no team pod may (disallow-mesh-opt-out).
kubectl_session apply -f - >/dev/null <<EOF
{
  "apiVersion": "v1", "kind": "List", "items": [
    {"apiVersion": "v1", "kind": "Pod",
     "metadata": {"name": "$pod", "namespace": "$namespace", "labels": {"app": "$pod"}},
     "spec": {
       "nodeSelector": {"karpenter.sh/nodepool": "product"},
       "automountServiceAccountToken": false,
       "securityContext": {"runAsNonRoot": true, "runAsUser": 100, "runAsGroup": 100, "seccompProfile": {"type": "RuntimeDefault"}},
       "containers": [{
         "name": "check", "image": "$image",
         "command": ["sh", "-c", "while true; do nc -l -p 8080 >/dev/null 2>&1; done"],
         "resources": {"requests": {"cpu": "10m", "memory": "16Mi"}, "limits": {"memory": "32Mi"}},
         "securityContext": {"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "capabilities": {"drop": ["ALL"]}},
         "readinessProbe": {"tcpSocket": {"port": 8080}, "periodSeconds": 2, "failureThreshold": 3}
       }]}},
    {"apiVersion": "networking.k8s.aws/v1alpha1", "kind": "ApplicationNetworkPolicy",
     "metadata": {"name": "$policy", "namespace": "$namespace"},
     "spec": {"podSelector": {"matchLabels": {"app": "$pod"}}, "policyTypes": ["Egress"],
              "egress": [{"to": [{"domainNames": ["$allowed_host"]}], "ports": [{"protocol": "TCP", "port": 443}]}]}}
  ]
}
EOF

# ── Check 1: kubelet probes ─────────────────────────────────────────────────────────────────────
# Ready means the kubelet's probe got through `platform-default-deny` (via `platform-mesh-probes`)
# and ztunnel's `AuthorizationPolicy` check, which a probe is exempt from. The redirection annotation
# is what shows the pod is meshed at all: an unmeshed pod would pass for the wrong reason.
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

# ── Check 2: an FQDN policy beside ztunnel's DNS capture ────────────────────────────────────────
# The opened host answers (any HTTP status: curl's exit 0) and the other times out (28, a dropped
# packet, not 6, a failed lookup: a failed lookup would mean the DNS capture, not the policy,
# stopped it). A policy takes a moment to reach the node, and the node learns an address only from
# a lookup it sees, so each side polls up to 12 times.
curl_exit() {
  local result=0
  kubectl_session exec "$pod" -n "$namespace" -- curl -sS -o /dev/null --max-time 5 "https://$1/" >/dev/null 2>&1 || result=$?
  echo "$result"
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
