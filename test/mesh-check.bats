#!/usr/bin/env bats
# Stub, not recorded: every kubectl answer below (`wait`, the pod's annotation, curl's exit status per
# host) is hand-written. The live run of 2026-12-23 (ADR 0011, "First-session checks") kept the
# script's own output only, both checks passing; capture the kubectl answers at the next session.
#
# Controls: OWASP-K8S-2025 K07

bats_require_minimum_version 1.5.0

setup() {
  cd "$BATS_TEST_DIRNAME/.." || exit
  export CALLS="$BATS_TEST_TMPDIR/calls" K8SHT_MESH_CHECK_POLL_INTERVAL=0
  mkdir -p "$BATS_TEST_TMPDIR/bin"
  cat >"$BATS_TEST_TMPDIR/bin/kubectl" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$CALLS"
[[ "$1 $2" == "--context k8sht" ]] || { echo "kubectl stub: not the k8sht context: $*" >&2; exit 1; }
shift 2
case "$1" in
  apply) cat >"$BATS_TEST_TMPDIR/applied.json" ;;
  wait) [[ -z "${STUB_NOT_READY:-}" ]] ;;
  get) jq -n --arg annotation "${STUB_REDIRECTION:-enabled}" '{metadata: {annotations: {"ambient.istio.io/redirection": $annotation}}}' ;;
  exec)
    url="${*: -1}"
    case "$url" in
      *example.com*) exit "${STUB_ALLOWED_EXIT:-0}" ;;
      *example.org*) exit "${STUB_OTHER_EXIT:-28}" ;;
    esac
    exit 1 ;;
  delete) ;;
  *) echo "kubectl stub: unexpected call: $*" >&2; exit 1 ;;
esac
EOF
  chmod +x "$BATS_TEST_TMPDIR/bin/kubectl"
  PATH="$BATS_TEST_TMPDIR/bin:$PATH"
}

@test "a meshed pod that becomes Ready and an FQDN policy that holds pass both checks" {
  run scripts/mesh-check.sh
  ((status == 0))
  [[ "$output" == *"PASS: a meshed team pod became Ready"* ]]
  [[ "$output" == *"PASS: an FQDN egress policy works alongside ztunnel's DNS capture"* ]]
}

@test "the pod meets PSA restricted, carries no mesh label and has a readiness probe; the policy selects it and opens one host" {
  run scripts/mesh-check.sh
  ((status == 0))
  local applied="$BATS_TEST_TMPDIR/applied.json"
  jq -e '.items[] | select(.kind == "Pod")
    | .spec.securityContext.runAsNonRoot == true
      and (.metadata.labels | has("istio.io/dataplane-mode") | not)
      and .spec.containers[0].securityContext.allowPrivilegeEscalation == false
      and .spec.containers[0].readinessProbe.tcpSocket.port == 8080
      and .spec.securityContext.runAsUser == 65532' "$applied" >/dev/null
  [[ "$(jq -r '.items[] | select(.kind == "Pod") | .spec.containers[0].image' "$applied")" == "$(<teams/toolbox-image)" ]]
  [[ "$(jq -c '.items[] | select(.kind == "ApplicationNetworkPolicy") | [.metadata.name, .spec.podSelector.matchLabels, .spec.egress[0].to[0].domainNames]' "$applied")" == \
    '["mesh-check-fqdn",{"app":"mesh-check"},["example.com"]]' ]]
  # Neither name starts with the platform's prefix, which a team policy may not use.
  [[ "$(jq -r '.items[].metadata.name' "$applied")" != *platform-* ]]
}

@test "the pod runs as a token-less ServiceAccount of its own, applied before it and deleted on exit" {
  run scripts/mesh-check.sh
  ((status == 0))
  local applied="$BATS_TEST_TMPDIR/applied.json"
  [[ "$(jq -c '[.items[] | .kind][:2]' "$applied")" == '["ServiceAccount","Pod"]' ]]
  [[ "$(jq -c '.items[0] | [.metadata.name, .metadata.namespace, .automountServiceAccountToken]' "$applied")" == '["mesh-check","storefront",false]' ]]
  [[ "$(jq -r '.items[1].spec.serviceAccountName' "$applied")" == mesh-check ]]
  grep -q -- 'delete serviceaccount mesh-check -n storefront' "$CALLS"
}

@test "a pod that never becomes Ready fails the probe check, skips the FQDN check, and is still deleted" {
  STUB_NOT_READY=1 run scripts/mesh-check.sh
  ((status == 1))
  [[ "$output" == *"FAIL: the pod never became Ready"* ]]
  [[ "$output" == *"the FQDN check needs a running pod"* ]]
  grep -q -- 'delete pod mesh-check -n storefront' "$CALLS"
  grep -q -- 'delete applicationnetworkpolicies.networking.k8s.aws mesh-check-fqdn -n storefront' "$CALLS"
}

@test "a Ready pod that istio-cni did not redirect fails: it would pass the probe check for the wrong reason" {
  STUB_REDIRECTION=absent run scripts/mesh-check.sh
  ((status == 1))
  [[ "$output" == *"FAIL: the pod became Ready but is not meshed"* ]]
}

@test "an opened host the meshed pod cannot reach fails the FQDN check, and says which curl exit" {
  STUB_ALLOWED_EXIT=28 run scripts/mesh-check.sh
  ((status == 1))
  [[ "$output" == *"PASS: a meshed team pod became Ready"* ]]
  [[ "$output" == *"FAIL: the FQDN policy opened example.com but the meshed pod could not reach it (curl exit 28"* ]]
}

@test "a host nobody opened that is reachable fails the FQDN check" {
  STUB_OTHER_EXIT=0 run scripts/mesh-check.sh
  ((status == 1))
  [[ "$output" == *"FAIL: example.org was not dropped (curl exit 0)"* ]]
}

@test "a failed name lookup is not taken for a drop" {
  STUB_OTHER_EXIT=6 run scripts/mesh-check.sh
  ((status == 1))
  [[ "$output" == *"FAIL: example.org was not dropped (curl exit 6)"* ]]
}
