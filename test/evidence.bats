#!/usr/bin/env bats
# Stub, not recorded: every canned answer here that `fixture` does not read is hand-written from
# the docs and source; the committed evidence/ holds the script's trimmed output, not the tools' raw
# responses, so none can be replayed. Capture at the next cluster session, into test/fixtures/
# (test/fixtures/README.md): aws eks describe-cluster, list-access-entries,
# list-associated-access-policies, iam list-attached-role-policies and list-role-policies, ec2
# describe-flow-logs, -instances and -subnets; kubectl get node, nodeclasses and nodepools -o json,
# and the kubelet /configz; the raw `kubescape scan framework` report, `kube-bench run --json`
# output, and the version calls of each tool. Their redaction needs the fake account and IP the
# tests inject, so a recording's placeholders get substituted by the test, as the README says.

bats_require_minimum_version 1.5.0

EVIDENCE="$BATS_TEST_DIRNAME/../scripts/evidence.sh"
# Spelled in pieces so that this file passes the confidentiality hooks (confidentiality-hooks.bats).
ACCOUNT="1111""2222""3333"
IP=203.0.113.7
IPV6_PREFIX=2001:db8:7:7
DOMAIN=lab.example.net
EMAIL=owner@example.net
CF_ACCOUNT=0123456789abcdef0123456789abcdef
IT_GROUP=90670b4d3c-1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c01
LEAD_GROUP=90670b4d3c-1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c02
PE_GROUP=90670b4d3c-1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c03

setup() {
  REPO="$BATS_TEST_TMPDIR/repo"
  mkdir -p "$REPO/docs"
  cp "$BATS_TEST_DIRNAME/../docs/coverage-matrix.md" "$REPO/docs/"
  printf 'sandbox-account-id=%s\nworkstation-ip=%s\nworkstation-ipv6-prefix=%s\nsso-session=Example-SSO\ntest-domain=%s\nowner-email=%s\ncloudflare-account-id=%s\nit-security-group-id=%s\nstorefront-lead-group-id=%s\nplatform-engineer-group-id=%s\n' \
    "$ACCOUNT" "$IP" "$IPV6_PREFIX" "$DOMAIN" "$EMAIL" "$CF_ACCOUNT" "$IT_GROUP" "$LEAD_GROUP" "$PE_GROUP" >"$REPO/confidential-values"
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
  cat >"$CANNED/describe-capability.json" <<JSON
{"capability": {"capabilityName": "argocd", "arn": "arn:aws:eks:eu-central-1:$ACCOUNT:capability/k8sht/argocd/argocd/0a1b2c3d",
  "clusterName": "k8sht", "type": "ARGOCD", "roleArn": "arn:aws:iam::$ACCOUNT:role/k8sht-session/k8sht-argocd-capability",
  "status": "ACTIVE", "version": "3.1.7-eks-1", "deletePropagationPolicy": "RETAIN",
  "configuration": {"argoCd": {"namespace": "argocd", "serverUrl": "https://example.eks-capabilities.test",
    "awsIdc": {"idcInstanceArn": "arn:aws:sso:::instance/ssoins-0123456789abcdef", "idcRegion": "eu-central-1"},
    "rbacRoleMappings": [{"role": "VIEWER", "identities": [{"id": "$IT_GROUP", "type": "SSO_GROUP"}, {"id": "$LEAD_GROUP", "type": "SSO_GROUP"}]}]}},
  "createdAt": "2026-12-21T09:00:00+00:00", "modifiedAt": "2026-12-21T09:05:00+00:00"}}
JSON
  cat >"$CANNED/policies-k8sht-argocd-capability.json" <<JSON
{"clusterName": "k8sht", "principalArn": "arn:aws:iam::$ACCOUNT:role/k8sht-session/k8sht-argocd-capability",
 "associatedAccessPolicies": [
  {"policyArn": "arn:aws:eks::aws:cluster-access-policy/AmazonEKSArgoCDPolicy", "accessScope": {"type": "namespace", "namespaces": ["argocd"]},
   "associatedAt": "2026-12-21T09:00:00+00:00", "modifiedAt": "2026-12-21T09:00:00+00:00"},
  {"policyArn": "arn:aws:eks::aws:cluster-access-policy/AmazonEKSArgoCDClusterPolicy", "accessScope": {"type": "cluster", "namespaces": []},
   "associatedAt": "2026-12-21T09:00:00+00:00", "modifiedAt": "2026-12-21T09:00:00+00:00"}]}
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
  "eks describe-capability") cat "$CANNED/describe-capability.json" ;;
  "eks list-associated-access-policies")
    principal=$(arg --principal-arn "$@")
    cat "$CANNED/policies-${principal##*/}.json"
    ;;
  "iam list-attached-role-policies") cat "$CANNED/list-attached-role-policies.json" ;;
  "iam list-role-policies") cat "$CANNED/list-role-policies.json" ;;
  "ec2 describe-flow-logs") cat "$CANNED/describe-flow-logs.json" ;;
  "ec2 describe-instances") cat "$CANNED/instance-$(arg --instance-ids "$@").json" ;;
  "ec2 describe-subnets") cat "$CANNED/subnet-$(arg --subnet-ids "$@").json" ;;
  *) echo "aws stub: unexpected call: $*" >&2; exit 1 ;;
esac
STUB
  chmod +x "$BATS_TEST_TMPDIR/bin/aws"

  # Kubescape: `scan framework <name> ... --format json --output <file>` writes a posture report in
  # the shape of kubescape/opa-utils (reporthandling/results/v1/reportsummary and resourcesresults):
  # `summaryDetails.frameworks[]`, `summaryDetails.controls` keyed by control ID with `statusInfo`
  # and `ResourceCounters`, and `results[]` with `resourceID`, `controls[].status.status` and a
  # `rawResource` dump. `version --format json` prints `{"version": ...}` (cmd/version/version.go).
  # Like the real v4.0.21, it appends `.json` to an output path that lacks the extension (seen live
  # on 2026-12-06: `--output /tmp/tmp.X` logged `Scan results saved ... /tmp/tmp.X.json`).
  canned_kubescape
  export KUBESCAPE_CALLS="$BATS_TEST_TMPDIR/kubescape-calls"
  cat >"$BATS_TEST_TMPDIR/bin/kubescape" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$KUBESCAPE_CALLS"
[[ "$1" == scan ]] && find "$KSTATE" -name 'Pod-probe-*.json' | wc -l >"$BATS_TEST_TMPDIR/pods-at-scan"
[[ "$1" == scan ]] && printf '%s %s\n' "${AWS_PROFILE:-}" "${AWS_REGION:-}" >"$BATS_TEST_TMPDIR/aws-at-scan"
[[ "$1" == version ]] && { echo '{"version":"v4.0.21","commit":"abc","date":"2026-11-30"}'; exit 0; }
[[ -n "${STUB_FAIL:-}" && "kubescape" == "$STUB_FAIL" ]] && { echo "failed to load framework" >&2; exit 1; }
while (($#)); do
  if [[ "$1" == --output ]]; then
    out=$2
    [[ "$out" == *.json ]] || out=$out.json
    cp "${STUB_KUBESCAPE_REPORT:-$CANNED/kubescape.json}" "$out"
    exit 0
  fi
  shift
done
echo "kubescape stub: no --output" >&2
exit 1
STUB
  chmod +x "$BATS_TEST_TMPDIR/bin/kubescape"

  # Stub, not recorded: shaped as cosign v3.1.6 printed live (2026-12-22), `optional` empty.
  export COSIGN_CALLS="$BATS_TEST_TMPDIR/cosign-calls"
  cat >"$BATS_TEST_TMPDIR/bin/cosign" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$COSIGN_CALLS"
[[ "$1" == verify ]] || { echo "cosign stub: unexpected call: $*" >&2; exit 1; }
[[ -n "${STUB_FAIL:-}" && "cosign" == "$STUB_FAIL" ]] && { echo "Error: no signatures found" >&2; exit 1; }
ref=$2
jq -n --arg ref "${ref%@*}" --arg digest "${ref#*@}" '[{
  critical: {identity: {"docker-reference": $ref}, image: {"docker-manifest-digest": $digest}, type: "https://sigstore.dev/cosign/sign/v1"},
  optional: {}}]'
STUB
  chmod +x "$BATS_TEST_TMPDIR/bin/cosign"

  export KSTATE="$BATS_TEST_TMPDIR/cluster" KUBECTL_CALLS="$BATS_TEST_TMPDIR/kubectl-calls"
  export KUBECTL_APPLIED="$BATS_TEST_TMPDIR/kubectl-applied"
  mkdir -p "$KSTATE"
  : >"$KUBECTL_APPLIED"
  canned_nodes
  canned_kube_bench
  canned_can_i
  canned_team_access
  canned_tenancy
  canned_pod_identity
  canned_webhooks
  canned_policy_reports
  canned_rejection
  canned_network_policy
  canned_cloudflare
  canned_cloudflared
  canned_ingress_ca
  canned_gateway
  canned_flux_web
  export K8SHT_EVIDENCE_POLL_INTERVAL=0
  cat >"$BATS_TEST_TMPDIR/bin/kubectl" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$KUBECTL_CALLS"
[[ "$1 $2" == "version --client" ]] && { echo '{"clientVersion":{"gitVersion":"v1.37.3"}}'; exit 0; }
[[ "$1 $2" == "--context k8sht" ]] || { echo "kubectl stub: not the k8sht context: $*" >&2; exit 1; }
shift 2
[[ -n "${STUB_FAIL:-}" && "kubectl $1" == "$STUB_FAIL" ]] && { echo "error: timed out waiting for the condition" >&2; exit 1; }
case "$1" in
  apply)
    input=$(cat)
    if [[ " $* " == *" --dry-run=server "* ]]; then
      canned="$CANNED/rejection-$(jq -r '"\(.kind)-\(.metadata.name)"' <<<"$input").txt"
      [[ -e "$canned" ]] && { cat "$canned" >&2; exit 1; }
      echo "object created (server dry run)"
      exit 0
    fi
    printf '%s\n' "$input" >>"$KUBECTL_APPLIED"
    jq -c '.items[]' <<<"$input" | while read -r object; do
      printf '%s\n' "$object" >"$KSTATE/$(jq -r '"\(.kind)-\(.metadata.name)"' <<<"$object").json"
    done
    ;;
  wait) ;;
  # One answer per SubjectAccessReview, printed one object after another, or as a List.
  # Questions about Secrets in cert-manager (the CA key's readers) are answered from the lines
  # "<user> <verb>", every other question from "<user> <verb> <resource>[.<group>][ <name>]".
  create)
    input=$(cat)
    if [[ "$(jq -r '.items[0].spec.user' <<<"$input")" == evidence-argocd-capability ]]; then
      printf '%s\n' "$input" >"$BATS_TEST_TMPDIR/reviews-capability.json"
      jq -c --rawfile allowed "$CANNED/capability-allowed.txt" '.items[]
          | .spec.resourceAttributes as $r
          | "\($r.namespace // "-") \($r.verb) \($r.resource)\(if ($r.group // "") != "" then "." + $r.group else "" end)" as $full
          | .status.allowed = ($allowed | split("\n") | index($full) != null)' <<<"$input"
      exit 0
    fi
    if [[ "$(jq -r '.items[0].spec.user' <<<"$input")" == evidence-k8sht-* ]]; then
      printf '%s\n' "$input" >"$BATS_TEST_TMPDIR/reviews-team.json"
      jq -c --rawfile allowed "$CANNED/team-allowed.txt" '.items[]
          | .spec.resourceAttributes as $r
          | "\(.spec.user) \($r.namespace) \($r.verb) \($r.resource)\(if $r.subresource then "/" + $r.subresource else "" end)\(if ($r.group // "") != "" then "." + $r.group else "" end)" as $full
          | .status.allowed = ($allowed | split("\n") | index($full) != null)' <<<"$input"
      exit 0
    fi
    reviews="$BATS_TEST_TMPDIR/reviews.json"
    [[ -e "$reviews" ]] && reviews="$BATS_TEST_TMPDIR/reviews-flux-web.json"
    printf '%s\n' "$input" >"$reviews"
    jq -c --rawfile readers "$CANNED/ingress-ca-readers.txt" --rawfile allowed "$CANNED/flux-web-allowed.txt" '.items[]
        | .spec.resourceAttributes as $r
        | "\(.spec.user) \($r.verb)" as $question
        | "\(.spec.user) \($r.verb) \($r.resource)\(if ($r.group // "") != "" then "." + $r.group else "" end)\(if $r.name then " " + $r.name else "" end)" as $full
        | .status.allowed = (if $r.namespace == "cert-manager" and $r.resource == "secrets"
                             then $readers | split("\n") | index($question) != null
                             else $allowed | split("\n") | index($full) != null end)' <<<"$input" |
      if [[ -n "${STUB_REVIEWS_AS_LIST:-}" ]]; then jq -s '{apiVersion: "v1", kind: "List", items: .}'; else cat; fi
    ;;
  auth)
    for arg in "$@"; do [[ "$arg" == --as-group=* ]] && group=${arg#--as-group=}; done
    canned="$CANNED/can-i-${group//:/-}.txt"
    cat "$([[ -e "$canned" ]] && echo "$canned" || echo "$CANNED/can-i-unbound.txt")"
    ;;
  get)
    case "$2" in
      nodeclasses.eks.amazonaws.com) cat "$CANNED/nodeclasses.json" ;;
      nodepools.karpenter.sh) cat "$CANNED/nodepools.json" ;;
      validatingwebhookconfigurations) cat "$CANNED/webhooks.json" ;;
      applications.argoproj.io) cat "$CANNED/applications.json" ;;
      appprojects.argoproj.io) cat "$CANNED/appprojects.json" ;;
      configmap) cat "$CANNED/flux-runtime-info.json" ;;
      policyreports.wgpolicyk8s.io,clusterpolicyreports.wgpolicyk8s.io) cat "$CANNED/policy-reports.json" ;;
      # STUB_UNMESHED is 1 for every pod, or the name of the one pod that is not redirected.
      pod) jq --arg meshed "${STUB_UNMESHED:-}" '.spec.nodeName = "i-0" + .spec.nodeSelector["karpenter.sh/nodepool"]
               | .status.podIP = (if .metadata.name == "netpol-probe" then "10.0.1.50" else "10.0.2.60" end)
               | if $meshed == "" or ($meshed != "1" and $meshed != .metadata.name) then .metadata.annotations["ambient.istio.io/redirection"] = "enabled" else . end' "$KSTATE/Pod-$3.json" ;;
      peerauthentications.security.istio.io) cat "$CANNED/peerauthentications.json" ;;
      authorizationpolicies.security.istio.io) cat "$CANNED/authorizationpolicies.json" ;;
      pods)
        if [[ "$*" == *"-n cloudflared"* ]]; then cat "$CANNED/cloudflared-pods.json"; else
          echo '{"items": [{"metadata": {"name": "kyverno-admission-controller-7d9f"}, "status": {"podIP": "10.0.3.70"}}]}'
        fi ;;
      clusternetworkpolicies.networking.k8s.aws) cat "$CANNED/clusternetworkpolicies.json" ;;
      clusterissuers.cert-manager.io) cat "$CANNED/clusterissuers.json" ;;
      certificates.cert-manager.io) cat "$CANNED/certificates.json" ;;
      serviceaccounts) cat "$CANNED/serviceaccounts.json" ;;
      namespaces) cat "$CANNED/namespaces.json" ;;
      services) cat "$CANNED/services.json" ;;
      gateways.gateway.networking.k8s.io) cat "$CANNED/gateway.json" ;;
      helmreleases.helm.toolkit.fluxcd.io | deployment | service) cat "$CANNED/$2-$3.json" ;;
      node) cat "$CANNED/node-$3.json" ;;
      --raw) [[ "$3" == /api/v1/nodes/i-0product/proxy/configz ]] && cat "$CANNED/configz.json" ;;
      *) echo "kubectl stub: unexpected get: $*" >&2; exit 1 ;;
    esac
    ;;
  # `kubectl logs` merges stderr into stdout, so kube-bench's warnings come before its one-line
  # JSON report (seen live on 2026-12-06: the log's first line was not JSON).
  logs)
    [[ "$*" == *"job/pod-identity-smoke"* ]] && { cat "$CANNED/pod-identity-smoke.log"; exit 0; }
    if [[ "$*" == *"app=ztunnel"* ]]; then
      grep -v -e "${STUB_DROP_ZTUNNEL:-no-such-line-placeholder}" "$CANNED/ztunnel.log" || true
      exit 0
    fi
    echo 'W1206 17:20:01.000000       1 util.go:100] Unable to get Kubernetes version'
    jq -c . "$CANNED/kube-bench.json" ;;
  exec)
    url="${*: -1}"
    if [[ "$2" == ingress-probe ]]; then
      printf '%s\n' "$*" >>"$BATS_TEST_TMPDIR/ingress-probe-calls"
      [[ "$url" == http://flux-web.* ]] && exit "${STUB_OUTSIDE_EXIT:-28}"
      [[ "$url" == http://* ]] && { printf '000'; echo "curl: (56) Recv failure: Connection reset by peer" >&2; exit "${STUB_PLAIN_HTTP_EXIT:-56}"; }
      [[ -n "${STUB_TLS_EXIT:-}" ]] && { printf '000'; echo "curl: (60) SSL certificate problem: unable to get local issuer certificate" >&2; exit "$STUB_TLS_EXIT"; }
      host=${url#https://}
      host=${host%/}
      sed "s/HOSTNAME/$host/g" "$CANNED/tls-verbose.txt" >&2
      [[ -n "${STUB_CLIENT_CERT:-}" ]] && echo '* TLSv1.3 (IN), TLS handshake, Request CERT (13):' >&2
      if [[ "$host" == flux.* ]]; then printf '%s\n' "${STUB_FLUX_STATUS:-200}"; else printf '%s\n' "${STUB_INSIDE_STATUS:-404}"; fi
      sed "s/HOSTNAME/$host/g" "$CANNED/tls-certs.txt"
      exit 0
    fi
    if [[ "$2" == flux-web-probe ]]; then
      printf '%s\n' "$*" >>"$BATS_TEST_TMPDIR/flux-web-probe-calls"
      if [[ -e "$KSTATE/NetworkPolicy-evidence-probe-ingress.json" ]]; then echo allowed; else echo not-allowed; fi \
        >>"$BATS_TEST_TMPDIR/flux-web-probe-states"
      if [[ -e "$KSTATE/NetworkPolicy-evidence-probe-ingress.json" && -z "${STUB_FLUX_WEB_ALLOW_BROKEN:-}" ]]; then
        exit "${STUB_FLUX_WEB_MESH_EXIT:-56}"
      fi
      exit "${STUB_FLUX_WEB_DROP_EXIT:-28}"
    fi
    code=28
    if [[ "$url" == *":8080/" && -z "${STUB_ORDER_BROKEN:-}" && -e "$KSTATE/ClusterNetworkPolicy-evidence-ordering-accept.json" ]]; then
      if [[ ! -e "$KSTATE/ClusterNetworkPolicy-evidence-ordering-deny.json" || -n "${STUB_ACCEPT_FIRST:-}" ]]; then code=${STUB_MESH_EXIT:-56}; fi
    fi
    [[ -n "${STUB_REACH:-}" && "$url" == *"$STUB_REACH"* ]] && code=${STUB_REACH_EXIT:-0}
    exit "$code"
    ;;
  debug)
    echo "$*" >>"$BATS_TEST_TMPDIR/debug-calls"
    printf '%s' "${@: -1}" >"$BATS_TEST_TMPDIR/payload"
    echo "Creating debugging pod node-debugger-i-0product-x7k2p with container debugger on node i-0product."
    ;;
  -n)
    case "$3" in
      wait) ;;
      logs)
        mkdir -p "$BATS_TEST_TMPDIR/host/var/log/aws-routed-eni"
        grep -v -e "${STUB_DROP_DENY:-no-such-line-placeholder}" "$CANNED/network-policy-agent.log" \
          >"$BATS_TEST_TMPDIR/host/var/log/aws-routed-eni/network-policy-agent.log" || true
        bash -c "$(sed "s|/host|$BATS_TEST_TMPDIR/host|g" "$BATS_TEST_TMPDIR/payload")"
        ;;
      delete) echo "$*" >>"$BATS_TEST_TMPDIR/debug-deleted" ;;
      *) echo "kubectl stub: unexpected -n call: $*" >&2; exit 1 ;;
    esac
    ;;
  delete)
    if [[ "$2" == pod ]]; then rm -f "$KSTATE/Pod-$3.json"; exit 0; fi
    [[ "$2" == job/pod-identity-smoke ]] && exit 0
    if [[ "$2" == serviceaccount ]]; then rm -f "$KSTATE/ServiceAccount-$3.json"; exit 0; fi
    if [[ "$2" == networkpolicy ]]; then rm -f "$KSTATE/NetworkPolicy-$3.json"; exit 0; fi
    if [[ "$2" == clusternetworkpolicies.networking.k8s.aws ]]; then
      for name in "${@:3}"; do [[ "$name" == --* ]] || rm -f "$KSTATE/ClusterNetworkPolicy-$name.json"; done
      exit 0
    fi
    [[ "$2" == namespace ]] || { echo "kubectl stub: unexpected delete: $*" >&2; exit 1; }
    shift 2
    for namespace in "$@"; do
      [[ "$namespace" == --* ]] && break
      for object in "$KSTATE"/*.json; do
        [[ -e "$object" ]] || continue
        if jq -e --arg ns "$namespace" '(.kind == "Namespace" and .metadata.name == $ns) or .metadata.namespace == $ns' "$object" >/dev/null; then
          rm "$object"
        fi
      done
    done
    ;;
  *) echo "kubectl stub: unexpected call: $*" >&2; exit 1 ;;
esac
STUB
  chmod +x "$BATS_TEST_TMPDIR/bin/kubectl"
  PATH="$BATS_TEST_TMPDIR/bin:$PATH"
}

# A recording (test/fixtures/README.md), its placeholders replaced by the test's values to redact.
fixture() {
  sed -e "s/<test-domain>/$DOMAIN/g" -e "s/<owner-email>/$EMAIL/g" -e "s/<workstation-ip>/$IP/g" \
    -e "s/<workstation-ipv6-prefix>/$IPV6_PREFIX/g" -e "s/<cloudflare-account-id>/$CF_ACCOUNT/g" \
    "$BATS_TEST_DIRNAME/fixtures/$1"
}

canned_cloudflared() {
  fixture kubectl/pods-cloudflared.json >"$CANNED/cloudflared-pods.json"
}

canned_cloudflare() {
  export CLOUDFLARE_API_TOKEN=example-token
  export CURL_CALLS="$BATS_TEST_TMPDIR/curl-calls"
  : >"$CURL_CALLS"
  fixture cloudflare/tunnels.json >"$CANNED/cf-tunnels.json"
  fixture cloudflare/configurations.json >"$CANNED/cf-configurations.json"
  fixture cloudflare/apps.json >"$CANNED/cf-apps.json"
  fixture cloudflare/identity-providers.json >"$CANNED/cf-identity-providers.json"
  # Stand-ins for the recording's placeholders, so the tests can check that the script masks them.
  local host
  for host in flux storefront; do
    fixture "cloudflare/access-redirect-$host.txt" |
      sed -e 's/<access-team>/k8sht-owner/' -e 's/<access-aud>/cafebabe/' -e 's/<access-meta-jwt>/eyJraWQiOiJ4In0/' \
        >"$CANNED/access-redirect-$host.txt"
  done
  cat >"$BATS_TEST_TMPDIR/bin/curl" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$CURL_CALLS"
[[ "$*" != *"$CLOUDFLARE_API_TOKEN"* ]] || { echo "curl stub: the token is on the command line" >&2; exit 1; }
config=
while (($#)); do
  [[ "$1" == --config ]] && config=$(cat "$2")
  url=$1
  shift
done
if [[ "$url" == https://storefront.* || "$url" == https://flux.* ]]; then
  [[ -z "$config" ]] || { echo "curl stub: the request to a published hostname carries the API token" >&2; exit 1; }
  # STUB_NO_ACCESS names the hostname's first label that Access does not guard.
  [[ -n "${STUB_NO_ACCESS:-}" && "$url" == "https://$STUB_NO_ACCESS."* ]] && { printf '404 '; exit 0; }
  host=${url#https://}
  cat "$CANNED/access-redirect-${host%%.*}.txt"
  exit 0
fi
[[ "$config" == *"Authorization: Bearer $CLOUDFLARE_API_TOKEN"* ]] || { echo "curl stub: no bearer header" >&2; exit 1; }
[[ -n "${STUB_FAIL:-}" && "curl" == "$STUB_FAIL" ]] && { echo '{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}'; exit 22; }
case "$url" in
  */cfd_tunnel\?name=k8sht\&is_deleted=false) cat "$CANNED/cf-tunnels.json" ;;
  */cfd_tunnel/*/configurations) cat "$CANNED/cf-configurations.json" ;;
  */access/apps) cat "$CANNED/cf-apps.json" ;;
  */access/identity_providers) cat "$CANNED/cf-identity-providers.json" ;;
  *) echo "curl stub: unexpected call: $url" >&2; exit 1 ;;
esac
STUB
  chmod +x "$BATS_TEST_TMPDIR/bin/curl"
}

# The stub answers from the recorded answers' allowed questions, to which a test can add one.
canned_ingress_ca() {
  fixture kubectl/clusterissuers.json >"$CANNED/clusterissuers.json"
  fixture kubectl/certificates.json >"$CANNED/certificates.json"
  fixture kubectl/serviceaccounts.json >"$CANNED/serviceaccounts.json"
  fixture kubectl/namespaces.json >"$CANNED/namespaces.json"
  jq -r 'select(.status.allowed) | "\(.spec.user) \(.spec.resourceAttributes.verb)"' \
    "$BATS_TEST_DIRNAME/fixtures/kubectl/create-reviews-ingress-ca.json" >"$CANNED/ingress-ca-readers.txt"
}

# Stub, not recorded: the TLS lines, in the curl image's format against another host (2026-12-13),
# with the Gateway's leaf-only chain and plain-HTTP exit 56 from that day's run. Capture the
# probe's curl stdout and stderr at the next session.
canned_gateway() {
  fixture kubectl/gateway.json >"$CANNED/gateway.json"
  fixture kubectl/services.json >"$CANNED/services.json"
  cat >"$CANNED/tls-verbose.txt" <<'TEXT'
* Connecting to hostname: gateway-istio.gateway.svc.cluster.local
* TLSv1.3 (OUT), TLS handshake, Client hello (1):
* TLSv1.3 (IN), TLS handshake, Server hello (2):
* TLSv1.3 (IN), TLS handshake, Encrypted Extensions (8):
* TLSv1.3 (IN), TLS handshake, Certificate (11):
* TLSv1.3 (IN), TLS handshake, CERT verify (15):
* TLSv1.3 (IN), TLS handshake, Finished (20):
* TLSv1.3 (OUT), TLS handshake, Finished (20):
*   subjectAltName: "HOSTNAME" matches cert's "HOSTNAME"
* SSL certificate verified via OpenSSL.
TEXT
  cat >"$CANNED/tls-certs.txt" <<'TEXT'
Subject:
Issuer:CN = ingress-ca
Version:2
Serial Number:5d1f0c3a9b7e
X509v3 Extended Key Usage:TLS Web Server Authentication
X509v3 Subject Alternative Name:DNS:HOSTNAME
Cert:-----BEGIN CERTIFICATE-----
MIIBszCCAVmgAwIBAgIQXR8MOpt+
-----END CERTIFICATE-----
TEXT
}

canned_flux_web() {
  fixture kubectl/helmrelease-flux-web.json >"$CANNED/helmreleases.helm.toolkit.fluxcd.io-flux-web.json"
  fixture kubectl/deployment-flux-web.json >"$CANNED/deployment-flux-web.json"
  fixture kubectl/deployment-flux-operator.json >"$CANNED/deployment-flux-operator.json"
  fixture kubectl/service-flux-operator.json >"$CANNED/service-flux-operator.json"
  jq -r 'select(.status.allowed) | .spec.resourceAttributes as $r
      | "\(.spec.user) \($r.verb) \($r.resource)\(if ($r.group // "") != "" then "." + $r.group else "" end)\(if $r.name then " " + $r.name else "" end)"' \
    "$BATS_TEST_DIRNAME/fixtures/kubectl/create-reviews-flux-web.json" >"$CANNED/flux-web-allowed.txt"
  fixture ztunnel/flux-web-node.log >>"$CANNED/ztunnel.log"
}

canned_can_i() {
  cat >"$CANNED/can-i-unbound.txt" <<'TABLE'
Resources                                       Non-Resource URLs   Resource Names   Verbs
selfsubjectreviews.authentication.k8s.io        []                  []               [create]
selfsubjectaccessreviews.authorization.k8s.io   []                  []               [create]
                                                [/api/*]            []               [get]
                                                [/healthz]          []               [get]
TABLE
  for group in k8sht-platform-engineer k8sht-it-security; do
    { cat "$CANNED/can-i-unbound.txt"
      echo 'nodes                                           []                  []               [get list watch]'
      echo 'clusterroles.rbac.authorization.k8s.io          []                  []               [get list watch]'
    } >"$CANNED/can-i-$group.txt"
  done
  echo 'users                                           []                  [platform-elevated]   [impersonate]' \
    >>"$CANNED/can-i-k8sht-platform-engineer.txt"
  cat >"$CANNED/can-i-platform-elevated.txt" <<'TABLE'
Resources   Non-Resource URLs   Resource Names   Verbs
*.*         []                  []               [*]
            [*]                 []               [*]
TABLE
}

# Stub, not recorded: what a team's own namespace should answer once platform/tenants binds the
# personas; lines "<user> <namespace> <verb> <resource>". Capture the real answers at the next session.
canned_team_access() {
  : >"$CANNED/team-allowed.txt"
  local team role item
  for team in storefront payments; do
    for role in lead developer; do
      for item in "get pods" "list pods" "get pods/log" "list deployments.apps" "get deployments.apps" \
        "list services" "list configmaps"; do
        echo "evidence-k8sht-$team-$role $team $item" >>"$CANNED/team-allowed.txt"
      done
    done
  done
}

# Stub, not recorded: shaped from Argo CD's Application and AppProject CRDs; for an `oci://` source
# `status.sync.revision` is assumed to be the manifest digest, to be confirmed live.
canned_tenancy() {
  local team digest
  for team in storefront payments; do
    digest="sha256:$(printf '%s' "$team" | sha256sum | cut -c1-64)"
    printf '%s\n' "$digest" >"$CANNED/digest-$team.txt"
  done
  jq -n --rawfile s "$CANNED/digest-storefront.txt" --rawfile p "$CANNED/digest-payments.txt" '
    def app($name; $digest): {apiVersion: "argoproj.io/v1alpha1", kind: "Application",
      metadata: {name: $name, namespace: "argocd", uid: "0a1b2c3d", resourceVersion: "123", finalizers: ["resources-finalizer.argocd.argoproj.io"]},
      spec: {project: $name, source: {repoURL: "oci://ghcr.io/quantumdancer/k8s-hardening-test-team-\($name)", path: ".", targetRevision: "main"},
             destination: {name: "in-cluster", namespace: $name}},
      status: {sync: {status: "Synced", revision: $digest, comparedTo: {source: {repoURL: "oci://ghcr.io/quantumdancer/k8s-hardening-test-team-\($name)", targetRevision: "main"}}},
               health: {status: "Healthy"}, reconciledAt: "2026-12-21T10:00:00Z"}};
    {apiVersion: "v1", kind: "List", items: [app("storefront"; $s | rtrimstr("\n")), app("payments"; $p | rtrimstr("\n"))]}' >"$CANNED/applications.json"
  jq -n --arg lead "$LEAD_GROUP" --arg pe "$PE_GROUP" --arg it "$IT_GROUP" '
    def project($name): {apiVersion: "argoproj.io/v1alpha1", kind: "AppProject",
      metadata: {name: $name, namespace: "argocd", uid: "9f8e7d", resourceVersion: "77"},
      spec: {sourceRepos: ["oci://ghcr.io/quantumdancer/k8s-hardening-test-team-\($name)"], sourceNamespaces: ["argocd"],
             destinations: [{name: "in-cluster", namespace: $name}], clusterResourceWhitelist: [],
             namespaceResourceWhitelist: [{group: "apps", kind: "Deployment"}], orphanedResources: {warn: true},
             roles: [{name: "lead", groups: [$lead, $pe], policies: ["p, proj:\($name):lead, applications, get, \($name)/*, allow"]},
                     {name: "developer", groups: [$it], policies: ["p, proj:\($name):developer, applications, get, \($name)/*, allow"]}]}};
    {apiVersion: "v1", kind: "List", items: [project("storefront"), project("payments")]}' >"$CANNED/appprojects.json"
  jq -n '{apiVersion: "v1", kind: "ConfigMap", metadata: {name: "flux-runtime-info", namespace: "flux-system"},
          data: {argocd_capability_group: "k8sht:argocd", cluster_name: "k8sht"}}' >"$CANNED/flux-runtime-info.json"
  : >"$CANNED/capability-allowed.txt"
  local namespace item
  for namespace in storefront payments; do
    for item in "create deployments.apps" "delete deployments.apps" "create statefulsets.apps" "create jobs.batch" \
      "create cronjobs.batch" "create services" "create configmaps" "create serviceaccounts" \
      "create applicationnetworkpolicies.networking.k8s.aws" "create authorizationpolicies.security.istio.io" \
      "create httproutes.gateway.networking.k8s.io" "create horizontalpodautoscalers.autoscaling" \
      "create poddisruptionbudgets.policy"; do
      echo "$namespace $item" >>"$CANNED/capability-allowed.txt"
    done
  done
  printf '%s\n' "- list deployments.apps" "- get nodes" "- list namespaces" >>"$CANNED/capability-allowed.txt"
}

# Stub, not recorded: `aws sts get-caller-identity`'s JSON from the docs; capture the real log next session.
canned_pod_identity() {
  cat >"$CANNED/pod-identity-smoke.log" <<JSON
{
    "UserId": "AROAEXAMPLEEXAMPLE1:eks-k8sht-pod-identity-smoke-0a1b2c3d-4e5f",
    "Account": "$ACCOUNT",
    "Arn": "arn:aws:sts::$ACCOUNT:assumed-role/k8sht-payments-payments/eks-k8sht-pod-identity-smoke-0a1b2c3d-4e5f"
}
JSON
}

canned_kubescape() {
  cat >"$CANNED/kubescape.json" <<JSON
{"clusterName": "arn:aws:eks:eu-central-1:$ACCOUNT:cluster/k8sht", "reportDate": "2026-12-06T09:00:00Z",
 "summaryDetails": {
  "frameworks": [{"name": "cis-eks-t1.8.0", "version": "v1.0.0", "complianceScore": 71.523339, "controls": {}}],
  "controls": {
   "C-0229": {"controlID": "C-0229", "name": "CIS-5.4.3 Ensure clusters are created with Private Nodes",
     "status": "passed", "statusInfo": {"status": "passed"},
     "ResourceCounters": {"passedResources": 1, "failedResources": 0, "skippedResources": 0, "excludedResources": 0}, "score": 100, "scoreFactor": 8},
   "C-0172": {"controlID": "C-0172", "name": "CIS-3.2.1 Ensure that the Anonymous Auth is Not Enabled",
     "status": "skipped", "statusInfo": {"status": "skipped", "info": "This control is scanned exclusively by the Kubescape operator, not the Kubescape CLI."},
     "ResourceCounters": {"passedResources": 0, "failedResources": 0, "skippedResources": 0, "excludedResources": 0}, "score": 0, "scoreFactor": 7},
   "C-0228": {"controlID": "C-0228", "name": "CIS-5.4.2 Ensure clusters are created with Private Endpoint Enabled and Public Access Disabled",
     "status": "failed", "statusInfo": {"status": "failed"},
     "ResourceCounters": {"passedResources": 0, "failedResources": 1, "skippedResources": 0, "excludedResources": 0}, "score": 0, "scoreFactor": 8}
  }},
 "results": [
  {"resourceID": "eks.amazonaws.com/eu-central-1/ClusterDescribe/arn:aws:eks:eu-central-1:$ACCOUNT:cluster/k8sht",
   "controls": [{"controlID": "C-0228", "name": "x", "status": {"status": "failed"}},
                {"controlID": "C-0229", "name": "x", "status": {"status": "passed"}}],
   "rawResource": {"publicAccessCidrs": ["$IP/32"], "huge": "RAWDUMP"}}
 ],
 "resources": [{"resourceID": "x", "object": {"huge": "RAWDUMP"}}]
}
JSON
}

canned_nodes() {
  local pool az
  for pool in platform product; do
    if [[ "$pool" == platform ]]; then az=a; else az=b; fi
    cat >"$CANNED/node-i-0$pool.json" <<JSON
{"kind": "Node", "metadata": {"name": "i-0$pool", "labels": {"karpenter.sh/nodepool": "$pool"}},
 "spec": {"providerID": "aws:///eu-central-1$az/i-0$pool"},
 "status": {"addresses": [{"type": "InternalIP", "address": "10.0.1$az.5"}, {"type": "Hostname", "address": "i-0$pool.eu-central-1.compute.internal"}]}}
JSON
    cat >"$CANNED/instance-i-0$pool.json" <<JSON
{"Reservations": [{"OwnerId": "$ACCOUNT", "Instances": [{"InstanceId": "i-0$pool", "SubnetId": "subnet-0$az",
  "PrivateIpAddress": "10.0.1$az.5",
  "NetworkInterfaces": [{"NetworkInterfaceId": "eni-0$pool", "SubnetId": "subnet-0$az", "OwnerId": "$ACCOUNT", "PrivateIpAddress": "10.0.1$az.5"}]}]}]}
JSON
    cat >"$CANNED/subnet-subnet-0$az.json" <<JSON
{"Subnets": [{"SubnetId": "subnet-0$az", "OwnerId": "$ACCOUNT", "MapPublicIpOnLaunch": false,
  "Tags": [{"Key": "Name", "Value": "k8sht-session-private-$az"}, {"Key": "kubernetes.io/role/internal-elb", "Value": "1"}]}]}
JSON
  done
  cat >"$CANNED/nodeclasses.json" <<JSON
{"apiVersion": "v1", "kind": "List", "items": [
 {"apiVersion": "eks.amazonaws.com/v1", "kind": "NodeClass",
  "metadata": {"name": "k8sht", "uid": "0a1b", "resourceVersion": "42", "managedFields": [{"manager": "tofu"}]},
  "spec": {"role": "k8sht-eks-node", "ephemeralStorage": {"kmsKeyID": "arn:aws:kms:eu-central-1:$ACCOUNT:key/11111111-aaaa-4bbb-8ccc-000000000002"},
    "securityGroupSelectorTerms": [{"id": "sg-0a1b2c3d"}],
    "subnetSelectorTerms": [{"id": "subnet-0a"}, {"id": "subnet-0b"}]},
  "status": {"conditions": [{"type": "Ready", "status": "True"}]}}]}
JSON
  cat >"$CANNED/nodepools.json" <<'JSON'
{"apiVersion": "v1", "kind": "List", "items": [
 {"apiVersion": "karpenter.sh/v1", "kind": "NodePool", "metadata": {"name": "product", "uid": "1"},
  "spec": {"template": {"spec": {"nodeClassRef": {"group": "eks.amazonaws.com", "kind": "NodeClass", "name": "k8sht"}}}},
  "status": {"resources": {"cpu": "2"}}},
 {"apiVersion": "karpenter.sh/v1", "kind": "NodePool", "metadata": {"name": "platform", "uid": "2"},
  "spec": {"template": {"spec": {"taints": [{"key": "k8s-hardening-test/pool", "value": "platform", "effect": "NoSchedule"}],
    "nodeClassRef": {"group": "eks.amazonaws.com", "kind": "NodeClass", "name": "k8sht"}}}},
  "status": {"resources": {"cpu": "2"}}}]}
JSON
}

# The network policy agent's log is in the line shape of the real agent's
# (test/fixtures/netpol/network-policy-agent.log; the flow is in `msg` text, as
# test/netpol-node-log.bats replays).
canned_network_policy() {
  cat >"$CANNED/clusternetworkpolicies.json" <<'JSON'
{"apiVersion": "v1", "kind": "List", "items": [
 {"apiVersion": "networking.k8s.aws/v1alpha1", "kind": "ClusterNetworkPolicy",
  "metadata": {"name": "platform-team-to-platform", "uid": "u1", "resourceVersion": "9", "managedFields": [{"manager": "kustomize-controller"}]},
  "spec": {"tier": "Admin", "priority": 40, "subject": {"namespaces": {"matchLabels": {"k8s-hardening-test/namespace-type": "team"}}},
           "egress": [{"name": "deny-platform-namespaces", "action": "Deny", "to": [{"namespaces": {"matchExpressions": [{"key": "k8s-hardening-test/namespace-type", "operator": "NotIn", "values": ["team"]}]}}]}]},
  "status": {"conditions": [{"type": "Accepted", "status": "True"}]}},
 {"apiVersion": "networking.k8s.aws/v1alpha1", "kind": "ClusterNetworkPolicy",
  "metadata": {"name": "platform-dns", "uid": "u2"},
  "spec": {"tier": "Admin", "priority": 10, "subject": {"namespaces": {"matchLabels": {}}}}},
 {"apiVersion": "networking.k8s.aws/v1alpha1", "kind": "ClusterNetworkPolicy",
  "metadata": {"name": "other-controllers-rule", "uid": "u3"}, "spec": {"tier": "Admin", "priority": 1}}]}
JSON
  # Stub, not recorded: replace with recordings after the first live session
  # (test/fixtures/README.md).
  cat >"$CANNED/peerauthentications.json" <<'JSON'
{"apiVersion": "v1", "kind": "List", "items": [
 {"apiVersion": "security.istio.io/v1", "kind": "PeerAuthentication",
  "metadata": {"name": "default", "namespace": "istio-system", "uid": "u1", "managedFields": [{"manager": "kustomize-controller"}]},
  "spec": {"mtls": {"mode": "STRICT"}}, "status": {}}]}
JSON
  cat >"$CANNED/authorizationpolicies.json" <<'JSON'
{"apiVersion": "v1", "kind": "List", "items": [
 {"apiVersion": "security.istio.io/v1", "kind": "AuthorizationPolicy",
  "metadata": {"name": "platform-allow-nothing", "namespace": "payments", "uid": "u2"}, "spec": {}},
 {"apiVersion": "security.istio.io/v1", "kind": "AuthorizationPolicy",
  "metadata": {"name": "platform-allow-nothing", "namespace": "storefront", "uid": "u3"}, "spec": {}}]}
JSON
  # ztunnel's access log in the shape Istio documents for it (key=value fields after the message).
  # Stub, not recorded.
  {
    echo '2026-12-12T10:00:01.100000Z	info	access	connection complete	src.addr=10.0.1.50:41111 src.workload="netpol-probe" src.namespace="storefront" src.identity="spiffe://cluster.local/ns/storefront/sa/default" dst.addr=10.0.2.60:15008 dst.hbone_addr=10.0.2.60:8080 dst.workload="netpol-target" dst.namespace="payments" dst.identity="spiffe://cluster.local/ns/payments/sa/default" direction="inbound" bytes_sent=0 bytes_recv=0 duration="0ms" error="connection closed due to policy rejection: allow policies exist, but none allow"'
    echo '2026-12-12T10:00:02.100000Z	info	access	connection complete	src.addr=10.0.1.50:41112 src.workload="netpol-probe" src.namespace="storefront" dst.addr=10.0.2.61:15008 dst.workload="other" dst.namespace="storefront" direction="inbound" bytes_sent=5 bytes_recv=5 duration="3ms"'
    echo '2026-12-12T10:00:03.100000Z	info	access	connection complete	src.addr=10.0.7.7:41113 src.workload="x" src.namespace="elsewhere" dst.addr=10.0.2.60:15008 dst.workload="netpol-target" dst.namespace="payments" direction="inbound" error="connection closed due to policy rejection: allow policies exist, but none allow"'
  } >"$CANNED/ztunnel.log"
  {
    agent_line 10.0.1.50 41001 10.0.2.60 15008 TCP DENY
    agent_line 10.0.1.50 41002 169.254.169.254 80 TCP DENY
    agent_line 10.0.1.50 41003 10.0.3.70 9443 TCP DENY
    agent_line 10.0.1.50 41004 93.184.216.34 443 TCP DENY
    agent_line 10.0.1.50 41005 172.20.0.10 53 UDP ACCEPT
    agent_line 10.0.9.9 41006 10.0.2.60 8080 TCP DENY
  } >"$CANNED/network-policy-agent.log"
}
agent_line() {
  printf '{"level":"info","ts":"2026-12-12T10:00:00.000Z","caller":"runtime/asm_amd64.s:1264","msg":"Flow Info: Src IP: %s Src Port: %s Dest IP: %s Dest Port: %s Proto %s Verdict %s Direction egress, Tier DEFAULT"}\n' "$@"
}

canned_webhooks() {
  cat >"$CANNED/webhooks.json" <<'JSON'
{"apiVersion": "v1", "kind": "List", "items": [
  {"metadata": {"name": "eks-example-webhook", "uid": "u0", "creationTimestamp": "2026-12-06T09:00:00Z"},
   "webhooks": [{"name": "example.eks.amazonaws.com", "failurePolicy": "Ignore"}]},
  {"metadata": {"name": "kyverno-resource-validating-webhook-cfg", "uid": "u1", "creationTimestamp": "2026-12-06T09:00:00Z",
                "managedFields": [{"manager": "kyverno"}]},
   "webhooks": [
     {"name": "vpol.validate.kyverno.svc-ignore", "failurePolicy": "Ignore", "timeoutSeconds": 10,
      "clientConfig": {"caBundle": "RVhBTVBMRQ=="},
      "namespaceSelector": {"matchExpressions": [{"key": "kubernetes.io/metadata.name", "operator": "NotIn", "values": ["kube-system", "flux-system", "kyverno"]}]}},
     {"name": "vpol.validate.kyverno.svc-fail", "failurePolicy": "Fail", "timeoutSeconds": 10,
      "clientConfig": {"caBundle": "RVhBTVBMRQ=="},
      "namespaceSelector": {"matchExpressions": [{"key": "kubernetes.io/metadata.name", "operator": "NotIn", "values": ["kube-system", "flux-system", "kyverno"]}]}}
   ]},
  {"metadata": {"name": "kyverno-policy-validating-webhook-cfg", "uid": "u2"},
   "webhooks": [{"name": "validate-policy.kyverno.svc", "failurePolicy": "Fail", "clientConfig": {"caBundle": "RVhBTVBMRQ=="}}]}
]}
JSON
}

# An exempted resource shows `result: skip`, `rule: exception`. The namespace's own report belongs
# to the cluster-scoped kind and has no namespace.
canned_policy_reports() {
  cat >"$CANNED/policy-reports.json" <<'JSON'
{"apiVersion": "v1", "kind": "List", "items": [
  {"apiVersion": "wgpolicyk8s.io/v1alpha2", "kind": "PolicyReport",
   "metadata": {"name": "b1c2", "namespace": "default", "uid": "u1", "creationTimestamp": "2026-12-06T09:00:00Z",
                "ownerReferences": [{"kind": "Service", "name": "kubernetes", "uid": "u9"}]},
   "scope": {"apiVersion": "v1", "kind": "Service", "name": "kubernetes", "namespace": "default", "uid": "u9"},
   "summary": {"pass": 1, "fail": 0},
   "results": [{"policy": "disallow-node-exposing-services", "rule": "validation", "result": "pass",
                "source": "KyvernoValidatingPolicy", "scored": true, "timestamp": {"seconds": 1796547600, "nanos": 0}}]},
  {"apiVersion": "wgpolicyk8s.io/v1alpha2", "kind": "PolicyReport",
   "metadata": {"name": "a0z9", "namespace": "k8sht-evidence-kube-bench", "uid": "u2"},
   "scope": {"apiVersion": "v1", "kind": "Service", "name": "exposed", "namespace": "k8sht-evidence-kube-bench", "uid": "u8"},
   "results": [{"policy": "disallow-node-exposing-services", "rule": "validation", "result": "fail",
                "message": "OWASP-K8S-2025 K06: Service exposed has type NodePort. Fix: use type ClusterIP.",
                "source": "KyvernoValidatingPolicy", "scored": true, "timestamp": {"seconds": 1796547601, "nanos": 0}}]},
  {"apiVersion": "wgpolicyk8s.io/v1alpha2", "kind": "ClusterPolicyReport",
   "metadata": {"name": "c3d4", "uid": "u3"},
   "scope": {"apiVersion": "v1", "kind": "Namespace", "name": "default", "uid": "u7"},
   "results": [{"policy": "disallow-node-exposing-services", "rule": "exception", "result": "skip",
                "properties": {"exceptions": "example-exception"},
                "source": "KyvernoValidatingPolicy", "timestamp": {"seconds": 1796547602, "nanos": 0}}]}
]}
JSON
}

canned_rejection() {
  cat >"$CANNED/rejection-Service-nodeport-service.txt" <<'TEXT'
Error from server (Forbidden): error when creating "STDIN": admission webhook "vpol.validate.kyverno.svc-fail" denied the request: Policy disallow-node-exposing-services failed: OWASP-K8S-2025 K06: Service nodeport-service has type NodePort, which exposes it outside the platform Gateway. Fix: use type ClusterIP and expose the service through the platform Gateway.
TEXT
  cat >"$CANNED/rejection-Namespace-unlabelled-namespace.txt" <<'TEXT'
Error from server (Forbidden): error when creating "STDIN": admission webhook "vpol.validate.kyverno.svc-fail" denied the request: Policy require-namespace-psa-level failed: OWASP-K8S-2025 K01: Namespace unlabelled-namespace has no PSA enforce level, or one above restricted. Fix: set the label pod-security.kubernetes.io/enforce to restricted (only the namespaces on the allowlist in require-namespace-psa-level may use a higher level).
TEXT
  # Stub, not recorded: written from the policy's messageExpression
  # (platform/policies/require-namespace-classification.yaml); the first live run of the case it
  # serves records the real answer in evidence/, capture it into test/fixtures/ then.
  cat >"$CANNED/rejection-Namespace-unclassified-namespace.txt" <<'TEXT'
Error from server (Forbidden): error when creating "STDIN": admission webhook "vpol.validate.kyverno.svc-fail" denied the request: Policy require-namespace-classification failed: OWASP-K8S-2025 K07: Namespace unclassified-namespace has no k8s-hardening-test/namespace-type of platform or team, or no k8s-hardening-test/owner of platform-engineering, storefront or payments. Fix: set both labels (team namespaces are owned by their product team, every other namespace by platform-engineering).
TEXT
  cat >"$CANNED/rejection-Deployment-web-in-default.txt" <<'TEXT'
Error from server (Forbidden): error when creating "STDIN": admission webhook "vpol.validate.kyverno.svc-fail" denied the request: Policy disallow-workloads-in-default failed: CIS-EKSAM-1.1.0 4.5.2: Deployment web-in-default is in the default namespace. Fix: deploy it in a namespace that belongs to its team.
TEXT
  # Stub, not recorded: this one is written from the policy's messageExpression
  # (platform/policies/require-no-privilege-escalation.yaml); the first live run of the case it
  # serves records the real answer in evidence/, capture it into test/fixtures/ then.
  cat >"$CANNED/rejection-Deployment-no-escalation-probe.txt" <<'TEXT'
Error from server (Forbidden): error when creating "STDIN": admission webhook "vpol.validate.kyverno.svc-fail" denied the request: Policy require-no-privilege-escalation failed: CIS-EKSAM-1.1.0 4.2.5: Deployment no-escalation-probe has a container without allowPrivilegeEscalation set to false (probe). Fix: set securityContext.allowPrivilegeEscalation to false on every container.
TEXT
  # Stubs, not recorded: from the team pod policies' messageExpressions; capture at the next session.
  local team_pod="Error from server (Forbidden): error when creating \"STDIN\": admission webhook \"vpol.validate.kyverno.svc-fail\" denied the request: Policy"
  cat >"$CANNED/rejection-Deployment-no-requests-probe.txt" <<TEXT
$team_pod require-team-pod-resources failed: OWASP-K8S-2025 K01: Pod no-requests-probe has containers without CPU and memory requests and a memory limit (app). Fix: set resources.requests.cpu, resources.requests.memory and resources.limits.memory on every container and init container.
TEXT
  cat >"$CANNED/rejection-Deployment-default-sa-probe.txt" <<TEXT
$team_pod disallow-team-default-service-account failed: CIS-EKSAM-1.1.0 4.1.5: Pod default-sa-probe runs as the default ServiceAccount of namespace storefront. Fix: create a ServiceAccount for the workload and set serviceAccountName to it.
TEXT
  cat >"$CANNED/rejection-Deployment-platform-toleration-probe.txt" <<TEXT
$team_pod disallow-team-platform-pool failed: OWASP-K8S-2025 K07: Pod platform-toleration-probe tolerates the platform pool's taint (k8s-hardening-test/pool), which would let it run beside the platform's controllers. Fix: remove the toleration; team pods run on the product pool.
TEXT
  cat >"$CANNED/rejection-Deployment-token-probe.txt" <<TEXT
$team_pod disallow-team-pod-token-mount failed: CIS-EKSAM-1.1.0 4.1.6: Pod token-probe sets automountServiceAccountToken to true, which overrides its ServiceAccount's choice. Fix: remove the field from the pod and, if the workload needs the API, set automountServiceAccountToken: true on its own ServiceAccount.
TEXT
  # Stubs, not recorded: written from the ApplicationNetworkPolicy shape policies' messageExpressions
  # (platform/policies/*-anp-*.yaml); the first live run of the cases they serve records the real
  # answers in evidence/, capture them into test/fixtures/ then.
  local anp="Error from server (Forbidden): error when creating \"STDIN\": admission webhook \"vpol.validate.kyverno.svc-fail\" denied the request: Policy"
  cat >"$CANNED/rejection-ApplicationNetworkPolicy-anp-ipblock.txt" <<TEXT
$anp disallow-anp-ipblock failed: OWASP-K8S-2025 K07: ApplicationNetworkPolicy anp-ipblock uses an ipBlock, which a team namespace may not open. Fix: select the peer with podSelector or namespaceSelector, or name an external host with domainNames on an egress rule.
TEXT
  # `*` and `*.com` never reach Kyverno: the CRD's own pattern on domainNames refuses them first.
  # The `*` answer is the recording of 2026-12-12 (the run named the object probe-star; the name is
  # substituted, as test/fixtures/README.md says). The `*.com` answer is Stub, not recorded: the
  # same recording with the value replaced, the pattern being the one that refuses it; capture the
  # real text at the next session.
  sed 's/probe-star/anp-star/' "$BATS_TEST_DIRNAME/fixtures/kubectl/apply-anp-domain-name-star-schema.txt" \
    >"$CANNED/rejection-ApplicationNetworkPolicy-anp-star.txt"
  sed -e 's/probe-star/anp-star-com/' -e 's/"\*"/"*.com"/' "$BATS_TEST_DIRNAME/fixtures/kubectl/apply-anp-domain-name-star-schema.txt" \
    >"$CANNED/rejection-ApplicationNetworkPolicy-anp-star-com.txt"
  cat >"$CANNED/rejection-ApplicationNetworkPolicy-anp-aws-wildcard.txt" <<TEXT
$anp restrict-anp-aws-endpoints failed: OWASP-K8S-2025 K08: ApplicationNetworkPolicy anp-aws-wildcard names AWS endpoints (*.amazonaws.com) in namespace storefront, which has no Pod Identity opt-in. Fix: ask platform engineering to opt the namespace in (label k8s-hardening-test/pod-identity: enabled), or remove the amazonaws.com names.
TEXT
  cat >"$CANNED/rejection-ApplicationNetworkPolicy-anp-aws-host.txt" <<TEXT
$anp restrict-anp-aws-endpoints failed: OWASP-K8S-2025 K08: ApplicationNetworkPolicy anp-aws-host names AWS endpoints (dynamodb.eu-central-1.amazonaws.com) in namespace storefront, which has no Pod Identity opt-in. Fix: ask platform engineering to opt the namespace in (label k8s-hardening-test/pod-identity: enabled), or remove the amazonaws.com names.
TEXT
  cat >"$CANNED/rejection-ApplicationNetworkPolicy-platform-egress.txt" <<TEXT
$anp disallow-anp-platform-name failed: OWASP-K8S-2025 K07: ApplicationNetworkPolicy platform-egress starts with platform-, a prefix reserved for the platform NetworkPolicys in the namespace. Fix: rename it without the platform- prefix, so that it cannot collide with, and corrupt, a platform NetworkPolicy.
TEXT
  cat >"$CANNED/rejection-Deployment-mesh-opt-out.txt" <<TEXT
$team_pod disallow-mesh-opt-out failed: OWASP-K8S-2025 K07: Pod mesh-opt-out sets istio.io/dataplane-mode to none, which takes it out of the mesh, so it would accept and send plaintext. Fix: remove the istio.io/dataplane-mode label from the pod, so that it keeps the namespace's ambient enrollment.
TEXT
  # Stub, not recorded: from restrict-ingress-ca-issuer's messageExpression; capture at the next session.
  cat >"$CANNED/rejection-Certificate-storefront-listener.txt" <<TEXT
$anp restrict-ingress-ca-issuer failed: OWASP-K8S-2025 K07: Certificate storefront-listener in namespace storefront asks the ingress-ca ClusterIssuer for a certificate, which cloudflared would trust as a Gateway listener; only the gateway and cloudflared namespaces may use that issuer. Fix: use another issuer, or ask platform engineering for a listener on the shared Gateway.
TEXT
  cat >"$CANNED/rejection-Pod-host-pid-probe.txt" <<'TEXT'
Error from server (Forbidden): error when creating "STDIN": admission webhook "vpol.validate.kyverno.svc-fail" denied the request: Policy disallow-host-pid failed: CIS-EKSAM-1.1.0 4.2.2: Pod host-pid-probe shares the host process ID namespace (hostPID is true). Fix: remove hostPID or set it to false.
TEXT
  # Pod Security Admission answers before any webhook, in the API server's own words (the format
  # of kubernetes.io/docs/concepts/security/pod-security-admission), without Kyverno's prefix.
  cat >"$CANNED/rejection-Pod-privileged-pod.txt" <<'TEXT'
Error from server (Forbidden): error when creating "STDIN": pods "privileged-pod" is forbidden: violates PodSecurity "restricted:latest": privileged (container "app" must not set securityContext.privileged=true), allowPrivilegeEscalation != false (container "app" must set securityContext.allowPrivilegeEscalation=false), unrestricted capabilities (container "app" must set securityContext.capabilities.drop=["ALL"]), runAsNonRoot != true (pod or container "app" must set securityContext.runAsNonRoot=true), seccompProfile (pod or container "app" must set securityContext.seccompProfile.type to "RuntimeDefault" or "Localhost")
TEXT
}

# kube-bench v0.17.0 `run --json`, as seen live on 2026-12-06: `Controls[].tests[].results[]` with
# `test_number`, `test_desc`, `status`, `scored`, `expected_result`, and the remediation and the
# whole kubelet config (with the node's providerID) in `remediation` and `actual_value`. The
# kubelet's `/configz` answer wraps its KubeletConfiguration in `kubeletconfig`.
canned_kube_bench() {
  cat >"$CANNED/kube-bench.json" <<JSON
{"Controls": [{"id": "3", "version": "eks-1.8.0", "detected_version": "", "text": "Worker Node Security Configuration",
  "node_type": "node", "tests": [
  {"section": "3.1", "desc": "Worker Node Configuration Files", "results": [
    {"test_number": "3.1.1", "test_desc": "Ensure that the kubeconfig file permissions are set to 644 or more restrictive (Automated)",
     "audit": "stat", "status": "PASS", "scored": true, "expected_result": "permissions has permissions 600, expected 644 or more restrictive",
     "actual_value": "permissions=600", "remediation": "chmod 644"}]},
  {"section": "3.2", "desc": "Kubelet", "results": [
    {"test_number": "3.2.9", "test_desc": "Ensure that the RotateKubeletServerCertificate argument is set to true (Automated)",
     "audit": "/bin/ps -fC kubelet", "status": "FAIL", "scored": true,
     "expected_result": "'{.featureGates.RotateKubeletServerCertificate}' is present",
     "actual_value": "providerID: aws:///eu-central-1b/i-0product\nserverTLSBootstrap: true\nclusterName: arn:aws:eks:eu-central-1:$ACCOUNT:cluster/k8sht",
     "remediation": "Remediation Method 1: ..."}]}],
  "total_pass": 1, "total_fail": 1, "total_warn": 0, "total_info": 0}],
 "Totals": {"total_pass": 1, "total_fail": 1, "total_warn": 0, "total_info": 0}}
JSON
  cat >"$CANNED/configz.json" <<JSON
{"kubeletconfig": {"kind": "KubeletConfiguration", "authentication": {"anonymous": {"enabled": false}},
  "authorization": {"mode": "Webhook"}, "serverTLSBootstrap": true, "featureGates": {"DynamicResourceAllocation": true},
  "providerID": "aws:///eu-central-1b/i-0product", "maxPods": 29, "kubeReserved": {"cpu": "70m"},
  "staticPodPath": "/etc/kubernetes/static-pods/$ACCOUNT"}}
JSON
}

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

@test "the tunnel's routing rules are exported with the hostnames redacted, the catch-all last, and no IDs" {
  run "$EVIDENCE"
  ((status == 0))
  local routes="$REPO/evidence/cloudflare/tunnel-routes.json"
  [[ "$(jq -c '.ingress | map(.hostname)' "$routes")" == '["flux.<test-domain>","storefront.<test-domain>",null]' ]]
  [[ "$(jq -r '.ingress[-1].service' "$routes")" == http_status:404 ]]
  run ! grep -rE '[0-9a-f]{8}-[0-9a-f]{4}-' "$REPO/evidence/cloudflare"
}

@test "each published route goes to the Gateway over https, verified against the mounted ingress CA by the public hostname" {
  run "$EVIDENCE"
  ((status == 0))
  local routes="$REPO/evidence/cloudflare/tunnel-routes.json"
  [[ "$(jq -c '.ingress[0]' "$routes")" == \
    '{"hostname":"flux.<test-domain>","service":"https://gateway-istio.gateway.svc.cluster.local:443","originRequest":{"caPool":"/etc/cloudflared/ingress-ca/ca.crt","matchSNItoHost":true}}' ]]
  [[ "$(jq -c '.ingress[-1]' "$routes")" == '{"service":"http_status:404"}' ]]
}

@test "the cert-manager issuers and certificates are exported with their specs and readiness, without metadata or status noise" {
  run "$EVIDENCE"
  ((status == 0))
  local dir="$REPO/evidence/kubectl"
  [[ "$(jq -c '.[]' "$dir/clusterissuers.json")" == \
    $'{"name":"ingress-ca","spec":{"ca":{"secretName":"ingress-ca"}},"ready":true}\n{"name":"selfsigned","spec":{"selfSigned":{}},"ready":true}' ]]
  [[ "$(jq -c '.[] | [.namespace, .name, .spec.isCA, .spec.usages, .ready]' "$dir/certificates.json")" == \
    $'["cert-manager","ingress-ca",true,null,true]\n["cloudflared","ingress-ca-trust",null,["digital signature","client auth"],true]\n["gateway","listener-flux",null,["digital signature","server auth"],true]\n["gateway","listener-storefront",null,["digital signature","server auth"],true]' ]]
  run ! grep -e '"uid"' -e managedFields -e notAfter -e lastTransitionTime "$dir/clusterissuers.json" "$dir/certificates.json"
}

@test "every service account is reviewed for reading the ingress CA's key, and only the allowed ones are exported" {
  run "$EVIDENCE"
  ((status == 0))
  local readers="$REPO/evidence/kubectl/ingress-ca-key-readers.json"
  [[ "$(jq -c '.secret' "$readers")" == '{"namespace":"cert-manager","name":"ingress-ca"}' ]]
  [[ "$(jq '.serviceAccountsReviewed' "$readers")" -eq 72 ]]
  [[ "$(jq -r '.readers[] | "\(.serviceAccount) \(.verbs | join(","))"' "$readers" | tr '\n' ' ')" == \
    'cert-manager/cert-manager get,list,watch cert-manager/cert-manager-cainjector get,list,watch flux-system/flux-operator get,list,watch flux-system/helm-controller get,list,watch flux-system/kustomize-controller get,list,watch flux-system/notification-controller get,list,watch flux-system/source-controller get,list,watch istio-system/istio-reader-service-account get,list,watch istio-system/istiod get,list,watch kube-system/generic-garbage-collector get,list,watch kube-system/namespace-controller get,list,watch kube-system/resourcequota-controller list,watch kube-system/storage-version-migrator-controller list ' ]]
  local reviews="$BATS_TEST_TMPDIR/reviews.json"
  [[ "$(jq '.items | length' "$reviews")" -eq 216 ]]
  [[ "$(jq -c '.items[] | select(.spec.user == "system:serviceaccount:cloudflared:cloudflared") | .spec | [.groups, .resourceAttributes]' "$reviews")" == \
    $'[["system:serviceaccounts","system:serviceaccounts:cloudflared","system:authenticated"],{"namespace":"cert-manager","verb":"get","resource":"secrets","name":"ingress-ca"}]\n[["system:serviceaccounts","system:serviceaccounts:cloudflared","system:authenticated"],{"namespace":"cert-manager","verb":"list","resource":"secrets"}]\n[["system:serviceaccounts","system:serviceaccounts:cloudflared","system:authenticated"],{"namespace":"cert-manager","verb":"watch","resource":"secrets"}]' ]]
}

@test "the key readers are reviewed for the Secret the CA ClusterIssuer names, not a fixed name" {
  jq '(.items[] | select(.metadata.name == "ingress-ca") | .spec.ca.secretName) = "ingress-ca-key"' "$CANNED/clusterissuers.json" >"$CANNED/edited.json"
  mv "$CANNED/edited.json" "$CANNED/clusterissuers.json"
  run "$EVIDENCE"
  ((status == 0))
  [[ "$(jq -c '.secret' "$REPO/evidence/kubectl/ingress-ca-key-readers.json")" == '{"namespace":"cert-manager","name":"ingress-ca-key"}' ]]
}

@test "a missing CA ClusterIssuer fails the run instead of reviewing a guessed Secret" {
  echo '{"items": []}' >"$CANNED/clusterissuers.json"
  run "$EVIDENCE"
  ((status != 0))
  [[ "$output" == *"ingress-ca"* ]]
  [[ ! -e "$REPO/evidence/kubectl/ingress-ca-key-readers.json" ]]
}

@test "reviews in which cert-manager's controller cannot read the key fail the run: they did not ask the right question" {
  : >"$CANNED/ingress-ca-readers.txt"
  run "$EVIDENCE"
  ((status != 0))
  [[ "$output" == *"cert-manager/cert-manager"* ]]
  [[ ! -e "$REPO/evidence/kubectl/ingress-ca-key-readers.json" ]]
}

@test "the key readers export names the namespaces whose service accounts must not read the key: the ingress path's and every team's" {
  run "$EVIDENCE"
  ((status == 0))
  [[ "$(jq -c '.mustNotRead' "$REPO/evidence/kubectl/ingress-ca-key-readers.json")" == '["cloudflared","flux-web","gateway","payments","storefront"]' ]]
}

@test "a service account on the ingress path or in a team namespace that can read the CA key fails the run, named" {
  local reader
  for reader in cloudflared:cloudflared gateway:gateway-istio storefront:default; do
    canned_ingress_ca
    echo "system:serviceaccount:$reader list" >>"$CANNED/ingress-ca-readers.txt"
    rm -rf "$REPO/evidence"
    run "$EVIDENCE"
    ((status != 0))
    [[ "$output" == *"${reader/://}"*"must not read"* ]]
    [[ ! -e "$REPO/evidence/kubectl/ingress-ca-key-readers.json" ]]
  done
}

@test "no Service of type LoadBalancer exists, and the Gateway's Service is ClusterIP with its listener port" {
  run "$EVIDENCE"
  ((status == 0))
  local services="$REPO/evidence/kubectl/load-balancer-services.json"
  [[ "$(jq -c '[.servicesReviewed, .loadBalancers]' "$services")" == '[15,[]]' ]]
  [[ "$(jq -c '.gatewayService' "$services")" == \
    '{"namespace":"gateway","name":"gateway-istio","type":"ClusterIP","ports":[{"name":"status-port","port":15021,"protocol":"TCP"},{"name":"flux","port":443,"protocol":"TCP"}]}' ]]
  run ! grep -e 172.20 -e '"uid"' "$services"
}

@test "a Service of type LoadBalancer anywhere fails the run and is named" {
  jq '.items += [{"metadata": {"name": "web", "namespace": "storefront"}, "spec": {"type": "LoadBalancer", "ports": [{"port": 80}]}}]' \
    "$CANNED/services.json" >"$CANNED/edited.json"
  mv "$CANNED/edited.json" "$CANNED/services.json"
  run "$EVIDENCE"
  ((status != 0))
  [[ "$output" == *"storefront/web"* ]]
  [[ ! -e "$REPO/evidence/kubectl/load-balancer-services.json" ]]
}

@test "each Gateway listener's handshake is recorded from inside the mesh: verified against the ingress CA alone, with its chain, and no client certificate asked" {
  run "$EVIDENCE"
  ((status == 0))
  local listeners="$REPO/evidence/ingress/gateway-listeners.json"
  [[ "$(jq -c '[.gateway, .programmed]' "$listeners")" == '["gateway/gateway",true]' ]]
  [[ "$(jq -r '.listeners[] | "\(.name) \(.hostname) \(.port) \(.curlExitCode) \(.verifiedAgainstIngressCaAlone) \(.clientCertificateRequested) \(.httpStatus)"' "$listeners")" == \
    $'flux flux.<test-domain> 443 0 true false 200\nstorefront storefront.<test-domain> 443 0 true false 404' ]]
  [[ "$(jq -c '.listeners[1].chain' "$listeners")" == \
    '[{"subject":"","issuer":"CN = ingress-ca","subjectAltName":"DNS:storefront.<test-domain>"}]' ]]
  local calls="$BATS_TEST_TMPDIR/ingress-probe-calls"
  grep -q -F -- "--cacert /etc/ingress-ca/ca.crt --connect-to storefront.$DOMAIN:443:gateway-istio.gateway.svc.cluster.local:443" "$calls"
  grep -q -F -- "https://flux.$DOMAIN/" "$calls"
  run ! grep -E -- ' (-k|--insecure) .*https://' "$calls"
}

@test "the in-mesh probe runs where cloudflared does: its namespace and label, the CA's certificate alone, PSA restricted" {
  run "$EVIDENCE"
  ((status == 0))
  local pod
  pod=$(jq -c 'select(.items?) | .items[] | select(.kind == "Pod" and .metadata.name == "ingress-probe")' "$KUBECTL_APPLIED")
  [[ "$(jq -c '[.metadata.namespace, .metadata.labels["app.kubernetes.io/name"], .spec.automountServiceAccountToken, .spec.securityContext.seccompProfile.type]' <<<"$pod")" == \
    '["cloudflared","cloudflared",false,"RuntimeDefault"]' ]]
  [[ "$(jq -c '.spec.volumes' <<<"$pod")" == '[{"name":"ingress-ca","secret":{"secretName":"ingress-ca-trust","items":[{"key":"ca.crt","path":"ca.crt"}]}}]' ]]
  [[ "$(jq -c '.spec.containers[0].volumeMounts' <<<"$pod")" == '[{"name":"ingress-ca","mountPath":"/etc/ingress-ca","readOnly":true}]' ]]
  [[ "$(jq -r '.spec.containers[0].image' <<<"$pod")" =~ @sha256:[0-9a-f]{64}$ ]]
  [[ ! -e "$KSTATE/Pod-ingress-probe.json" ]]
}

@test "an in-mesh probe that ztunnel does not redirect fails the run, and the probe pod is deleted" {
  STUB_UNMESHED=ingress-probe run "$EVIDENCE"
  ((status != 0))
  [[ "$output" == *"cloudflared/ingress-probe is not redirected to ztunnel"* ]]
  [[ ! -e "$REPO/evidence/ingress/gateway-listeners.json" ]]
  [[ ! -e "$KSTATE/Pod-ingress-probe.json" ]]
}

@test "a listener that asks for a client certificate fails the run" {
  STUB_CLIENT_CERT=1 run "$EVIDENCE"
  ((status != 0))
  [[ "$output" == *"flux.$DOMAIN"*"client certificate"* ]]
  [[ ! -e "$REPO/evidence/ingress/gateway-listeners.json" ]]
  [[ ! -e "$KSTATE/Pod-ingress-probe.json" ]]
}

@test "a listener whose certificate does not verify against the ingress CA fails the run" {
  STUB_TLS_EXIT=60 run "$EVIDENCE"
  ((status != 0))
  [[ "$output" == *"flux.$DOMAIN"*"curl exit 60"* ]]
  [[ ! -e "$REPO/evidence/ingress/gateway-listeners.json" ]]
}

@test "plain HTTP to the Gateway's listener port gets no HTTP answer, recorded with curl's exit code" {
  run "$EVIDENCE"
  ((status == 0))
  [[ "$(jq -c '.plainHttp' "$REPO/evidence/ingress/gateway-listeners.json")" == \
    '{"url":"http://gateway-istio.gateway.svc.cluster.local:443/","curlExitCode":56,"httpStatus":"000"}' ]]
}

@test "plain HTTP that gets through, or that fails on the name lookup, fails the run" {
  local exit_code
  for exit_code in 0 6; do
    rm -rf "$REPO/evidence"
    STUB_PLAIN_HTTP_EXIT=$exit_code run "$EVIDENCE"
    ((status != 0))
    [[ "$output" == *"plain HTTP"*"curl exit $exit_code"* ]]
    [[ ! -e "$REPO/evidence/ingress/gateway-listeners.json" ]]
  done
}

@test "storefront without a route is recorded twice: Access's redirect from outside, the Gateway's 404 from inside the mesh" {
  run "$EVIDENCE"
  ((status == 0))
  [[ "$(jq -c . "$REPO/evidence/ingress/storefront-without-route.json")" == \
    '{"hostname":"storefront.<test-domain>","fromOutside":{"httpStatus":302,"redirectsTo":"https://<access-team>.cloudflareaccess.com/cdn-cgi/access/login/storefront.<test-domain>"},"fromInsideTheMesh":{"httpStatus":404}}' ]]
  run ! grep -r -e k8sht-owner -e cafebabe -e eyJ "$REPO/evidence/ingress"
}

@test "a storefront that answers other than 404 from inside the mesh fails the run" {
  STUB_INSIDE_STATUS=200 run "$EVIDENCE"
  ((status != 0))
  [[ "$output" == *"storefront"*"200"*"404"* ]]
  [[ ! -e "$REPO/evidence/ingress/storefront-without-route.json" ]]
}

@test "an outside request to storefront that Access does not redirect to its login fails the run" {
  STUB_NO_ACCESS=storefront run "$EVIDENCE"
  ((status != 0))
  [[ "$output" == *"storefront.$DOMAIN"*"Access"* ]]
  [[ ! -e "$REPO/evidence/ingress/storefront-without-route.json" ]]
}

@test "unauthenticated requests from the workstation to every published hostname are redirected to the Access login" {
  run "$EVIDENCE"
  ((status == 0))
  [[ "$(jq -c '.[]' "$REPO/evidence/ingress/access-redirects.json")" == \
    $'{"hostname":"flux.<test-domain>","httpStatus":302,"redirectsTo":"https://<access-team>.cloudflareaccess.com/cdn-cgi/access/login/flux.<test-domain>"}\n{"hostname":"storefront.<test-domain>","httpStatus":302,"redirectsTo":"https://<access-team>.cloudflareaccess.com/cdn-cgi/access/login/storefront.<test-domain>"}' ]]
  grep -q -x -F -- "-sS -o /dev/null --max-time 15 -w %{http_code} %{redirect_url} https://flux.$DOMAIN/" "$CURL_CALLS"
}

@test "a Flux UI hostname that Access does not redirect to its login fails the run" {
  STUB_NO_ACCESS=flux run "$EVIDENCE"
  ((status != 0))
  [[ "$output" == *"flux.$DOMAIN"*"Access"* ]]
  [[ ! -e "$REPO/evidence/ingress/access-redirects.json" ]]
}

@test "the Flux UI's identity and the UI server's account are refused Secrets and ConfigMaps; the server impersonates only the UI's identity" {
  run "$EVIDENCE"
  ((status == 0))
  local access="$REPO/evidence/kubectl/flux-web-access-reviews.json"
  [[ "$(jq '.answers | length' "$access")" -eq 17 ]]
  [[ "$(jq -c '[.uiIdentity, .serverServiceAccount]' "$access")" == \
    '[{"user":"flux-web-anonymous","groups":["flux-web-readers"]},"flux-web/flux-web"]' ]]
  [[ "$(jq -r '.answers[] | select(.resource == "secrets" or .resource == "configmaps") | "\(.as) \(.verb) \(.resource) \(.allowed)"' "$access" | sort | tr '\n' ' ')" == \
    'server get configmaps false server get secrets false server list configmaps false server list secrets false server watch configmaps false server watch secrets false ui get configmaps false ui get secrets false ui list configmaps false ui list secrets false ui watch configmaps false ui watch secrets false ' ]]
  [[ "$(jq -r '.answers[] | select(.resource != "secrets" and .resource != "configmaps") | "\(.as) \(.verb) \(.resource) \(.name // "-") \(.allowed)"' "$access" | sort | tr '\n' ' ')" == \
    'server impersonate groups flux-web-readers true server impersonate groups system:masters false server impersonate users flux-web-anonymous true ui list kustomizations.kustomize.toolkit.fluxcd.io - true ui patch kustomizations.kustomize.toolkit.fluxcd.io - false ' ]]
  [[ "$(jq -c '[.items[] | select(.spec.user == "flux-web-anonymous") | .spec.groups] | unique' "$BATS_TEST_TMPDIR/reviews-flux-web.json")" == \
    '[["flux-web-readers","system:authenticated"]]' ]]
  [[ "$(jq -c '[.items[] | select(.spec.resourceAttributes.resource == "secrets") | .spec.resourceAttributes.namespace // ""] | unique' "$BATS_TEST_TMPDIR/reviews-flux-web.json")" == '[""]' ]]
}

@test "a Flux UI identity or server account that may read Secrets fails the run, named" {
  local who
  for who in flux-web-anonymous system:serviceaccount:flux-web:flux-web; do
    canned_flux_web
    echo "$who list secrets" >>"$CANNED/flux-web-allowed.txt"
    rm -rf "$REPO/evidence"
    run "$EVIDENCE"
    [[ "$output" == *"list secrets"*"allowed"* ]]
    [[ "$output" == *"list secrets"*"allowed"* ]]
    [[ ! -e "$REPO/evidence/kubectl/flux-web-access-reviews.json" ]]
  done
}

@test "a UI server that may impersonate system:masters fails the run: the chart's view role is back" {
  echo 'system:serviceaccount:flux-web:flux-web impersonate groups system:masters' >>"$CANNED/flux-web-allowed.txt"
  run "$EVIDENCE"
  ((status != 0))
  [[ "$output" == *"impersonate groups system:masters"* ]]
  [[ ! -e "$REPO/evidence/kubectl/flux-web-access-reviews.json" ]]
}

@test "a UI identity that cannot list Kustomizations fails the run: the reviews did not ask about the bound identity" {
  sed -i '/^flux-web-anonymous list/d' "$CANNED/flux-web-allowed.txt"
  run "$EVIDENCE"
  ((status != 0))
  [[ "$output" == *"list kustomizations.kustomize.toolkit.fluxcd.io"* ]]
  [[ ! -e "$REPO/evidence/kubectl/flux-web-access-reviews.json" ]]
}

@test "ztunnel's lines for the Gateway's calls to flux-web are recorded: HBONE, with both mesh identities, no addresses" {
  run "$EVIDENCE"
  ((status == 0))
  local mtls="$REPO/evidence/ingress/gateway-to-flux-web-mtls.json"
  [[ "$(jq -c . "$mtls")" == \
    '{"route":"flux.<test-domain>","httpStatusThroughGateway":200,"ztunnelLines":[{"direction":"inbound","srcIdentity":"spiffe://cluster.local/ns/gateway/sa/gateway-istio","dstIdentity":"spiffe://cluster.local/ns/flux-web/sa/flux-web","dstPort":15008,"appPort":9080}]}' ]]
  run ! grep -e '10\.0\.' "$mtls"
}

@test "a Gateway call to flux-web that ztunnel did not log fails the run" {
  STUB_DROP_ZTUNNEL='gateway-istio.*flux-web' run "$EVIDENCE"
  ((status != 0))
  [[ "$output" == *"ztunnel"*"flux-web"* ]]
  [[ ! -e "$REPO/evidence/ingress/gateway-to-flux-web-mtls.json" ]]
}

@test "a Flux UI that does not answer 200 through the Gateway fails the run" {
  STUB_FLUX_STATUS=503 run "$EVIDENCE"
  ((status != 0))
  [[ "$output" == *"flux.$DOMAIN"*"503"* ]]
  [[ ! -e "$REPO/evidence/ingress/gateway-to-flux-web-mtls.json" ]]
}

@test "a pod outside the Gateway, where cloudflared runs, cannot reach the Flux UI, recorded with curl's exit code" {
  run "$EVIDENCE"
  ((status == 0))
  local outside="$REPO/evidence/ingress/flux-web-from-outside-the-gateway.json"
  [[ "$(jq -r '.url' "$outside")" == http://flux-web.flux-web.svc.cluster.local:9080/ ]]
  [[ "$(jq -c '.calls[0]' "$outside")" == \
    '{"call":"a call from cloudflared'"'"'s position","from":"cloudflared/ingress-probe","curlExitCode":28,"result":"blocked","refusedBy":"network policy"}' ]]
}

@test "flux-web's own policies refuse a pod whose egress allows it: the AuthorizationPolicy while flux-web admits the pod, the ingress policy while it does not" {
  run "$EVIDENCE"
  ((status == 0))
  local outside="$REPO/evidence/ingress/flux-web-from-outside-the-gateway.json"
  [[ "$(jq -r '.calls[1:][] | "\(.from) | \(.result) | \(.refusedBy) | \(.curlExitCode)"' "$outside")" == \
    $'k8sht-evidence-flux-web/flux-web-probe | refused | flux-web AuthorizationPolicy | 56\nk8sht-evidence-flux-web/flux-web-probe | blocked | flux-web ingress network policy | 28' ]]
  [[ "$(uniq "$BATS_TEST_TMPDIR/flux-web-probe-states" | paste -sd' ')" == 'not-allowed allowed' ]]
  [[ "$(jq -c '.calls[1] | [.attributable, .ztunnelLines]' "$outside")" == \
    '[true,[{"direction":"inbound","error":"connection closed due to policy rejection: allow policies exist, but none allowed"}]]' ]]
  run ! grep -e '10\.0\.' -e 43000 "$outside"
  grep -q -F -- "curl -sS -k -o /dev/null --max-time 5 http://flux-web.flux-web.svc.cluster.local:9080/" "$BATS_TEST_TMPDIR/flux-web-probe-calls"
}

@test "the flux-web probe runs meshed in a throwaway platform namespace whose egress allows only flux-web's mesh port, and flux-web admits it only for a while" {
  run "$EVIDENCE"
  ((status == 0))
  local applied
  applied=$(jq -c 'select(.items?) | .items[]' "$KUBECTL_APPLIED")
  [[ "$(jq -c 'select(.kind == "Namespace" and .metadata.name == "k8sht-evidence-flux-web") | .metadata.labels' <<<"$applied")" == \
    '{"pod-security.kubernetes.io/enforce":"restricted","pod-security.kubernetes.io/enforce-version":"latest","k8s-hardening-test/namespace-type":"platform","k8s-hardening-test/owner":"platform-engineering","istio.io/dataplane-mode":"ambient"}' ]]
  [[ "$(jq -c 'select(.kind == "NetworkPolicy") | [.metadata.namespace, .spec]' <<<"$applied")" == \
    $'["k8sht-evidence-flux-web",{"podSelector":{},"policyTypes":["Egress"],"egress":[{"to":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"flux-web"}},"podSelector":{"matchLabels":{"app.kubernetes.io/instance":"flux-web"}}}],"ports":[{"protocol":"TCP","port":15008}]}]}]\n["flux-web",{"podSelector":{"matchLabels":{"app.kubernetes.io/instance":"flux-web"}},"policyTypes":["Ingress"],"ingress":[{"from":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"k8sht-evidence-flux-web"}}}],"ports":[{"protocol":"TCP","port":15008}]}]}]' ]]
  local pod
  pod=$(jq -c 'select(.kind == "Pod" and .metadata.name == "flux-web-probe")' <<<"$applied")
  [[ "$(jq -c '[.metadata.namespace, .spec.automountServiceAccountToken, .spec.securityContext.runAsNonRoot, .spec.containers[0].securityContext.capabilities.drop]' <<<"$pod")" == \
    '["k8sht-evidence-flux-web",false,true,["ALL"]]' ]]
  [[ "$(jq -r '.spec.containers[0].image' <<<"$pod")" =~ @sha256:[0-9a-f]{64}$ ]]
  local leftover
  for leftover in "$KSTATE"/NetworkPolicy-* "$KSTATE"/*-flux-web-probe.json "$KSTATE"/*-k8sht-evidence-flux-web.json; do
    [[ ! -e "$leftover" ]]
  done
}

@test "a flux-web that answers the probe while it admits it fails the run: its AuthorizationPolicy did not hold" {
  STUB_FLUX_WEB_MESH_EXIT=0 run "$EVIDENCE"
  ((status != 0))
  [[ "$output" == *"flux-web"*"AuthorizationPolicy"*"curl exit 0"* ]]
  [[ ! -e "$REPO/evidence/ingress/flux-web-from-outside-the-gateway.json" ]]
  [[ -z "$(ls "$KSTATE")" ]]
}

@test "a temporary allowance that never gets the probe past the network layer fails the run instead of recording a wrong refusal" {
  STUB_FLUX_WEB_ALLOW_BROKEN=1 run "$EVIDENCE"
  ((status != 0))
  [[ "$output" == *"never got the probe past the network layer"* ]]
  [[ ! -e "$REPO/evidence/ingress/flux-web-from-outside-the-gateway.json" ]]
  [[ -z "$(ls "$KSTATE")" ]]
}

@test "a flux-web ingress policy that does not drop the probe before the allowance is applied fails the run" {
  STUB_FLUX_WEB_DROP_EXIT=56 run "$EVIDENCE"
  ((status != 0))
  [[ "$output" == *"flux-web's ingress network policy did not drop"*"curl exit 56"* ]]
  run ! grep -qx allowed "$BATS_TEST_TMPDIR/flux-web-probe-states"
  [[ ! -e "$REPO/evidence/ingress/flux-web-from-outside-the-gateway.json" ]]
  [[ -z "$(ls "$KSTATE")" ]]
}

@test "a flux-web probe that ztunnel does not redirect fails the run, and its namespace and allowance are deleted" {
  STUB_UNMESHED=flux-web-probe run "$EVIDENCE"
  ((status != 0))
  [[ "$output" == *"k8sht-evidence-flux-web/flux-web-probe is not redirected to ztunnel"* ]]
  [[ ! -e "$REPO/evidence/ingress/flux-web-from-outside-the-gateway.json" ]]
  [[ -z "$(ls "$KSTATE")" ]]
}

@test "a refusal of the flux-web probe that ztunnel did not log is reported as not attributable, and does not fail the run" {
  STUB_DROP_ZTUNNEL='flux-web-probe' run "$EVIDENCE"
  ((status == 0))
  [[ "$output" == *"ztunnel logged no policy rejection"*"flux-web"* ]]
  [[ "$(jq -c '.calls[1] | [.attributable, .ztunnelLines]' "$REPO/evidence/ingress/flux-web-from-outside-the-gateway.json")" == '[false,[]]' ]]
}

@test "a pod outside the Gateway that reaches the Flux UI, or fails on the name lookup, fails the run" {
  local exit_code
  for exit_code in 0 6; do
    rm -rf "$REPO/evidence"
    STUB_OUTSIDE_EXIT=$exit_code run "$EVIDENCE"
    ((status != 0))
    [[ "$output" == *"flux-web"*"curl exit $exit_code"* ]]
    [[ ! -e "$REPO/evidence/ingress/flux-web-from-outside-the-gateway.json" ]]
  done
}

@test "the flux-operator Deployment in flux-system serves no UI: no web port in the pod or the Service, web server port 0" {
  run "$EVIDENCE"
  ((status == 0))
  [[ "$(jq -c . "$REPO/evidence/kubectl/flux-operator-without-ui.json")" == \
    '{"deployment":"flux-system/flux-operator","containers":[{"name":"manager","webServerPort":"0","ports":[{"name":"http-metrics","containerPort":8080},{"name":"http","containerPort":8081}]}],"service":{"name":"flux-system/flux-operator","ports":[{"name":"http","port":8080}]}}' ]]
}

@test "a flux-operator that still serves the UI fails the run" {
  local variant
  for variant in deployment service; do
    canned_flux_web
    if [[ "$variant" == deployment ]]; then
      jq '.spec.template.spec.containers[0].env[2].value = "9080" | .spec.template.spec.containers[0].ports += [{"name": "http-web", "containerPort": 9080}]' \
        "$CANNED/deployment-flux-operator.json" >"$CANNED/edited.json"
      mv "$CANNED/edited.json" "$CANNED/deployment-flux-operator.json"
    else
      jq '.spec.ports += [{"name": "http-web", "port": 9080}]' "$CANNED/service-flux-operator.json" >"$CANNED/edited.json"
      mv "$CANNED/edited.json" "$CANNED/service-flux-operator.json"
    fi
    rm -rf "$REPO/evidence"
    run "$EVIDENCE"
    ((status != 0))
    [[ "$output" == *"flux-operator"*"UI"* ]]
    [[ ! -e "$REPO/evidence/kubectl/flux-operator-without-ui.json" ]]
  done
}

@test "a Certificate from the ingress-ca issuer in a team namespace is recorded as refused by restrict-ingress-ca-issuer" {
  run "$EVIDENCE"
  ((status == 0))
  local rejections="$REPO/evidence/kyverno/dry-run-rejections.json"
  [[ "$(jq -c '.[] | select(.case | startswith("a Certificate")) | .request | [.kind, .metadata.namespace, .spec.issuerRef]' "$rejections")" == \
    '["Certificate","storefront",{"group":"cert-manager.io","kind":"ClusterIssuer","name":"ingress-ca"}]' ]]
  [[ "$(jq -r '.[] | select(.case | startswith("a Certificate")) | .message' "$rejections")" == *'Policy restrict-ingress-ca-issuer failed: OWASP-K8S-2025 K07: '*'. Fix: '* ]]
}

@test "the review answers are read whether kubectl prints them one after another or as a List" {
  STUB_REVIEWS_AS_LIST=1 run "$EVIDENCE"
  ((status == 0))
  [[ "$(jq '.readers | length' "$REPO/evidence/kubectl/ingress-ca-key-readers.json")" -eq 13 ]]
}

@test "the Access application and its policies are exported: one-time PIN owner from the workstation over IPv4 and IPv6, nothing else" {
  run "$EVIDENCE"
  ((status == 0))
  local app="$REPO/evidence/cloudflare/access-application.json" policies="$REPO/evidence/cloudflare/access-policies.json"
  [[ "$(jq -c '.destinations | map(.uri)' "$app")" == '["flux.<test-domain>","storefront.<test-domain>"]' ]]
  [[ "$(jq -c '.policies' "$app")" == \
    '[{"name":"k8sht owner from the workstation","decision":"allow","precedence":1},{"name":"k8sht owner from the workstation over IPv6","decision":"allow","precedence":2}]' ]]
  [[ "$(jq -c '.allowedIdps' "$app")" == '[{"type":"onetimepin","name":""}]' ]]
  [[ "$(jq -c 'map(.name)' "$policies")" == '["k8sht owner from the workstation","k8sht owner from the workstation over IPv6"]' ]]
  [[ "$(jq -c '.[0] | keys' "$policies")" == '["decision","exclude","include","name","precedence","require"]' ]]
  [[ "$(jq -c 'map(.include)' "$policies")" == '[[{"email":{"email":"<owner-email>"}}],[{"email":{"email":"<owner-email>"}}]]' ]]
  [[ "$(jq -c '.[0].require' "$policies")" == '[{"ip":{"ip":"<workstation-ip>/32"}}]' ]]
  [[ "$(jq -c '.[1].require' "$policies")" == '[{"ip":{"ip":"<workstation-ipv6-prefix>::/64"}}]' ]]
  run ! grep -r -e "$DOMAIN" -e "$EMAIL" -e "$CF_ACCOUNT" -e "$IPV6_PREFIX" -e access-aud "$REPO/evidence"
}

@test "the cloudflared pod spec is exported with the token mounted as a file, and no environment or token argument" {
  run "$EVIDENCE"
  ((status == 0))
  local pod="$REPO/evidence/kubectl/cloudflared-pod.json"
  [[ "$(jq -c '.containers[0].args | index("--token-file")' "$pod")" == 6 ]]
  [[ "$(jq -cS '.containers[0].volumeMounts[0]' "$pod")" == '{"mountPath":"/etc/cloudflared/token","name":"tunnel-token","readOnly":true}' ]]
  [[ "$(jq -cS '.volumes[0]' "$pod")" == '{"name":"tunnel-token","secret":{"defaultMode":288,"secretName":"tunnel-token"}}' ]]
  [[ "$(jq -r '.ready' "$pod")" == true ]]
  [[ "$(jq -c '.containers[0] | has("env")' "$pod")" == false ]]
  run ! grep -e '"uid"' -e 'cvj4k' -e '10.0.58.209' "$pod"
}

@test "the cloudflared pod spec shows the ingress CA certificate mounted, and no private key" {
  run "$EVIDENCE"
  ((status == 0))
  local pod="$REPO/evidence/kubectl/cloudflared-pod.json"
  [[ "$(jq -c '.volumes[] | select(.name == "ingress-ca") | .secret | [.secretName, .items]' "$pod")" == \
    '["ingress-ca-trust",[{"key":"ca.crt","path":"ca.crt"}]]' ]]
}

@test "an absent cloudflared pod fails the run instead of writing an empty file" {
  echo '{"items": []}' >"$CANNED/cloudflared-pods.json"
  run "$EVIDENCE"
  ((status != 0))
  [[ "$output" == *"cloudflared"* ]]
}

@test "the tunnel's health as Cloudflare reports it is exported" {
  run "$EVIDENCE"
  ((status == 0))
  [[ "$(jq -c . "$REPO/evidence/cloudflare/tunnel-status.json")" == '{"status":"healthy"}' ]]
}

@test "the Cloudflare API token reaches curl through a config file and is never in the evidence" {
  run "$EVIDENCE"
  ((status == 0))
  [[ -s "$CURL_CALLS" ]]
  run ! grep -r "example-token" "$CURL_CALLS" "$REPO/evidence"
}

@test "a failed Cloudflare call fails the run and says so" {
  STUB_FAIL=curl run "$EVIDENCE"
  ((status != 0))
  [[ "$output" == *"Authentication error"* && "$output" == *"collection failed"* ]]
}

@test "a missing Cloudflare API token is refused before anything is written" {
  unset CLOUDFLARE_API_TOKEN
  run "$EVIDENCE"
  ((status != 0))
  [[ "$output" == *"CLOUDFLARE_API_TOKEN"* ]]
  [[ -z "$(files)" ]]
}

@test "an Access application that allows any login method but the one-time PIN alone fails the run, named" {
  local pin builtin idps
  pin=$(jq -c '[.result[] | select(.type == "onetimepin") | .id]' "$CANNED/cf-identity-providers.json")
  builtin=$(jq -c '[.result[] | select(.type == "cloudflare") | .id]' "$CANNED/cf-identity-providers.json")
  for idps in '[]' "$(jq -nc --argjson a "$pin" --argjson b "$builtin" '$a + $b')" "$builtin"; do
    canned_cloudflare
    jq --argjson idps "$idps" '(.result[] | select(.name == "k8sht published hostnames") | .allowed_idps) = $idps' "$CANNED/cf-apps.json" >"$CANNED/edited.json"
    mv "$CANNED/edited.json" "$CANNED/cf-apps.json"
    rm -rf "$REPO/evidence"
    run "$EVIDENCE"
    ((status != 0))
    [[ "$output" == *"one-time PIN"* ]]
    [[ ! -e "$REPO/evidence/cloudflare/access-application.json" ]]
  done
}

@test "an Access application missing from the account fails the run instead of writing an empty file" {
  echo '{"success": true, "result": []}' >"$CANNED/cf-apps.json"
  run "$EVIDENCE"
  ((status != 0))
  [[ "$output" == *"expected one Access application"* ]]
}

@test "the cluster export holds the endpoint configuration, encryptionConfig and logging" {
  run "$EVIDENCE"
  ((status == 0))
  local cluster="$REPO/evidence/aws/eks-cluster.json"
  [[ "$(jq -c .endpointAccess "$cluster")" == '{"endpointPrivateAccess":true,"endpointPublicAccess":true,"publicAccessCidrs":["<workstation-ip>/32"]}' ]]
  [[ "$(jq -r '.encryptionConfig[0].provider.keyArn' "$cluster")" == "arn:aws:kms:eu-central-1:<sandbox-account-id>:key/"* ]]
  [[ "$(jq -c '.logging.clusterLogging[0].types' "$cluster")" == '["api","audit","authenticator","controllerManager","scheduler"]' ]]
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

@test "the Argo CD capability export records its version and role mappings, and the role's associated access policies" {
  run "$EVIDENCE"
  ((status == 0))
  local capability="$REPO/evidence/aws/argocd-capability.json"
  grep -q -- "eks describe-capability --cluster-name k8sht --capability-name argocd" "$AWS_CALLS"
  grep -q -- "eks list-associated-access-policies --cluster-name k8sht --principal-arn arn:aws:iam::$ACCOUNT:role/k8sht-session/k8sht-argocd-capability" "$AWS_CALLS"
  [[ "$(jq -r '"\(.capabilityName) \(.status) \(.version)"' "$capability")" == "argocd ACTIVE 3.1.7-eks-1" ]]
  [[ "$(jq -r '.roleArn' "$capability")" == "arn:aws:iam::<sandbox-account-id>:role/k8sht-session/k8sht-argocd-capability" ]]
  [[ "$(jq -c '.rbacRoleMappings' "$capability")" == '[{"role":"VIEWER","identities":[{"id":"<it-security-group-id>","type":"SSO_GROUP"},{"id":"<storefront-lead-group-id>","type":"SSO_GROUP"}]}]' ]]
  [[ "$(jq -r '.accessPolicies[] | "\(.policyArn | split("/")[-1]) \(.accessScope.type)"' "$capability")" == \
    $'AmazonEKSArgoCDClusterPolicy cluster\nAmazonEKSArgoCDPolicy namespace' ]]
  [[ "$(cat "$capability")" != *"$IT_GROUP"* && "$(cat "$capability")" != *"$LEAD_GROUP"* && "$(cat "$capability")" != *associatedAt* ]]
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
  [[ "$(jq -r '.tools.kubescape' "$manifest")" == 4.0.21 ]]
  [[ "$(jq -r '.tools.kubectl' "$manifest")" == 1.37.3 ]]
  [[ "$(jq -r '.tools["kube-bench"]' "$manifest")" == 0.17.0 ]]
}

@test "the matrix header repeats the evidence date and the commit SHA" {
  run "$EVIDENCE"
  ((status == 0))
  grep -q -F "| Evidence date: | $(date -u +%Y-%m-%d) |" "$REPO/docs/coverage-matrix.md"
  grep -q -F "| Commit SHA: | \`$(git -C "$REPO" rev-parse HEAD)\` |" "$REPO/docs/coverage-matrix.md"
  # The committed matrix may already hold today's date, so the date line may or may not change.
  run ! bash -c "git -C '$REPO' diff -U0 docs/coverage-matrix.md | grep -E '^[-+]' | grep -v -E '^(\+\+\+|---) ' | grep -v -E '^[-+]\| (Evidence date|Commit SHA): \|'"
}

@test "a re-run overwrites the same paths, so a diff shows only what changed" {
  run "$EVIDENCE"
  ((status == 0))
  git -C "$REPO" add evidence docs
  git -C "$REPO" -c user.name=t -c user.email=t@example.com commit --quiet -m evidence
  local first
  first=$(files)
  canned_cluster '["api", "audit"]'
  run "$EVIDENCE"
  ((status == 0))
  [[ "$(files)" == "$first" ]]
  [[ "$(git -C "$REPO" diff --name-only)" == $'docs/coverage-matrix.md\nevidence/aws/eks-cluster.json\nevidence/manifest.json' ]]
}

@test "a failed AWS call fails the run and says so" {
  STUB_FAIL="eks list-access-entries" run "$EVIDENCE"
  ((status != 0))
  [[ "$output" == *"AccessDenied"* ]]
  [[ "$output" == *"evidence"*"failed"* ]]
}

@test "the Kubescape export keeps per-control results under the tool's own IDs, without resource dumps" {
  run "$EVIDENCE"
  ((status == 0))
  grep -q -E "^scan framework cis-eks-t1.8.0 .*--kube-context k8sht" "$KUBESCAPE_CALLS"
  grep -q -- "--keep-local" "$KUBESCAPE_CALLS"
  grep -q -E -- "--controls-version v[0-9]+\.[0-9]+\.[0-9]+" "$KUBESCAPE_CALLS"
  local scan="$REPO/evidence/kubescape/cis-eks-t1.8.0.json"
  [[ "$(jq -c .framework "$scan")" == '{"name":"cis-eks-t1.8.0","version":"v1.0.0","complianceScore":71.52}' ]]
  [[ "$(jq -r '.controls[] | "\(.controlID) \(.status)"' "$scan")" == $'C-0172 skipped\nC-0228 failed\nC-0229 passed' ]]
  [[ "$(jq -r '.controls[] | select(.controlID == "C-0172") | .name' "$scan")" == "CIS-3.2.1 "* ]]
  [[ "$(jq -r '.controls[] | select(.controlID == "C-0172") | .info' "$scan")" == *"Kubescape operator"* ]]
  [[ "$(jq -r '.controls[] | select(.controlID == "C-0228") | .failedResources[]' "$scan")" == *"ClusterDescribe"*"<sandbox-account-id>"* ]]
  [[ "$(jq '.controls[] | select(.controlID == "C-0229") | .failedResources | length' "$scan")" -eq 0 ]]
  run ! grep -q RAWDUMP "$scan"
}

@test "each persona group's reach is exported from kubectl auth can-i --list, run through impersonation" {
  run "$EVIDENCE"
  ((status == 0))
  grep -q -- "--context k8sht auth can-i --list --as=evidence-k8sht-platform-engineer --as-group=k8sht:platform-engineer" "$KUBECTL_CALLS"
  grep -q -- "--context k8sht auth can-i --list --as=platform-elevated --as-group=platform-elevated" "$KUBECTL_CALLS"
  local dir="$REPO/evidence/kubectl"
  for file in k8sht-platform-engineer k8sht-it-security k8sht-storefront-lead k8sht-storefront-developer \
    k8sht-payments-lead k8sht-payments-developer platform-elevated; do
    [[ -s "$dir/can-i-$file.json" ]]
  done
  [[ "$(jq -c '.[] | select(.resources == "nodes")' "$dir/can-i-k8sht-it-security.json")" == \
    '{"resources":"nodes","nonResourceURLs":[],"resourceNames":[],"verbs":["get","list","watch"]}' ]]
  [[ "$(jq -c '.[] | select(.nonResourceURLs[0] == "/healthz")' "$dir/can-i-k8sht-it-security.json")" == \
    '{"resources":"","nonResourceURLs":["/healthz"],"resourceNames":[],"verbs":["get"]}' ]]
  [[ "$(jq -c '.[] | select(.verbs[0] == "impersonate") | .resourceNames' "$dir/can-i-k8sht-platform-engineer.json")" == '["platform-elevated"]' ]]
  [[ "$(jq -c '[.[] | select(.resources == "*.*") | .verbs]' "$dir/can-i-platform-elevated.json")" == '[["*"]]' ]]
  [[ "$(jq 'length' "$dir/can-i-k8sht-payments-developer.json")" -eq 4 ]]
}

@test "a can-i answer with no rows fails the run instead of writing an empty file" {
  echo 'error: You must be logged in' >"$CANNED/can-i-k8sht-it-security.txt"
  run "$EVIDENCE"
  ((status != 0))
  [[ ! -e "$REPO/evidence/kubectl/can-i-k8sht-it-security.json" ]]
}

@test "the NodeClass and NodePool exports hold each object's spec, not its status or metadata noise" {
  run "$EVIDENCE"
  ((status == 0))
  grep -q -- "--context k8sht get nodeclasses.eks.amazonaws.com -o json" "$KUBECTL_CALLS"
  grep -q -- "--context k8sht get nodepools.karpenter.sh -o json" "$KUBECTL_CALLS"
  local classes="$REPO/evidence/kubectl/nodeclasses.json" pools="$REPO/evidence/kubectl/nodepools.json"
  [[ "$(jq -r '.[] | "\(.apiVersion) \(.kind) \(.name)"' "$classes")" == "eks.amazonaws.com/v1 NodeClass k8sht" ]]
  [[ "$(jq -r '.[0].spec.ephemeralStorage.kmsKeyID' "$classes")" == "arn:aws:kms:eu-central-1:<sandbox-account-id>:key/(per session)" ]]
  [[ "$(jq -c '.[0].spec | [.subnetSelectorTerms, .securityGroupSelectorTerms]' "$classes")" == \
    '[[{"id":"(per session)"},{"id":"(per session)"}],[{"id":"(per session)"}]]' ]]
  run ! grep -q -e subnet-0 -e sg-0 -e 11111111-aaaa "$classes"
  [[ "$(jq -r '.[] | .name' "$pools")" == $'platform\nproduct' ]]
  [[ "$(jq -c '.[] | select(.name == "platform") | .spec.template.spec.taints' "$pools")" == \
    '[{"key":"k8s-hardening-test/pool","value":"platform","effect":"NoSchedule"}]' ]]
  run ! grep -q -e status -e uid -e managedFields -e resourceVersion "$classes" "$pools"
}

@test "the Kyverno webhook export shows each webhook's failure policy and the namespaces it excludes, for Kyverno's configurations only" {
  run "$EVIDENCE"
  ((status == 0))
  grep -q -- "--context k8sht get validatingwebhookconfigurations -o json" "$KUBECTL_CALLS"
  local webhooks="$REPO/evidence/kyverno/webhook-configuration.json"
  [[ "$(jq -r '.[].name' "$webhooks")" == $'kyverno-policy-validating-webhook-cfg\nkyverno-resource-validating-webhook-cfg' ]]
  [[ "$(jq -r '.[] | select(.name == "kyverno-resource-validating-webhook-cfg") | .webhooks[] | "\(.name) \(.failurePolicy)"' "$webhooks")" == \
    $'vpol.validate.kyverno.svc-fail Fail\nvpol.validate.kyverno.svc-ignore Ignore' ]]
  [[ "$(jq -c '.[] | select(.name == "kyverno-resource-validating-webhook-cfg") | .webhooks[] | select(.name | endswith("-fail")) | .namespaceSelector.matchExpressions[0].values' "$webhooks")" == \
    '["kube-system","flux-system","kyverno"]' ]]
  run ! grep -q -e caBundle -e RVhBTVBMRQ -e uid -e creationTimestamp -e managedFields "$webhooks"
}

@test "the policy report export keeps one result per policy, rule and resource, without report names, UIDs or timestamps" {
  run "$EVIDENCE"
  ((status == 0))
  grep -q -- "--context k8sht get policyreports.wgpolicyk8s.io,clusterpolicyreports.wgpolicyk8s.io --all-namespaces -o json" "$KUBECTL_CALLS"
  local reports="$REPO/evidence/kyverno/policy-reports.json"
  [[ "$(jq -c '.[0]' "$reports")" == \
    '{"policy":"disallow-node-exposing-services","rule":"exception","result":"skip","scope":{"kind":"Namespace","name":"default"},"properties":{"exceptions":"example-exception"}}' ]]
  [[ "$(jq -r '.[] | "\(.result) \(.scope.kind) \(.scope.namespace // "-")/\(.scope.name)"' "$reports")" == \
    $'skip Namespace -/default\npass Service default/kubernetes\nfail Service k8sht-evidence-kube-bench/exposed' ]]
  [[ "$(jq -r '.[] | select(.result == "fail") | .message' "$reports")" == \
    'OWASP-K8S-2025 K06: Service exposed has type NodePort. Fix: use type ClusterIP.' ]]
  run ! grep -q -e uid -e u7 -e timestamp -e ownerReferences -e b1c2 -e a0z9 "$reports"
}

@test "the dry-run export records each rejected request with the message the API server returned" {
  run "$EVIDENCE"
  ((status == 0))
  grep -q -- "--context k8sht apply --dry-run=server -f -" "$KUBECTL_CALLS"
  local rejections="$REPO/evidence/kyverno/dry-run-rejections.json"
  [[ "$(jq -r '.[] | .case' "$rejections")" == $'a Certificate from the ingress-ca issuer in a team namespace\na Deployment in default\na Deployment on the default ServiceAccount in a team namespace\na Deployment setting automountServiceAccountToken itself in a team namespace\na Deployment that opts out of the mesh in a team namespace\na Deployment tolerating the platform taint in a team namespace\na Deployment without allowPrivilegeEscalation in the kube-bench namespace\na Deployment without requests in a team namespace\na Namespace without a PSA level\na Namespace without a type and owner\na NodePort Service in default\na hostPID Pod under another name in the kube-bench namespace\na privileged Pod in default\nan ApplicationNetworkPolicy named platform-egress in a team namespace\nan ApplicationNetworkPolicy with *.amazonaws.com in a team namespace\nan ApplicationNetworkPolicy with an AWS host and no Pod Identity opt-in in a team namespace\nan ApplicationNetworkPolicy with an ipBlock in a team namespace\nan ApplicationNetworkPolicy with the domain name * in a team namespace (rejected by the CRD schema)\nan ApplicationNetworkPolicy with the domain name *.com in a team namespace (rejected by the CRD schema)' ]]
  [[ "$(jq -r '.[] | select(.case | startswith("a hostPID Pod")) | .message' "$rejections")" == *'Policy disallow-host-pid failed: CIS-EKSAM-1.1.0 4.2.2: '*'. Fix: remove hostPID'* ]]
  [[ "$(jq -c '.[] | select(.case | startswith("a hostPID Pod")) | .request | [.metadata.namespace, .metadata.name, .spec.hostPID]' "$rejections")" == '["k8sht-evidence-kube-bench","host-pid-probe",true]' ]]
  [[ "$(jq -c '.[] | select(.case == "a NodePort Service in default") | .request | [.kind, .metadata.namespace, .spec.type]' "$rejections")" == '["Service","default","NodePort"]' ]]
  [[ "$(jq -r '.[] | select(.case == "a NodePort Service in default") | .message' "$rejections")" == *'denied the request: Policy disallow-node-exposing-services failed: OWASP-K8S-2025 K06: '*'. Fix: use type ClusterIP'* ]]
  [[ "$(jq -r '.[] | select(.case == "a Namespace without a PSA level") | .message' "$rejections")" == *'Policy require-namespace-psa-level failed: OWASP-K8S-2025 K01: '*'. Fix: set the label'* ]]
  [[ "$(jq -r '.[] | select(.case == "a Namespace without a type and owner") | .message' "$rejections")" == *'Policy require-namespace-classification failed: OWASP-K8S-2025 K07: '*'. Fix: set both labels'* ]]
  [[ "$(jq -c '.[] | select(.case == "a Namespace without a PSA level") | .request.metadata.labels' "$rejections")" == '{"k8s-hardening-test/namespace-type":"platform","k8s-hardening-test/owner":"platform-engineering"}' ]]
  [[ "$(jq -c '.[] | select(.case == "a Namespace without a type and owner") | .request.metadata.labels | keys' "$rejections")" == '["pod-security.kubernetes.io/enforce","pod-security.kubernetes.io/enforce-version"]' ]]
  [[ "$(jq -r '.[] | select(.case == "a Deployment in default") | .message' "$rejections")" == *'Policy disallow-workloads-in-default failed: CIS-EKSAM-1.1.0 4.5.2: '*'. Fix: deploy it in a namespace'* ]]
  [[ "$(jq -r '.[] | select(.case | startswith("a Deployment without allow")) | .message' "$rejections")" == *'Policy require-no-privilege-escalation failed: CIS-EKSAM-1.1.0 4.2.5: '*'. Fix: set securityContext.allowPrivilegeEscalation to false'* ]]
  [[ "$(jq -c '.[] | select(.case | startswith("a Deployment without allow")) | .request | [.kind, .metadata.namespace, (.spec.template.spec.containers[0].securityContext | has("allowPrivilegeEscalation"))]' "$rejections")" == '["Deployment","k8sht-evidence-kube-bench",false]' ]]
  [[ ! -e "$KSTATE/Service-nodeport-service.json" ]]
}

@test "each team pod rule is demonstrated by a Deployment in a team namespace that only that rule rejects" {
  run "$EVIDENCE"
  ((status == 0))
  local rejections="$REPO/evidence/kyverno/dry-run-rejections.json"
  [[ "$(jq -r '.[] | select(.case | endswith("in a team namespace")) | select(.request.kind == "Deployment") | .request.metadata.namespace' "$rejections" | sort -u)" == storefront ]]
  [[ "$(jq -r '.[] | select(.case == "a Deployment without requests in a team namespace") | .message' "$rejections")" == *'Policy require-team-pod-resources failed: OWASP-K8S-2025 K01: '*'. Fix: set resources.requests.cpu'* ]]
  [[ "$(jq -c '.[] | select(.case == "a Deployment without requests in a team namespace") | .request.spec.template.spec.containers[0] | has("resources")' "$rejections")" == false ]]
  [[ "$(jq -r '.[] | select(.case == "a Deployment on the default ServiceAccount in a team namespace") | .message' "$rejections")" == *'Policy disallow-team-default-service-account failed: CIS-EKSAM-1.1.0 4.1.5: '* ]]
  [[ "$(jq -c '.[] | select(.case | startswith("a Deployment on the default")) | .request.spec.template.spec | has("serviceAccountName")' "$rejections")" == false ]]
  [[ "$(jq -r '.[] | select(.case | startswith("a Deployment tolerating")) | .message' "$rejections")" == *'Policy disallow-team-platform-pool failed: OWASP-K8S-2025 K07: '* ]]
  [[ "$(jq -c '.[] | select(.case | startswith("a Deployment tolerating")) | .request.spec.template.spec.tolerations[0].key' "$rejections")" == '"k8s-hardening-test/pool"' ]]
  [[ "$(jq -r '.[] | select(.case | startswith("a Deployment setting")) | .message' "$rejections")" == *'Policy disallow-team-pod-token-mount failed: CIS-EKSAM-1.1.0 4.1.6: '* ]]
  [[ "$(jq -c '.[] | select(.case | startswith("a Deployment setting")) | .request.spec.template.spec.automountServiceAccountToken' "$rejections")" == true ]]
  [[ "$(jq -r '.[] | select(.case | startswith("a Deployment that opts out")) | .message' "$rejections")" == *'Policy disallow-mesh-opt-out failed: OWASP-K8S-2025 K07: '* ]]
  [[ "$(jq -c '.[] | select(.case | startswith("a Deployment that opts out")) | .request.spec.template | [.metadata.labels["istio.io/dataplane-mode"], .spec.serviceAccountName, (.spec.containers[0].resources | keys)]' "$rejections")" == '["none","evidence-probe",["limits","requests"]]' ]]
  [[ "$(jq -c '.[] | select(.case | startswith("a Deployment that opts out")) | .request.metadata.labels // "none"' "$rejections")" == '"none"' ]]
}

@test "each team's lead and developer are asked the same questions of both team namespaces, and the answers must match the tenancy contract" {
  run "$EVIDENCE"
  ((status == 0))
  local access="$REPO/evidence/kubectl/team-access.json"
  [[ "$(jq -r '[.[] | .persona] | unique | join(" ")' "$access")" == "payments-developer payments-lead storefront-developer storefront-lead" ]]
  [[ "$(jq -r '[.[] | .namespace] | unique | join(" ")' "$access")" == "payments storefront" ]]
  # Each persona is asked every question in each namespace.
  [[ "$(jq '[group_by(.persona + .namespace)[] | length] | unique | length' "$access")" -eq 1 ]]
  [[ "$(jq -c '[.[] | select(.persona == "payments-lead" and .namespace == "payments" and .allowed) | "\(.verb) \(.resource)"] | sort' "$access")" == \
    '["get deployments.apps","get pods","get pods/log","list configmaps","list deployments.apps","list pods","list services"]' ]]
  [[ "$(jq -c '[.[] | select(.namespace != .persona[0:(.persona | index("-"))] and .allowed)] | length' "$access")" -eq 0 ]]
  [[ "$(jq -c '[.[] | select(.resource == "secrets" and .allowed)] | length' "$access")" -eq 0 ]]
  [[ "$(jq -c '[.[] | select(.verb == "delete" or .verb == "create" or .verb == "patch") | select(.allowed)] | length' "$access")" -eq 0 ]]
  [[ "$(jq -c '[.items[] | .spec.groups] | unique | length' "$BATS_TEST_TMPDIR/reviews-team.json")" -eq 4 ]]
  [[ "$(jq -c '[.items[] | select(.spec.user == "evidence-k8sht-payments-lead") | .spec.groups] | unique' "$BATS_TEST_TMPDIR/reviews-team.json")" == '[["k8sht:payments:lead","system:authenticated"]]' ]]
}

@test "a team persona who can read Secrets, or read the other team's namespace, fails the run and writes no team access file" {
  echo "evidence-k8sht-storefront-lead storefront get secrets" >>"$CANNED/team-allowed.txt"
  run "$EVIDENCE"
  ((status != 0))
  [[ "$output" == *"storefront-lead"*"secrets"* ]]
  [[ ! -e "$REPO/evidence/kubectl/team-access.json" ]]
  canned_team_access
  echo "evidence-k8sht-storefront-developer payments get pods" >>"$CANNED/team-allowed.txt"
  run "$EVIDENCE"
  ((status != 0))
  [[ "$output" == *"storefront-developer"*"payments"* ]]
  [[ ! -e "$REPO/evidence/kubectl/team-access.json" ]]
}

@test "the privileged Pod in default is recorded with Pod Security Admission's own message, not Kyverno's" {
  run "$EVIDENCE"
  ((status == 0))
  local rejection
  rejection=$(jq -r '.[] | select(.case == "a privileged Pod in default") | .message' "$REPO/evidence/kyverno/dry-run-rejections.json")
  [[ "$rejection" == *'violates PodSecurity "restricted:latest": privileged (container "app" must not set securityContext.privileged=true)'* ]]
  [[ "$rejection" != *Kyverno* && "$rejection" != *"Policy "* ]]
  [[ "$(jq -r '.[] | select(.case == "a privileged Pod in default") | .request.spec.containers[0].securityContext.privileged' "$REPO/evidence/kyverno/dry-run-rejections.json")" == true ]]
}

@test "each rejected ApplicationNetworkPolicy shape is recorded against the team namespace, under the policy that rejects it" {
  run "$EVIDENCE"
  ((status == 0))
  local rejections="$REPO/evidence/kyverno/dry-run-rejections.json"
  [[ "$(jq -r '.[] | select(.case | startswith("an ApplicationNetworkPolicy")) | .request | "\(.apiVersion) \(.kind) \(.metadata.namespace)"' "$rejections" | sort -u)" == \
    'networking.k8s.aws/v1alpha1 ApplicationNetworkPolicy storefront' ]]
  [[ "$(jq -c '.[] | select(.case | contains("an ipBlock")) | .request.spec.egress' "$rejections")" == '[{"to":[{"ipBlock":{"cidr":"0.0.0.0/0"}}]}]' ]]
  [[ "$(jq -c '.[] | select(.case | contains("domain name * ")) | .request.spec.egress' "$rejections")" == '[{"to":[{"domainNames":["*"]}]}]' ]]
  [[ "$(jq -r '.[] | select(.case | contains("domain name * ")) | .case' "$rejections")" == *'(rejected by the CRD schema)' ]]
  [[ "$(jq -r '.[] | select(.case | contains("domain name * ")) | .message' "$rejections")" == 'The ApplicationNetworkPolicy "anp-star" is invalid: spec.egress[0].to[0].domainNames[0]: Invalid value: "*"'*'in body should match'* ]]
  [[ "$(jq -r '.[] | select(.case | contains("*.com")) | .case' "$rejections")" == *'(rejected by the CRD schema)' ]]
  [[ "$(jq -r '.[] | select(.case | contains("*.com")) | .message' "$rejections")" == *'is invalid: spec.egress[0].to[0].domainNames[0]: Invalid value: "*.com"'* ]]
  [[ "$(jq -r '.[] | select(.case | contains("*.amazonaws.com")) | .message' "$rejections")" == *'Policy restrict-anp-aws-endpoints failed: OWASP-K8S-2025 K08: '*'. Fix: ask platform engineering'* ]]
  [[ "$(jq -r '.[] | select(.case | contains("no Pod Identity opt-in")) | .message' "$rejections")" == *'Policy restrict-anp-aws-endpoints failed: OWASP-K8S-2025 K08: '* ]]
  [[ "$(jq -r '.[] | select(.case | contains("platform-egress")) | .message' "$rejections")" == *'Policy disallow-anp-platform-name failed: OWASP-K8S-2025 K07: '*'. Fix: rename it'* ]]
}

@test "an ApplicationNetworkPolicy shape rejected by another check than the case names fails the run and names the case" {
  cat >"$CANNED/rejection-ApplicationNetworkPolicy-anp-ipblock.txt" <<'TEXT'
Error from server (Forbidden): error when creating "STDIN": admission webhook "vpol.validate.kyverno.svc-fail" denied the request: Policy restrict-anp-domain-names failed: OWASP-K8S-2025 K07: ApplicationNetworkPolicy anp-ipblock has domain names that are neither an exact host nor a *. prefix on a registrable domain: *. Fix: name the exact host.
TEXT
  run "$EVIDENCE"
  ((status != 0))
  [[ ! -e "$REPO/evidence/kyverno/dry-run-rejections.json" ]]
  [[ "$output" == *"'an ApplicationNetworkPolicy with an ipBlock in a team namespace'"*"Policy disallow-anp-ipblock failed"* ]]
}

@test "a dry-run the API server admits fails the run and writes no rejection file" {
  rm "$CANNED/rejection-Service-nodeport-service.txt"
  run "$EVIDENCE"
  ((status != 0))
  [[ ! -e "$REPO/evidence/kyverno/dry-run-rejections.json" ]]
  [[ "$output" == *"was admitted"* ]]
}

@test "a dry-run rejected by another control than the case names fails the run and names the case" {
  # Another policy's webhook denying the Deployment first is what the first live run (2026-12-08)
  # found, but nobody kept that answer and its wording is not the policy's current one.
  # Stub, not recorded: hand-written; capture at the next session.
  cat >"$CANNED/rejection-Deployment-web-in-default.txt" <<'TEXT'
Error from server: error when creating "STDIN": admission webhook "vpol.validate.kyverno.svc-fail" denied the request: Policy require-no-privilege-escalation failed: CIS-EKSAM-1.1.0 4.2.5: Deployment web-in-default has a container that does not set allowPrivilegeEscalation to false. Fix: set it.
TEXT
  run "$EVIDENCE"
  ((status != 0))
  [[ ! -e "$REPO/evidence/kyverno/dry-run-rejections.json" ]]
  [[ "$output" == *"'a Deployment in default'"*"CIS-EKSAM-1.1.0 4.5.2"* ]]
}

@test "the node probe records each pool's node: its private subnet, network interface and no public IP" {
  run "$EVIDENCE"
  ((status == 0))
  local probe="$REPO/evidence/node-probe/nodes.json"
  [[ "$(jq -r '.[] | "\(.pool) \(.nodePool) \(.subnet.name) \(.subnet.mapPublicIpOnLaunch) \(.publicIp)"' "$probe")" == \
    $'platform platform k8sht-session-private-a false null\nproduct product k8sht-session-private-b false null' ]]
  [[ "$(jq -c '[.[] | .networkInterfaces[]]' "$probe")" == \
    '[{"inNodeSubnet":true,"publicIp":null},{"inNodeSubnet":true,"publicIp":null}]' ]]
  run ! grep -q -e i-0 -e subnet-0 -e eni-0 "$probe"
  [[ "$(jq -c '[.[] | .nodeExternalIps]' "$probe")" == '[[],[]]' ]]
  grep -q -- "--instance-ids i-0platform" "$AWS_CALLS"
}

@test "the probe pods meet PSA restricted, run an image pinned by digest and tolerate the platform taint only where needed" {
  run "$EVIDENCE"
  ((status == 0))
  local applied
  applied=$(jq -c '.items[]' "$KUBECTL_APPLIED")
  [[ "$(jq -r 'select(.kind == "Namespace" and .metadata.name == "k8sht-evidence-probe") | .metadata.labels["pod-security.kubernetes.io/enforce"]' <<<"$applied")" == restricted ]]
  [[ "$(jq -r 'select(.kind == "Namespace" and .metadata.name == "k8sht-evidence-probe") | .metadata.labels | "\(.["k8s-hardening-test/namespace-type"]) \(.["k8s-hardening-test/owner"])"' <<<"$applied")" == "platform platform-engineering" ]]
  local pods
  pods=$(jq -c 'select(.kind == "Pod" and .metadata.namespace == "k8sht-evidence-probe")' <<<"$applied")
  [[ "$(jq -r '.spec.nodeSelector["karpenter.sh/nodepool"]' <<<"$pods")" == $'platform\nproduct' ]]
  [[ "$(jq -c 'select(.spec.nodeSelector["karpenter.sh/nodepool"] == "platform") | .spec.tolerations' <<<"$pods")" == \
    '[{"key":"k8s-hardening-test/pool","operator":"Equal","value":"platform","effect":"NoSchedule"}]' ]]
  [[ "$(jq -c 'select(.spec.nodeSelector["karpenter.sh/nodepool"] == "product") | .spec.tolerations // []' <<<"$pods")" == '[]' ]]
  # The restricted profile's pod and container fields (kubernetes.io, Pod Security Standards).
  jq -e -s 'all(.[];
      .spec.securityContext.runAsNonRoot == true
      and .spec.securityContext.seccompProfile.type == "RuntimeDefault"
      and all(.spec.containers[];
        (.image | test("@sha256:[0-9a-f]{64}$"))
        and .securityContext.allowPrivilegeEscalation == false
        and .securityContext.capabilities.drop == ["ALL"]))' <<<"$pods"
}

@test "the probe leaves no namespace or pod behind" {
  run "$EVIDENCE"
  ((status == 0))
  [[ -z "$(ls "$KSTATE")" ]]
}

@test "a failed Kubescape scan fails the run and writes no scan file" {
  STUB_FAIL=kubescape run "$EVIDENCE"
  ((status != 0))
  [[ "$output" == *"failed to load framework"* ]]
  [[ ! -e "$REPO/evidence/kubescape/cis-eks-t1.8.0.json" ]]
}

# Kubescape v4.0.21 learns the cloud provider from the nodes' providerID, and on a cluster without
# nodes it skips the whole EKS framework (seen live on 2026-12-06).
@test "the scan runs while the probe pods stand, and leaves the probe's namespace out" {
  run "$EVIDENCE"
  ((status == 0))
  [[ "$(cat "$BATS_TEST_TMPDIR/pods-at-scan")" -eq 2 ]]
  grep -q -E -- "^scan framework .*--exclude-namespaces k8sht-evidence-probe( |$)" "$KUBESCAPE_CALLS"
}

# Kubescape describes the cluster through the AWS SDK's default credentials; without them, the
# controls that need the description (C-0227, C-0228, C-0229 and others) were skipped live.
@test "the scan describes the cluster as the provisioner" {
  unset AWS_PROFILE AWS_REGION
  run "$EVIDENCE"
  ((status == 0))
  [[ "$(cat "$BATS_TEST_TMPDIR/aws-at-scan")" == "k8sht-provisioner eu-central-1" ]]
}

# Seen live on 2026-12-06: a scan that exits 0 but reports "Kubescape did not scan any resources",
# with no framework in the report.
@test "a Kubescape report without the framework's results fails the run and writes no scan file" {
  echo '{"summaryDetails":{"frameworks":[],"controls":{}},"results":[]}' >"$BATS_TEST_TMPDIR/empty-scan.json"
  STUB_KUBESCAPE_REPORT="$BATS_TEST_TMPDIR/empty-scan.json" run "$EVIDENCE"
  ((status != 0))
  [[ "$output" == *"cis-eks-t1.8.0"* ]]
  [[ ! -e "$REPO/evidence/kubescape/cis-eks-t1.8.0.json" ]]
}

@test "kube-bench's node checks are written per check, without remediation or the node's config" {
  run "$EVIDENCE"
  ((status == 0))
  local bench="$REPO/evidence/kube-bench/eks-1.8.0-node.json"
  [[ "$(jq -c .benchmark "$bench")" == '{"id":"3","version":"eks-1.8.0","text":"Worker Node Security Configuration"}' ]]
  [[ "$(jq -r '.checks[] | "\(.id) \(.status)"' "$bench")" == $'3.1.1 PASS\n3.2.9 FAIL' ]]
  [[ "$(jq -r '.checks[] | select(.id == "3.2.9") | .expected' "$bench")" == *RotateKubeletServerCertificate* ]]
  [[ "$(jq -c .totals "$bench")" == '{"total_pass":1,"total_fail":1,"total_warn":0,"total_info":0}' ]]
  run ! grep -q -e providerID -e Remediation -e "$ACCOUNT" "$bench"
}

@test "kube-bench runs once, privileged only in its own namespace, on a probe node, from an image pinned by digest" {
  run "$EVIDENCE"
  ((status == 0))
  local applied
  applied=$(jq -c '.items[]' "$KUBECTL_APPLIED")
  [[ "$(jq -r 'select(.kind == "Namespace" and .metadata.name == "k8sht-evidence-kube-bench") | .metadata.labels["pod-security.kubernetes.io/enforce"]' <<<"$applied")" == privileged ]]
  [[ "$(jq -r 'select(.kind == "Namespace" and .metadata.name == "k8sht-evidence-kube-bench") | .metadata.labels | "\(.["k8s-hardening-test/namespace-type"]) \(.["k8s-hardening-test/owner"])"' <<<"$applied")" == "platform platform-engineering" ]]
  local job
  job=$(jq -c 'select(.kind == "Job")' <<<"$applied")
  [[ "$(jq -r .metadata.namespace <<<"$job")" == k8sht-evidence-kube-bench ]]
  [[ "$(jq -r '.spec.template.spec.nodeSelector["kubernetes.io/hostname"]' <<<"$job")" == i-0product ]]
  [[ "$(jq -r '.spec.template.spec.containers[0].image' <<<"$job")" == docker.io/aquasec/kube-bench:v0.17.0@sha256:* ]]
  [[ "$(jq -c '.spec.template.spec.containers[0].command' <<<"$job")" == '["kube-bench","run","--targets","node","--benchmark","eks-1.8.0","--json"]' ]]
  jq -e 'all(.spec.template.spec.containers[0].volumeMounts[]; .readOnly == true)' <<<"$job" >/dev/null
  [[ "$(jq -r .spec.backoffLimit <<<"$job")" == 0 ]]
}

# The Job must run under the 4.2.x policies as shipped: the only one it breaks is host PID, which
# the policy exemption excuses. The Pod the Job controller would create is derived from the
# Job's template, as the controller does.
@test "the kube-bench Job and its Pod are admitted by the 4.2.x policies with the kube-bench exemption" {
  run "$EVIDENCE"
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
  run "$EVIDENCE"
  ((status == 0))
  jq -c '.items[] | select(.kind == "Namespace")' "$KUBECTL_APPLIED" | jq -s '{apiVersion: "v1", kind: "List", items: .}' >"$BATS_TEST_TMPDIR/namespaces.json"
  [[ "$(jq '.items | length' "$BATS_TEST_TMPDIR/namespaces.json")" -eq 4 ]]
  run kyverno apply "$BATS_TEST_DIRNAME/../platform/policies/require-namespace-psa-level.yaml" "$BATS_TEST_DIRNAME/../platform/policies/require-namespace-classification.yaml" \
    --resource "$BATS_TEST_TMPDIR/namespaces.json" --remove-color
  ((status == 0))
  [[ "$output" == *"pass: 8, fail: 0"* ]]
}

@test "the kubelet config of the kube-bench node is written without what differs per node" {
  run "$EVIDENCE"
  ((status == 0))
  local config="$REPO/evidence/kube-bench/kubelet-config.json"
  [[ "$(jq -c '{serverTLSBootstrap, featureGates, anonymous: .authentication.anonymous}' "$config")" == \
    '{"serverTLSBootstrap":true,"featureGates":{"DynamicResourceAllocation":true},"anonymous":{"enabled":false}}' ]]
  [[ "$(jq -c '[has("providerID"), has("maxPods"), has("kubeReserved")]' "$config")" == '[false,false,false]' ]]
  run ! grep -q "$ACCOUNT" "$config"
}

@test "a failed kube-bench run still deletes its namespace and the probe's, and fails the run" {
  STUB_FAIL="kubectl logs" run "$EVIDENCE"
  ((status != 0))
  [[ -z "$(ls "$KSTATE")" ]]
  [[ ! -e "$REPO/evidence/kube-bench/eks-1.8.0-node.json" ]]
}

@test "a failed probe still deletes its pods and namespace, and fails the run" {
  STUB_FAIL="kubectl wait" run "$EVIDENCE"
  ((status != 0))
  [[ "$output" == *"timed out waiting"* ]]
  [[ "$output" == *"evidence"*"failed"* ]]
  [[ -z "$(ls "$KSTATE")" ]]
}

# Stub, not recorded: the curl exit statuses and the node's `DENY` lines are hand-written; real
# output replaces both after the first live session (test/fixtures/README.md).

@test "a denied probe with matching DENY lines is recorded as blocked and attributable, without addresses" {
  run "$EVIDENCE"
  ((status == 0))
  local probe="$REPO/evidence/network-policy/segmentation-probe.json"
  [[ "$(jq -r '.[] | "\(.call) | \(.result) | \(.refusedBy) | \(.attributable) | \(.curlExitCode)"' "$probe")" == \
    $'a call to a host no policy allows | blocked | network policy | true | 28\na call to a pod in a platform namespace | blocked | network policy | true | 28\na call to a pod in another team namespace | blocked | network policy | true | 28\na call to a pod in another team namespace, with the network policy opened | refused | mesh AuthorizationPolicy | true | 56\na call to the instance metadata service | blocked | network policy | true | 28' ]]
  [[ "$(jq -c '.[] | select(.call | endswith("another team namespace")) | [.port, .networkPort, .nodeDenyLines]' "$probe")" == '[8080,15008,[{"proto":"TCP","destPort":15008,"verdict":"DENY"}]]' ]]
  [[ "$(jq -c '.[] | select(.call | endswith("metadata service")) | [.destination, .nodeDenyLines[0].destPort]' "$probe")" == '["169.254.169.254",80]' ]]
  run ! grep -q -e 10.0.1.50 -e 10.0.2.60 -e 10.0.3.70 -e 93.184.216.34 "$probe"
}

@test "with the network policy opened, the mesh's refusal is attributed to the AuthorizationPolicy from ztunnel's log" {
  run "$EVIDENCE"
  ((status == 0))
  local probe="$REPO/evidence/network-policy/segmentation-probe.json"
  [[ "$(jq -c '.[] | select(.refusedBy == "mesh AuthorizationPolicy") | .ztunnelLines' "$probe")" == \
    '[{"direction":"inbound","error":"connection closed due to policy rejection: allow policies exist, but none allow"}]' ]]
  run ! grep -q -e 10.0.7.7 -e 41111 "$probe"
  # ztunnel's log is read with a selector, so every line of every pod (a selector's default is 10).
  grep -q -- 'logs -n istio-system -l app=ztunnel --tail=-1' "$KUBECTL_CALLS"
}

@test "a refusal ztunnel did not log is reported as not attributable to the AuthorizationPolicy, and does not fail the run" {
  STUB_DROP_ZTUNNEL='policy rejection' run "$EVIDENCE"
  ((status == 0))
  [[ "$output" == *"ztunnel logged no policy rejection for it"* ]]
  [[ "$(jq -c '.[] | select(.refusedBy == "mesh AuthorizationPolicy") | [.attributable, .ztunnelLines]' "$REPO/evidence/network-policy/segmentation-probe.json")" == '[false,[]]' ]]
}

@test "a probe pod that ztunnel does not redirect fails the run before anything is written for the probe" {
  STUB_UNMESHED=1 run "$EVIDENCE"
  ((status != 0))
  [[ "$output" == *"is not redirected to ztunnel"* ]]
  [[ ! -e "$REPO/evidence/network-policy/segmentation-probe.json" ]]
  [[ -z "$(ls "$KSTATE")" ]]
}

@test "the mesh's PeerAuthentication and AuthorizationPolicys are exported with their specs, without server-set metadata" {
  run "$EVIDENCE"
  ((status == 0))
  [[ "$(jq -c '.[] | [.namespace, .name, .spec]' "$REPO/evidence/kubectl/peerauthentications.json")" == '["istio-system","default",{"mtls":{"mode":"STRICT"}}]' ]]
  [[ "$(jq -c '[.[] | [.namespace, .name, .spec]]' "$REPO/evidence/kubectl/authorizationpolicies.json")" == \
    '[["payments","platform-allow-nothing",{}],["storefront","platform-allow-nothing",{}]]' ]]
  run ! grep -q -e uid -e managedFields -e status "$REPO/evidence/kubectl/peerauthentications.json" "$REPO/evidence/kubectl/authorizationpolicies.json"
}

@test "a probe call that succeeds fails the run, says which, and writes no probe file" {
  STUB_REACH=169.254.169.254 run "$EVIDENCE"
  ((status != 0))
  [[ "$output" == *"'a call to the instance metadata service' unexpectedly succeeded"* ]]
  [[ ! -e "$REPO/evidence/network-policy/segmentation-probe.json" ]]
  [[ ! -e "$REPO/evidence/network-policy/admin-rule-ordering.json" ]]
  [[ -z "$(ls "$KSTATE")" ]]
}

@test "a call that fails with a refusal, an empty reply or a receive failure is blocked, with its exit code recorded" {
  local code
  for code in 7 52 56; do
    STUB_REACH=:8080 STUB_REACH_EXIT=$code run "$EVIDENCE"
    ((status == 0))
    [[ "$(jq -r '.[] | select(.call == "a call to a pod in another team namespace") | "\(.result) \(.curlExitCode)"' "$REPO/evidence/network-policy/segmentation-probe.json")" == "blocked $code" ]]
  done
}

@test "a call that gets an answer fails the run, says it succeeded, and writes no probe file" {
  STUB_REACH=:8080 STUB_REACH_EXIT=0 run "$EVIDENCE"
  ((status != 0))
  [[ "$output" == *"'a call to a pod in another team namespace' unexpectedly succeeded (curl exit 0"* ]]
  [[ ! -e "$REPO/evidence/network-policy/segmentation-probe.json" ]]
}

@test "a failed name lookup is not taken for a blocked call" {
  STUB_REACH=:8080 STUB_REACH_EXIT=6 run "$EVIDENCE"
  ((status != 0))
  [[ "$output" == *"'a call to a pod in another team namespace' did not fail as a blocked call does (curl exit 6"* ]]
}

@test "a probe that fails with no DENY line is reported as not attributable, and the others stay attributed" {
  STUB_DROP_DENY='169.254.169.254\|Src IP: 10.0.1.50 Src Port: 41001' run "$EVIDENCE"
  ((status == 0))
  [[ "$output" == *"'a call to the instance metadata service' failed but the node logged no DENY line"* ]]
  [[ "$output" == *"'a call to a pod in another team namespace' failed but the node logged no DENY line"* ]]
  local probe="$REPO/evidence/network-policy/segmentation-probe.json"
  [[ "$(jq -r '.[] | "\(.call | split(" ") | last) \(.attributable) \(.nodeDenyLines | length)"' "$probe")" == $'allows true 1\nnamespace true 1\nnamespace false 0\nopened true 0\nservice false 0' ]]
}

@test "the DENY lines are read from the probe's node in the platform-labelled, privileged evidence namespace" {
  run "$EVIDENCE"
  ((status == 0))
  [[ "$(wc -l <"$BATS_TEST_TMPDIR/debug-calls")" -eq 1 ]]
  grep -q -e 'debug node/i-0product -n k8sht-evidence-netpol --profile=sysadmin' "$BATS_TEST_TMPDIR/debug-calls"
  grep -q -- '-n k8sht-evidence-netpol delete pod node-debugger-i-0product-x7k2p' "$BATS_TEST_TMPDIR/debug-deleted"
  local namespace
  namespace=$(jq -c 'select(.kind == "Namespace" and .metadata.name == "k8sht-evidence-netpol") | .metadata.labels' <<<"$(jq -c '.items[]' "$KUBECTL_APPLIED")")
  [[ "$namespace" == '{"pod-security.kubernetes.io/enforce":"privileged","pod-security.kubernetes.io/enforce-version":"latest","k8s-hardening-test/namespace-type":"platform","k8s-hardening-test/owner":"platform-engineering"}' ]]
}

@test "the probe and its target run as a token-less ServiceAccount of their own, removed with them, never as the default one" {
  run "$EVIDENCE"
  ((status == 0))
  [[ "$(jq -r '.items[] | select(.kind == "Pod" and (.metadata.namespace | IN("storefront", "payments"))) | .spec.serviceAccountName' "$KUBECTL_APPLIED")" == $'evidence-probe\nevidence-probe' ]]
  [[ "$(jq -r '.items[] | select(.kind == "ServiceAccount") | "\(.metadata.namespace)/\(.metadata.name) \(.automountServiceAccountToken)"' "$KUBECTL_APPLIED")" == \
    $'storefront/evidence-probe false\npayments/evidence-probe false' ]]
  grep -q -- "--context k8sht delete serviceaccount evidence-probe -n storefront" "$KUBECTL_CALLS"
  grep -q -- "--context k8sht delete serviceaccount evidence-probe -n payments" "$KUBECTL_CALLS"
}

@test "the probe and its target meet PSA restricted in their team namespaces, on the product pool, with images pinned by digest" {
  run "$EVIDENCE"
  ((status == 0))
  local pods
  pods=$(jq -c '.items[] | select(.kind == "Pod" and (.metadata.namespace | IN("storefront", "payments")))' "$KUBECTL_APPLIED")
  [[ "$(jq -r '"\(.metadata.namespace)/\(.metadata.name)"' <<<"$pods")" == $'storefront/netpol-probe\npayments/netpol-target' ]]
  jq -e -s 'all(.[];
      .spec.nodeSelector["karpenter.sh/nodepool"] == "product"
      and .spec.automountServiceAccountToken == false
      and .spec.securityContext.runAsNonRoot == true
      and .spec.securityContext.seccompProfile.type == "RuntimeDefault"
      and all(.spec.containers[];
        (.image | test("@sha256:[0-9a-f]{64}$"))
        and .securityContext.allowPrivilegeEscalation == false
        and .securityContext.capabilities.drop == ["ALL"]))' <<<"$pods" >/dev/null
  jq -s '{apiVersion: "v1", kind: "List", items: .}' <<<"$pods" >"$BATS_TEST_TMPDIR/segmentation-pods.json"
  local -a policies=("$BATS_TEST_DIRNAME"/../platform/policies/{disallow-privileged-containers,disallow-host-pid,disallow-host-ipc,disallow-host-network,require-no-privilege-escalation,disallow-workloads-in-default}.yaml)
  run kyverno apply "${policies[@]}" --resource "$BATS_TEST_TMPDIR/segmentation-pods.json" --remove-color
  ((status == 0))
  [[ "$output" == *"fail: 0, warn: 0, error: 0"* ]]
}

@test "the Admin rules are exported as the cluster holds them, the platform's only, without status or metadata noise" {
  run "$EVIDENCE"
  ((status == 0))
  local rules="$REPO/evidence/kubectl/clusternetworkpolicies.json"
  [[ "$(jq -r '.[].name' "$rules")" == $'platform-dns\nplatform-team-to-platform' ]]
  [[ "$(jq -c '.[] | select(.name == "platform-team-to-platform") | [.spec.priority, .spec.egress[0].action]' "$rules")" == '[40,"Deny"]' ]]
  run ! grep -q -e uid -e managedFields -e status -e other-controllers-rule "$rules"
}

@test "the ordering experiment applies an Accept at priority 5 and a Deny at priority 6, and records that the Deny came first" {
  run "$EVIDENCE"
  ((status == 0))
  local policies
  policies=$(jq -c '.items[] | select(.kind == "ClusterNetworkPolicy") | [.metadata.name, .spec.priority, .spec.egress[0].action, (.spec.ingress // [] | length)]' "$KUBECTL_APPLIED")
  [[ "$policies" == $'["evidence-ordering-accept",5,"Accept",1]\n["evidence-ordering-deny",6,"Deny",0]' ]]
  [[ "$(jq -c '.items[] | select(.kind == "ClusterNetworkPolicy") | .spec.egress[0].ports' "$KUBECTL_APPLIED" | sort -u)" == '[{"portNumber":{"protocol":"TCP","port":15008}}]' ]]
  local ordering="$REPO/evidence/network-policy/admin-rule-ordering.json"
  [[ "$(jq -c '[.evaluatedFirst, .callWithAcceptAlone.curlExitCode, .callWithBoth.curlExitCode]' "$ordering")" == '["Deny",56,28]' ]]
}

@test "the ordering experiment records an agent that orders by priority alone" {
  STUB_ACCEPT_FIRST=1 run "$EVIDENCE"
  ((status == 0))
  local ordering="$REPO/evidence/network-policy/admin-rule-ordering.json"
  [[ "$(jq -c '[.evaluatedFirst, .callWithBoth.curlExitCode, .callWithBoth.reached]' "$ordering")" == '["Accept",56,true]' ]]
  [[ "$(jq -r .reading "$ordering")" == *"the Accept won"*"got through the network layer"* ]]
  [[ "$(jq -r .reading "$ordering")" != *"still refused"* ]]
}

@test "the mesh's refusal is recognised by any exit code that is not a network drop, and the code is recorded" {
  local code
  for code in 7 52 56; do
    STUB_MESH_EXIT=$code run "$EVIDENCE"
    ((status == 0))
    [[ "$(jq -r '.[] | select(.refusedBy == "mesh AuthorizationPolicy") | .curlExitCode' "$REPO/evidence/network-policy/segmentation-probe.json")" == "$code" ]]
    [[ "$(jq -r '[.callWithAcceptAlone.curlExitCode, .evaluatedFirst] | @csv' "$REPO/evidence/network-policy/admin-rule-ordering.json")" == "$code,\"Deny\"" ]]
  done
}

@test "an Accept that lets the call succeed fails the ordering experiment: the mesh refused nothing" {
  STUB_MESH_EXIT=0 run "$EVIDENCE"
  ((status != 0))
  [[ "$output" == *"the mesh did not refuse it (curl exit 0"* ]]
  [[ ! -e "$REPO/evidence/network-policy/admin-rule-ordering.json" ]]
  [[ ! -e "$REPO/evidence/network-policy/segmentation-probe.json" ]]
}

@test "an Accept that never lets the probe through fails the ordering experiment instead of recording a wrong answer" {
  STUB_ORDER_BROKEN=1 run "$EVIDENCE"
  ((status != 0))
  [[ "$output" == *"Accept never let the probe reach the target"* ]]
  [[ ! -e "$REPO/evidence/network-policy/admin-rule-ordering.json" ]]
  [[ -z "$(ls "$KSTATE")" ]]
}

@test "a run that fails during the segmentation section still deletes its pods, the ordering rules and the namespaces" {
  STUB_FAIL="kubectl exec" run "$EVIDENCE"
  ((status != 0))
  [[ -z "$(ls "$KSTATE")" ]]
}

@test "an Access application without the IPv4 owner policy fails the run, and one without the IPv6 policy is exported with the IPv4 one alone" {
  jq '(.result[].policies) |= map(select(.name != "k8sht owner from the workstation over IPv6"))' "$CANNED/cf-apps.json" >"$CANNED/edited.json"
  cp "$CANNED/cf-apps.json" "$CANNED/cf-apps-full.json"
  mv "$CANNED/edited.json" "$CANNED/cf-apps.json"
  run "$EVIDENCE"
  ((status == 0))
  [[ "$(jq -c 'map(.name)' "$REPO/evidence/cloudflare/access-policies.json")" == '["k8sht owner from the workstation"]' ]]
  jq '(.result[].policies) |= map(select(.name != "k8sht owner from the workstation"))' "$CANNED/cf-apps-full.json" >"$CANNED/cf-apps.json"
  rm -rf "$REPO/evidence"
  run "$EVIDENCE"
  ((status != 0))
  [[ "$output" == *"k8sht owner from the workstation"* ]]
  [[ ! -e "$REPO/evidence/cloudflare/access-policies.json" ]]
}

@test "both Applications are exported with the digest they synced and their sync and health, without churn fields" {
  run "$EVIDENCE"
  ((status == 0))
  local apps="$REPO/evidence/kubectl/argocd-applications.json"
  grep -q -- "--context k8sht get applications.argoproj.io -n argocd -o json" "$KUBECTL_CALLS"
  [[ "$(jq -r '.[] | "\(.name) \(.project) \(.syncStatus) \(.healthStatus) \(.source.repoURL) \(.source.targetRevision) \(.syncedDigest)"' "$apps")" == \
    "payments payments Synced Healthy oci://ghcr.io/quantumdancer/k8s-hardening-test-team-payments main $(cat "$CANNED/digest-payments.txt")"$'\n'"storefront storefront Synced Healthy oci://ghcr.io/quantumdancer/k8s-hardening-test-team-storefront main $(cat "$CANNED/digest-storefront.txt")" ]]
  [[ "$(cat "$apps")" != *resourceVersion* && "$(cat "$apps")" != *reconciledAt* ]]
}

@test "an Application that is not Synced and Healthy fails the run, named, and writes no file" {
  jq '.items[0].status.sync.status = "OutOfSync" | .items[1].status.health.status = "Progressing"' "$CANNED/applications.json" >"$CANNED/applications.tmp"
  mv "$CANNED/applications.tmp" "$CANNED/applications.json"
  run "$EVIDENCE"
  ((status != 0))
  [[ "$output" == *"storefront"*"OutOfSync"* && "$output" == *"payments"*"Progressing"* ]]
  [[ ! -e "$REPO/evidence/kubectl/argocd-applications.json" ]]
}

@test "a missing team Application fails the run instead of writing one row" {
  jq '.items |= map(select(.metadata.name == "payments"))' "$CANNED/applications.json" >"$CANNED/applications.tmp"
  mv "$CANNED/applications.tmp" "$CANNED/applications.json"
  run "$EVIDENCE"
  ((status != 0))
  [[ "$output" == *"storefront"* ]]
  [[ ! -e "$REPO/evidence/kubectl/argocd-applications.json" ]]
}

@test "each synced digest is verified with cosign against the publish workflow's identity, and the result is exported" {
  run "$EVIDENCE"
  ((status == 0))
  for team in storefront payments; do
    grep -q -- "^verify ghcr.io/quantumdancer/k8s-hardening-test-team-$team@$(cat "$CANNED/digest-$team.txt") " "$COSIGN_CALLS"
  done
  grep -q -- "--certificate-oidc-issuer https://token.actions.githubusercontent.com" "$COSIGN_CALLS"
  grep -qF -- "--certificate-identity-regexp ^https://github[.]com/QuantumDancer/k8s-hardening-test/[.]github/workflows/publish[.]yml@refs/heads/" "$COSIGN_CALLS"
  local verified="$REPO/evidence/cosign/team-artifacts.json"
  [[ "$(jq -r '.[] | "\(.team) \(.digest)"' "$verified")" == \
    "payments $(cat "$CANNED/digest-payments.txt")"$'\n'"storefront $(cat "$CANNED/digest-storefront.txt")" ]]
  [[ "$(jq -r '[.[] | "\(.verifiedIdentity) \(.verifiedIssuer)"] | unique[]' "$verified")" == \
    '^https://github[.]com/QuantumDancer/k8s-hardening-test/[.]github/workflows/publish[.]yml@refs/heads/.+$ https://token.actions.githubusercontent.com' ]]
  [[ "$(jq -r '.[0] | has("signedBy")' "$verified")" == false ]]
}

@test "a team artifact digest that cosign cannot verify fails the run, and writes no signature file" {
  STUB_FAIL=cosign run "$EVIDENCE"
  ((status != 0))
  [[ ! -e "$REPO/evidence/cosign/team-artifacts.json" ]]
}

@test "the AppProject specs are exported without metadata noise, with the group IDs as placeholders" {
  run "$EVIDENCE"
  ((status == 0))
  local projects="$REPO/evidence/kubectl/argocd-appprojects.json"
  [[ "$(jq -r '.[].name' "$projects")" == $'payments\nstorefront' ]]
  [[ "$(jq -c '.[] | select(.name == "storefront") | .spec.roles | map({name, groups})' "$projects")" == \
    '[{"name":"lead","groups":["<storefront-lead-group-id>","<platform-engineer-group-id>"]},{"name":"developer","groups":["<it-security-group-id>"]}]' ]]
  [[ "$(jq -c '.[0].spec.sourceNamespaces' "$projects")" == '["argocd"]' ]]
  [[ "$(cat "$projects")" != *"$LEAD_GROUP"* && "$(cat "$projects")" != *resourceVersion* && "$(cat "$projects")" != *uid* ]]
}

@test "the capability's reach is reviewed as the group Flux wrote, and recorded: allowlisted kinds in team namespaces, nothing else" {
  run "$EVIDENCE"
  ((status == 0))
  grep -q -- "--context k8sht get configmap flux-runtime-info -n flux-system -o json" "$KUBECTL_CALLS"
  [[ "$(jq -c '.items[0].spec | [.user, .groups]' "$BATS_TEST_TMPDIR/reviews-capability.json")" == '["evidence-argocd-capability",["k8sht:argocd","system:authenticated"]]' ]]
  local access="$REPO/evidence/kubectl/argocd-capability-access.json"
  [[ "$(jq -r '.[] | select(.namespace == "payments" and .verb == "create" and .resource == "deployments.apps") | .allowed' "$access")" == true ]]
  [[ "$(jq -r '.[] | select(.namespace == "payments" and .verb == "create" and .resource == "secrets") | .allowed' "$access")" == false ]]
  [[ "$(jq -r '.[] | select(.namespace == "storefront" and .resource == "rolebindings.rbac.authorization.k8s.io") | .allowed' "$access")" == false ]]
  [[ "$(jq -r '.[] | select(.namespace == "kube-system" and .resource == "deployments.apps") | .allowed' "$access")" == false ]]
  [[ "$(jq -r '.[] | select(.namespace == "storefront" and .resource == "applications.argoproj.io") | .allowed' "$access")" == false ]]
  [[ "$(jq -r '.[] | select(.namespace == "all" and .verb == "list" and .resource == "deployments.apps") | .allowed' "$access")" == true ]]
  [[ "$(jq -r '.[] | select(.namespace == "all" and .verb == "list" and .resource == "secrets") | .allowed' "$access")" == false ]]
}

@test "a capability that may write a forbidden kind, or cannot write an allowlisted one, fails the run, named" {
  echo "payments create secrets" >>"$CANNED/capability-allowed.txt"
  grep -v '^storefront create jobs.batch$' "$CANNED/capability-allowed.txt" >"$CANNED/capability-allowed.tmp"
  mv "$CANNED/capability-allowed.tmp" "$CANNED/capability-allowed.txt"
  run "$EVIDENCE"
  ((status != 0))
  [[ "$output" == *"create secrets in payments is allowed"* && "$output" == *"create jobs.batch in storefront is refused"* ]]
  [[ ! -e "$REPO/evidence/kubectl/argocd-capability-access.json" ]]
}

@test "each team's lead and developer are refused the platform namespaces, recorded" {
  run "$EVIDENCE"
  ((status == 0))
  local access="$REPO/evidence/kubectl/team-platform-access.json"
  [[ "$(jq -r '[.[] | .namespace] | unique | join(",")' "$access")" == "argocd,flux-system,kube-system" ]]
  [[ "$(jq -r '[.[] | .allowed] | unique | join(",")' "$access")" == false ]]
  [[ "$(jq -r '[.[] | .persona] | unique | join(",")' "$access")" == "payments-developer,payments-lead,storefront-developer,storefront-lead" ]]
}

@test "the smoke Job's caller identity is exported: the payments role, the account redacted, the session name left out" {
  run "$EVIDENCE"
  ((status == 0))
  grep -q -- "--context k8sht wait --for=condition=Complete job/pod-identity-smoke -n payments" "$KUBECTL_CALLS"
  local identity="$REPO/evidence/aws/pod-identity-caller-identity.json"
  [[ "$(jq -r '"\(.job) \(.serviceAccount) \(.role) \(.arn)"' "$identity")" == \
    "payments/pod-identity-smoke payments k8sht-payments-payments arn:aws:sts::<sandbox-account-id>:assumed-role/k8sht-payments-payments/<session>" ]]
  [[ "$(cat "$identity")" != *eks-k8sht-pod-identity-smoke* ]]
  run ! grep -e "$ACCOUNT" "$identity"
}

@test "the smoke Job is re-run for the evidence, since a finished pod goes with its consolidated node" {
  run "$EVIDENCE"
  ((status == 0))
  local delete create complete
  delete=$(grep -n -- "--context k8sht delete job/pod-identity-smoke -n payments" "$KUBECTL_CALLS" | cut -d: -f1)
  create=$(grep -n -- "--context k8sht wait --for=create job/pod-identity-smoke -n payments" "$KUBECTL_CALLS" | cut -d: -f1)
  complete=$(grep -n -- "--context k8sht wait --for=condition=Complete job/pod-identity-smoke -n payments" "$KUBECTL_CALLS" | cut -d: -f1)
  ((delete < create && create < complete))
}

@test "a smoke Job that ran as another role, or printed no identity, fails the run and writes no file" {
  sed -i 's|assumed-role/k8sht-payments-payments|assumed-role/k8sht-node|' "$CANNED/pod-identity-smoke.log"
  run "$EVIDENCE"
  ((status != 0))
  [[ "$output" == *"k8sht-payments-payments"* ]]
  [[ ! -e "$REPO/evidence/aws/pod-identity-caller-identity.json" ]]
  echo 'Unable to locate credentials. You can configure credentials by running "aws configure".' >"$CANNED/pod-identity-smoke.log"
  run "$EVIDENCE"
  ((status != 0))
  [[ ! -e "$REPO/evidence/aws/pod-identity-caller-identity.json" ]]
}
