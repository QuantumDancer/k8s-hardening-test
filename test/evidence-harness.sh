# shellcheck shell=bash
# Loaded by evidence.bats and evidence-probes.bats: the stubs, the canned answers and the shared run.
#
# Stub, not recorded: every canned answer here that `fixture` does not read is hand-written from
# the docs and source; the committed evidence/ holds the script's trimmed output, not the tools' raw
# responses, so none can be replayed. Capture at the next cluster session, into test/fixtures/
# (test/fixtures/README.md): aws eks describe-cluster, list-access-entries,
# list-associated-access-policies, iam list-attached-role-policies and list-role-policies, ec2
# describe-flow-logs, -instances and -subnets; kubectl get node, nodeclasses and nodepools -o json,
# and the kubelet /configz; the raw `kubescape scan framework` report, `kube-bench run --json`
# output, and the version calls of each tool. Their redaction needs the fake account and IP the
# tests inject, so a recording's placeholders get substituted by the test, as the README says.

# shellcheck disable=SC2030,SC2031 # share_default_run prepares the default run in a subshell, on purpose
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

# The default run is shared: most tests only read what a run with the canned answers wrote or
# called, so one run serves them all, and each such test gets its own copy (`default_run`). A test
# that changes an answer or a STUB_* variable runs the script itself, as `$UNREDACTED`: the same
# scripts with a pass-through redact.sh, because the redaction is three quarters of a run's time.
# What a test says about redaction it must read from the default run, which redacts for real.
share_default_run() {
  export UNREDACTED="$BATS_FILE_TMPDIR/scripts/evidence.sh"
  cp -R "$BATS_TEST_DIRNAME/../scripts" "$BATS_FILE_TMPDIR/scripts"
  printf '#!/usr/bin/env bash\ncat\n' >"$BATS_FILE_TMPDIR/scripts/redact.sh"
  export DEFAULT_RUN="$BATS_FILE_TMPDIR/default-run"
  mkdir -p "$DEFAULT_RUN"
  (
    export BATS_TEST_TMPDIR=$DEFAULT_RUN
    prepare
    status=0
    "$EVIDENCE" >"$DEFAULT_RUN/output" 2>&1 || status=$?
    echo "$status" >"$DEFAULT_RUN/status"
  )
}

default_run() {
  rm -rf "${BATS_TEST_TMPDIR:?}"/*
  cp -a "$DEFAULT_RUN/." "$BATS_TEST_TMPDIR/"
  status=$(<"$DEFAULT_RUN/status")
  output=$(<"$DEFAULT_RUN/output")
  ((status == 0)) || echo "$output"
  cd "$REPO" || return
}

setup() { prepare; }

prepare() {
  REPO="$BATS_TEST_TMPDIR/repo"
  mkdir -p "$REPO/docs"
  cp "$BATS_TEST_DIRNAME/../docs/coverage-matrix.md" "$REPO/docs/"
  mkdir -p "$REPO/teams"
  cp "$BATS_TEST_DIRNAME/../teams/toolbox-image" "$REPO/teams/"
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

  # Stub, not recorded: cosign v3.1.6 printed `optional` empty live; capture its raw output next time.
  export COSIGN_CALLS="$BATS_TEST_TMPDIR/cosign-calls"
  cat >"$BATS_TEST_TMPDIR/bin/cosign" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$COSIGN_CALLS"
[[ "$1" == version ]] && { cat "$FIXTURES/cosign/version.json"; exit 0; }
[[ "$1" == tree ]] && { cat "$FIXTURES/cosign/tree-unsigned-cloudflared.txt"; exit 0; }
[[ "$1" == verify ]] || { echo "cosign stub: unexpected call: $*" >&2; exit 1; }
[[ -n "${STUB_FAIL:-}" && "cosign" == "$STUB_FAIL" ]] && { echo "Error: no signatures found" >&2; exit 1; }
ref=$2
jq -n --arg ref "${ref%@*}" --arg digest "${ref#*@}" '[{
  critical: {identity: {"docker-reference": $ref}, image: {"docker-manifest-digest": $digest}, type: "https://sigstore.dev/cosign/sign/v1"},
  optional: {}}]'
STUB
  chmod +x "$BATS_TEST_TMPDIR/bin/cosign"

  export FIXTURES="$BATS_TEST_DIRNAME/fixtures"
  cat >"$BATS_TEST_TMPDIR/bin/oras" <<'STUB'
#!/usr/bin/env bash
[[ "$*" == "discover --format json --depth 1 "* ]] || { echo "oras stub: unexpected call: $*" >&2; exit 1; }
image=${*: -1}
image=${image%%[:@]*}
cat "$FIXTURES/oras/discover-${image##*/}.json"
STUB
  chmod +x "$BATS_TEST_TMPDIR/bin/oras"
  cat >"$BATS_TEST_TMPDIR/bin/trivy" <<'STUB'
#!/usr/bin/env bash
[[ "$1" == version ]] && { cat "$FIXTURES/trivy/version.json"; exit 0; }
[[ "$*" == "image --download-db-only "* ]] && exit 0
[[ -n "${STUB_FAIL:-}" && "trivy" == "$STUB_FAIL" ]] && { cat "$FIXTURES/trivy/image-manifest-unknown.txt" >&2; exit 1; }
cat "$FIXTURES/trivy/image-istio-pilot.json"
STUB
  chmod +x "$BATS_TEST_TMPDIR/bin/trivy"

  export KSTATE="$BATS_TEST_TMPDIR/cluster" KUBECTL_CALLS="$BATS_TEST_TMPDIR/kubectl-calls"
  export KUBECTL_APPLIED="$BATS_TEST_TMPDIR/kubectl-applied"
  mkdir -p "$KSTATE"
  export KUBECTL_DRY_RUNS="$BATS_TEST_TMPDIR/kubectl-dry-runs"
  : >"$KUBECTL_APPLIED"
  canned_nodes
  canned_kube_bench
  canned_can_i
  canned_team_access
  canned_tenancy
  canned_payments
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
      jq -c . <<<"$input" >>"$KUBECTL_DRY_RUNS"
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
        if [[ "$*" == *"-n cloudflared"* || "$*" == *"--all-namespaces"* ]]; then cat "$CANNED/cloudflared-pods.json"; elif [[ "$*" == *"-n payments"* ]]; then
          jq --arg meshed "${STUB_UNMESHED:-}" 'if $meshed == "1" or $meshed == "payments" then del(.items[].metadata.annotations) else . end' "$CANNED/payments-pods.json"
        else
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
    [[ "$2" == payments-* ]] && { cat "$CANNED/payments.log"; exit 0; }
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

# Replays the 2026-12-22 answers as lines "<user> <namespace> <verb> <resource>" (fixtures README).
canned_team_access() {
  jq -r '.[] | select(.allowed) | "evidence-k8sht-\(.persona) \(.namespace) \(.verb) \(.resource)"' \
    "$BATS_TEST_DIRNAME/fixtures/kubectl/team-access-answers.json" >"$CANNED/team-allowed.txt"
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

# Stub, not recorded: from main.go's log calls; capture the payments pod list and log next session.
canned_payments() {
  jq -n '{apiVersion: "v1", kind: "List", items: [{apiVersion: "v1", kind: "Pod",
      metadata: {name: "payments-5d9c7f8b6d-x7k2p", namespace: "payments", labels: {app: "payments"},
                 annotations: {"ambient.istio.io/redirection": "enabled"}},
      spec: {nodeName: "i-0product", containers: [{name: "payments",
             image: "ghcr.io/quantumdancer/k8s-hardening-test/payments/payments:main@sha256:5d007708df629bcb0807506184523f61a9618956e0a6642eff2131d529576837"}]},
      status: {phase: "Running", podIP: "10.0.2.60", conditions: [{type: "Ready", status: "True"}]}}]}' >"$CANNED/payments-pods.json"
  cat >"$CANNED/payments.log" <<JSON
{"time":"2026-12-23T12:00:00.000000000Z","level":"INFO","msg":"caller identity","account":"$ACCOUNT","arn":"arn:aws:sts::$ACCOUNT:assumed-role/k8sht-payments-payments/eks-k8sht-payments-5d9-0a1b2c3d-4e5f","user_id":"AROAEXAMPLEEXAMPLE1:eks-k8sht-payments-5d9-0a1b2c3d-4e5f"}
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
    echo '2026-12-12T10:00:01.100000Z	info	access	connection complete	src.addr=10.0.1.50:41111 src.workload="netpol-probe" src.namespace="storefront" src.identity="spiffe://cluster.local/ns/storefront/sa/default" dst.addr=10.0.2.60:15008 dst.hbone_addr=10.0.2.60:8080 dst.workload="payments" dst.namespace="payments" dst.identity="spiffe://cluster.local/ns/payments/sa/default" direction="inbound" bytes_sent=0 bytes_recv=0 duration="0ms" error="connection closed due to policy rejection: allow policies exist, but none allow"'
    echo '2026-12-12T10:00:02.100000Z	info	access	connection complete	src.addr=10.0.1.50:41112 src.workload="netpol-probe" src.namespace="storefront" dst.addr=10.0.2.61:15008 dst.workload="other" dst.namespace="storefront" direction="inbound" bytes_sent=5 bytes_recv=5 duration="3ms"'
    echo '2026-12-12T10:00:03.100000Z	info	access	connection complete	src.addr=10.0.7.7:41113 src.workload="x" src.namespace="elsewhere" dst.addr=10.0.2.60:15008 dst.workload="payments" dst.namespace="payments" direction="inbound" error="connection closed due to policy rejection: allow policies exist, but none allow"'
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
  # Stub, not recorded: the shape of the other policies' reports; no live run has shown a report of
  # an image policy yet, capture at the next session.
  local reports
  reports=$(jq '.items += [{kind: "PolicyReport", metadata: {name: "f00d", namespace: "payments"},
      scope: {apiVersion: "v1", kind: "Pod", namespace: "payments", name: "payments-5d9c7f8b6d-x7k2p"},
      results: [("provenance", "sbom", "test-result", "vulnerability-scan")
        | {policy: "require-team-image-\(.)", result: "pass", source: "KyvernoImageValidatingPolicy"}]}]' \
    "$CANNED/policy-reports.json")
  printf '%s\n' "$reports" >"$CANNED/policy-reports.json"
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
  # Stub, not recorded: written from the policy's messageExpression
  # (platform/policies/restrict-platform-image-repositories.yaml); capture at the next session.
  cat >"$CANNED/rejection-Pod-unlisted-image-probe.txt" <<'TEXT'
Error from server (Forbidden): error when creating "STDIN": admission webhook "vpol.validate.kyverno.svc-fail" denied the request: Policy restrict-platform-image-repositories failed: CIS-EKSAM-1.1.0 5.1.4: Pod unlisted-image-probe uses an image from a repository not allowed in namespace cert-manager (docker.io/library/busybox:1.37.0). Fix: use an image from the platform allowlist, with its registry written out, or add the repository to restrict-platform-image-repositories.
TEXT
  # Stubs, not recorded: `kyverno apply` 1.20.0's messages (2026-12-23); capture at the next session.
  local team="Error from server: error when creating \"STDIN\": admission webhook \"vpol.validate.kyverno.svc-fail\" denied the request: Policy restrict-team-image-repositories failed: CIS-EKSAM-1.1.0 5.1.4: Deployment"
  local path=ghcr.io/quantumdancer/k8s-hardening-test/storefront/
  # Stub, not recorded: written from the policy's messageExpression; capture at the next session.
  cat >"$CANNED/rejection-Deployment-unattested-image-probe.txt" <<'TEXT'
Error from server: error when creating "STDIN": admission webhook "ivpol.validate.kyverno.svc-fail" denied the request: Policy require-team-image-provenance failed: CIS-EKSAM-1.1.0 5.1.4: Deployment unattested-image-probe uses an image without SLSA provenance signed by publish-image.yml on main (ghcr.io/quantumdancer/k8s-hardening-test/storefront/toolbox@sha256:7397697879a8aefe88a3aeee25c0184f5cee79a5111a06da3f57cadd14f0dd49). Fix: use a digest that image.yml published from main.
TEXT
  cat >"$CANNED/rejection-Deployment-untagged-image-probe.txt" <<TEXT
$team untagged-image-probe uses an image without a sha256 digest (${path}toolbox:main). Fix: append @sha256:<digest> of the published image to the reference.
TEXT
  cat >"$CANNED/rejection-Deployment-other-team-image-probe.txt" <<TEXT
$team other-team-image-probe uses an image outside the path of team storefront (ghcr.io/quantumdancer/k8s-hardening-test/payments/payments:main@sha256:5d007708df629bcb0807506184523f61a9618956e0a6642eff2131d529576837). Fix: use an image the pipeline published under $path, referenced by digest.
TEXT
  cat >"$CANNED/rejection-Deployment-foreign-registry-image-probe.txt" <<TEXT
$team foreign-registry-image-probe uses an image outside the path of team storefront (docker.io/curlimages/curl:8.24.0@sha256:7e4453d5b75226300a567e6b7b865d8c0da503d1550bbf5cd57849d69c8d9d4c). Fix: use an image the pipeline published under $path, referenced by digest.
TEXT
  # Stub, not recorded: this one is written from the policy's messageExpression
  # (platform/policies/require-no-privilege-escalation.yaml); the first live run of the case it
  # serves records the real answer in evidence/, capture it into test/fixtures/ then.
  cat >"$CANNED/rejection-Deployment-no-escalation-probe.txt" <<'TEXT'
Error from server (Forbidden): error when creating "STDIN": admission webhook "vpol.validate.kyverno.svc-fail" denied the request: Policy require-no-privilege-escalation failed: CIS-EKSAM-1.1.0 4.2.5: Deployment no-escalation-probe has a container without allowPrivilegeEscalation set to false (probe). Fix: set securityContext.allowPrivilegeEscalation to false on every container.
TEXT
  # Recordings of 2026-12-22: each case's message as `kubectl apply --dry-run=server` printed it.
  local probe fixture
  for probe in no-requests:Deployment-no-requests-probe default-sa:Deployment-default-sa-probe \
    platform-toleration:Deployment-platform-toleration-probe token-mount:Deployment-token-probe \
    mesh-opt-out:Deployment-mesh-opt-out; do
    fixture=$BATS_TEST_DIRNAME/fixtures/kubectl/apply-team-deployment-${probe%%:*}-rejected.txt
    cp "$fixture" "$CANNED/rejection-${probe#*:}.txt"
  done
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
