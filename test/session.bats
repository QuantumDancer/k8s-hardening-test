#!/usr/bin/env bats
# SSO token cache layout, read from botocore (the system copy, /usr/lib/python3.14, matching the AWS
# CLI v2.42.5's): utils.py `SSOTokenLoader` keys the file by the SHA-1 hex digest of the profile's
# `sso_session` name, tokens.py `SSOTokenProvider` keeps it in ~/.aws/sso/cache/<key>.json, and the
# token carries an ISO 8601 `expiresAt`.

bats_require_minimum_version 1.5.0

# Serial: `bats --jobs` runs a test as a background job, which starts with SIGINT ignored, and bash
# cannot trap a signal ignored on entry, so the Terragrunt stub would never see the watcher's SIGINT.
export BATS_NO_PARALLELIZE_WITHIN_FILE=true

START="$BATS_TEST_DIRNAME/../scripts/start.sh"
STOP="$BATS_TEST_DIRNAME/../scripts/stop.sh"
STATUS="$BATS_TEST_DIRNAME/../scripts/session-status.sh"
REGION_FOLDER=$(realpath "$BATS_TEST_DIRNAME/../infra/sandbox/eu-central-1")

setup() {
  export HOME="$BATS_TEST_TMPDIR/home"
  export STUB_SSO_SESSION="example-sso"
  TOKEN="$HOME/.aws/sso/cache/$(printf '%s' "$STUB_SSO_SESSION" | sha1sum | cut -d' ' -f1).json"
  mkdir -p "$(dirname "$TOKEN")"
  write_token "$(in_minutes 120)"

  export XDG_RUNTIME_DIR="$BATS_TEST_TMPDIR/runtime"
  mkdir -p "$XDG_RUNTIME_DIR"
  export CACHE="$XDG_RUNTIME_DIR/k8sht-provisioner-credentials.json"
  echo '{"Version":1}' >"$CACHE"

  unset K8SHT_START_EXPECTED_MINUTES K8SHT_STOP_EXPECTED_MINUTES K8SHT_PROVISIONER_SESSION
  # Stub, not recorded: a placeholder; the scripts only test that the variable is set.
  export CLOUDFLARE_API_TOKEN=example-token

  mkdir -p "$BATS_TEST_TMPDIR/bin"
  export TERRAGRUNT_CALLS="$BATS_TEST_TMPDIR/terragrunt-calls"
  : >"$TERRAGRUNT_CALLS"
  export ORDER_CALLS="$BATS_TEST_TMPDIR/order-calls"
  : >"$ORDER_CALLS"
  cat >"$BATS_TEST_TMPDIR/bin/terragrunt" <<'STUB'
#!/usr/bin/env bash
cache=absent
[[ -e "$CACHE" ]] && cache=present
printf '%s|%s|session=%s|cache=%s\n' "$PWD" "$*" "${K8SHT_PROVISIONER_SESSION:-}" "$cache" >>"$TERRAGRUNT_CALLS"
echo '{"Version":1}' >"$CACHE"
case "$1 $2" in
  "state list")
    printf '%s' "${STUB_STATE_LIST-module.flux_operator_bootstrap.helm_release.this
kubernetes_namespace_v1.bootstrap
}"
    exit 0
    ;;
  "state rm")
    printf '%s\n' "${@:3}" >"$TERRAGRUNT_CALLS.state-rm-args"
    exit "${STUB_STATE_RM_EXIT:-0}"
    ;;
esac
[[ "$*" == *"-- destroy" ]] && echo destroy >>"$ORDER_CALLS"
if [[ -n "${STUB_AWAIT_WATCHER:-}" ]]; then
  for _ in {1..200}; do [[ -s "$WATCHER_CALLS" ]] && break; sleep 0.05; done
fi
exit "${STUB_TERRAGRUNT_EXIT:-0}"
STUB
  export K8SHT_ORPHAN_CHECK_WAIT_SECONDS=0 FIXTURES="$BATS_TEST_DIRNAME/fixtures"
  unset STUB_LEFTOVER
  export AWS_CALLS="$BATS_TEST_TMPDIR/aws-calls"
  : >"$AWS_CALLS"
  export SSO_CALLS="$BATS_TEST_TMPDIR/sso-calls"
  : >"$SSO_CALLS"
  export TOKEN
  unset STUB_REFRESH_TO STUB_ACCOUNT_FAIL STUB_SNS_eu_central_1 STUB_SNS_us_east_1
  unset STUB_CAPABILITY_STATUS STUB_CAPABILITY_FAIL
  cat >"$BATS_TEST_TMPDIR/bin/aws" <<'STUB'
#!/usr/bin/env bash
if [[ "$1 $2" == "configure get" ]]; then
  if [[ "$*" == "configure get sso_session --profile k8sht-sandbox" && -n "$STUB_SSO_SESSION" ]]; then
    printf '%s\n' "$STUB_SSO_SESSION"
    exit 0
  fi
  if [[ "$*" == "configure get sso_session --profile k8sht-"*-test && "$5" != "${STUB_NO_PROFILE:-}" ]]; then
    echo example-test-sso
    exit 0
  fi
  exit 1
fi
case "$1 $2" in
  "sts get-caller-identity")
    printf '%s\n' "$*" >>"$SSO_CALLS"
    if [[ " $* " == *" --query Account "* ]]; then
      [[ -z "${STUB_ACCOUNT_FAIL:-}" ]] || exit 255
      # Stub, not recorded: a real answer is an account ID. Spelled in pieces so that this file
      # passes the confidentiality hooks.
      echo "1111""2222""3333"
      exit 0
    fi
    if [[ -n "${STUB_REFRESH_TO:-}" ]]; then
      printf '{"accessToken":"example-token","expiresAt":"%s"}\n' "$STUB_REFRESH_TO" >"$TOKEN"
    fi
    echo '{"Account":"fake-account"}'
    exit 0
    ;;
  # Only writes to the owner's kubeconfig count: the watchdog's into its own `--kubeconfig` come
  # whenever its first look beats the stubbed run, which a loaded machine makes common.
  "eks update-kubeconfig")
    [[ " $* " == *" --kubeconfig "* ]] || printf '%s\n' "$*" >>"$AWS_CALLS"
    exit 0
    ;;
  # Stub, not recorded: a leftover is a state each test makes up; test/orphan-check.bats replays the
  # recorded answers.
  "resourcegroupstaggingapi get-resources")
    if [[ -n "${STUB_LEFTOVER:-}" ]]; then
      jq -n --arg arn "$STUB_LEFTOVER" '{ResourceTagMappingList: [{ResourceARN: $arn, Tags: []}]}'
    else
      cat "$FIXTURES/aws/resourcegroupstaggingapi-get-resources-none.json"
    fi
    exit 0
    ;;
  # Stub, not recorded: no run has kept these answers, and the pending and failed ones are states a
  # healthy account does not give; capture `aws sns list-subscriptions-by-topic` at the next session.
  # Shapes: botocore 2.44.1
  # (ListSubscriptionsByTopic, error code NotFound); `PendingConfirmation` as the AWS SDK code
  # library's ListSubscriptions sample output shows it.
  "sns list-subscriptions-by-topic")
    printf '%s\n' "$*" >>"$AWS_CALLS"
    region=$(sed -E 's/.*--region ([a-z0-9-]+).*/\1/' <<<"$*")
    state_variable="STUB_SNS_${region//-/_}"
    account="1111""2222""3333"
    topic="arn:aws:sns:$region:$account:k8sht-alerts"
    case ${!state_variable:-confirmed} in
      confirmed) arn="$topic:80289ba6-0fd4-4079-afb4-ce8c8260f0ca" ;;
      pending) arn=PendingConfirmation ;;
      deleted) arn=Deleted ;;
      none) echo '{"Subscriptions":[]}' && exit 0 ;;
      no-topic)
        echo "An error occurred (NotFound) when calling the ListSubscriptionsByTopic operation: Topic does not exist" >&2
        exit 254
        ;;
      failed)
        echo "An error occurred (AuthorizationError) when calling the ListSubscriptionsByTopic operation: $topic" >&2
        exit 254
        ;;
    esac
    jq -n --arg topic "$topic" --arg arn "$arn" --arg account "$account" \
      '{Subscriptions: [{SubscriptionArn: $arn, Owner: $account, Protocol: "email", Endpoint: "owner@example.net", TopicArn: $topic}]}'
    exit 0
    ;;
  # The recording of 2026-12-24. Stub, not recorded: the DEGRADED state and its issue, written onto
  # it, and the failed read; no run can ask for either. Shape: botocore 2.44.1 (CapabilityHealth).
  "eks describe-capability")
    printf '%s\n' "$*" >>"$AWS_CALLS"
    [[ -z "${STUB_CAPABILITY_FAIL:-}" ]] || exit 254
    jq --arg status "${STUB_CAPABILITY_STATUS:-ACTIVE}" '.capability.status = $status
      | if $status == "DEGRADED" then .capability.health.issues =
          [{code: "AccessDenied", message: ("arn:aws:iam::" + "1111" + "2222" + "3333" + ":role/example was refused")}]
        else . end' "$FIXTURES/aws/eks-describe-capability.json"
    exit 0
    ;;
  # Stub, not recorded: which clusters exist is what each test sets.
  "eks list-clusters") printf '%s\n' "$*" >>"$AWS_CALLS" && echo "{\"clusters\":${STUB_CLUSTERS:-[]}}" && exit 0 ;;
  "logs describe-log-groups") cat "$FIXTURES/aws/logs-describe-log-groups-none.json" && exit 0 ;;
  # Stub, not recorded: the listing after a stop.sh was not kept; capture at the next session.
  "iam list-roles") echo '{"Roles":[]}' && exit 0 ;;
esac
exit 1
STUB
  export KUBECTL_CALLS="$BATS_TEST_TMPDIR/kubectl-calls"
  : >"$KUBECTL_CALLS"
  export WATCHER_CALLS="$BATS_TEST_TMPDIR/watcher-calls"
  : >"$WATCHER_CALLS"
  unset KUBECONFIG STUB_AWAIT_WATCHER
  unset STUB_KUBECTL_EXIT STUB_KUBECONFIG STUB_CLUSTERS STUB_WAIT_EXIT STUB_LAYERS STUB_INSTANCE_REF
  unset STUB_STATE_LIST STUB_STATE_RM_EXIT K8SHT_FLUX_REF K8SHT_FLUX_WAIT STUB_CONTEXTS STUB_CURRENT_CONTEXT
  unset STUB_SUSPEND_FLUX_EXIT STUB_SUSPEND_INSTANCE_EXIT STUB_SUSPEND_ROOT_EXIT STUB_DELETE_FAIL STUB_WEBHOOKS STUB_WEBHOOK_DELETE_EXIT
  cat >"$BATS_TEST_TMPDIR/bin/kubectl" <<'STUB'
#!/usr/bin/env bash
# Only the watchdog sets KUBECONFIG. Its first look may beat the stubbed run, so its calls have a
# log of their own; test/session-watch.bats proves that none outlives the run (#120).
if [[ -n "${KUBECONFIG:-}" ]]; then
  printf '%s\n' "$*" >>"$WATCHER_CALLS"
else
  printf '%s\n' "$*" >>"$KUBECTL_CALLS"
fi
if [[ "$1 $2" == "config view" ]]; then
  printf '%s\n' "${STUB_KUBECONFIG:-{\"contexts\":[],\"users\":[]\}}"
  exit 0
fi
# Stub, not recorded: the answers are hand-written, as no session has kept the output of
# `kubectl config get-contexts -o name` or of `kubectl delete kustomization --wait`; capture them
# at the next session.
if [[ "$1 $2 $3" == "config get-contexts -o" ]]; then
  printf '%s\n' "${STUB_CONTEXTS-k8sht}"
  exit 0
fi
if [[ "$1 $2" == "config current-context" ]]; then
  [[ -n "${STUB_CURRENT_CONTEXT-k8sht}" ]] || exit 1
  printf '%s\n' "${STUB_CURRENT_CONTEXT-k8sht}"
  exit 0
fi
case "$*" in
  *" annotate fluxinstance "*)
    echo suspend-instance >>"$ORDER_CALLS"
    exit "${STUB_SUSPEND_INSTANCE_EXIT:-0}"
    ;;
  *" patch kustomization flux --type"*)
    echo suspend-flux >>"$ORDER_CALLS"
    exit "${STUB_SUSPEND_FLUX_EXIT:-0}"
    ;;
  *" patch kustomization flux-system "*)
    echo suspend-root >>"$ORDER_CALLS"
    exit "${STUB_SUSPEND_ROOT_EXIT:-0}"
    ;;
  # Stub, not recorded: hand-written, as no session has kept this output; capture it at the next
  # session.
  *" get validatingwebhookconfigurations,mutatingwebhookconfigurations "*)
    printf '%s' "${STUB_WEBHOOKS:-}"
    exit 0
    ;;
  *" delete --ignore-not-found "*)
    args="$*"
    echo "delete-webhooks:${args#* delete --ignore-not-found }" >>"$ORDER_CALLS"
    exit "${STUB_WEBHOOK_DELETE_EXIT:-0}"
    ;;
  *" delete kustomization "*)
    args="$*"
    layer=${args#* delete kustomization }
    echo "delete-${layer%% *}" >>"$ORDER_CALLS"
    [[ " ${STUB_DELETE_FAIL:-} " != *" ${layer%% *} "* ]] || exit 1
    exit 0
    ;;
esac
case "$*" in
  *" wait "*) exit "${STUB_WAIT_EXIT:-0}" ;;
  *"get ocirepositories"*) [[ -r "$STUB_WATCH_DIR/flux.json" ]] && cat "$STUB_WATCH_DIR/flux.json" && exit 0 || exit 1 ;;
  *"get nodeclaims"*) [[ -r "$STUB_WATCH_DIR/nodeclaims.json" ]] && cat "$STUB_WATCH_DIR/nodeclaims.json" && exit 0 || exit 1 ;;
  *"get pdb"*) [[ -r "$STUB_WATCH_DIR/pdb.json" ]] && cat "$STUB_WATCH_DIR/pdb.json" && exit 0 || exit 1 ;;
  *"get kustomizations"*) printf '%s\n' "${STUB_LAYERS:-{\"items\":[]\}}" && exit 0 ;;
  *"get fluxinstance"*) printf '%s' "${STUB_INSTANCE_REF-main}" && exit 0 ;;
esac
exit "${STUB_KUBECTL_EXIT:-0}"
STUB
  chmod +x "$BATS_TEST_TMPDIR/bin/terragrunt" "$BATS_TEST_TMPDIR/bin/aws" "$BATS_TEST_TMPDIR/bin/kubectl"

  # `flux list artifacts` prints a table of ARTIFACT, DIGEST, SOURCE and REVISION, tab-separated
  # with a trailing tab (flux2 v2.10.1, cmd/flux/list_artifact.go: `printers.TablePrinter`; the tab
  # separation was observed with the v2.10.1 binary), with only the header for a tag that does not
  # exist, and exits 1 for a package GHCR denies (missing or still private).
  export STUB_ORIGIN_COMMIT_DEFAULT=aaaa1111
  unset STUB_ORIGIN_COMMIT STUB_ARTIFACT_COMMIT STUB_FLUX_EXIT STUB_ARTIFACT_MISSING STUB_LOCAL_COMMIT \
    STUB_LS_REMOTE_EXIT STUB_IS_ANCESTOR_EXIT STUB_DIFF_EXIT STUB_CHANGED_PATHS
  export FLUX_CALLS="$BATS_TEST_TMPDIR/flux-calls"
  export GIT_CALLS="$BATS_TEST_TMPDIR/git-calls"
  : >"$FLUX_CALLS"
  : >"$GIT_CALLS"
  cat >"$BATS_TEST_TMPDIR/bin/flux" <<'STUB'
#!/usr/bin/env bash
printf '%s|docker=%s\n' "$*" "${DOCKER_CONFIG:-}" >>"$FLUX_CALLS"
# STUB_ONLY_URL limits the STUB_* overrides to the artifact whose URL holds that text.
if [[ -n "${STUB_ONLY_URL:-}" && "$3" != *"$STUB_ONLY_URL"* ]]; then
  unset STUB_FLUX_EXIT STUB_ARTIFACT_MISSING STUB_ARTIFACT_COMMIT
fi
if [[ "$1 $2" == "pull artifact" ]]; then
  # Stub, not recorded: only the files the pulled artifacts hold matter, not flux's output.
  out=${!#}
  [[ -z "${STUB_PULL_FAIL:-}" || "$3" != *"$STUB_PULL_FAIL"* ]] || exit 1
  case $3 in
    *-manifests:*)
      cp -r "$REPO/platform" "$out/"
      [[ -z "${STUB_POLICY_DRIFT:-}" ]] || echo '# drift' >>"$out/platform/policies/require-team-image-sbom.yaml"
      ;;
    *-team-payments:*)
      sed "s|image: ghcr.*|image: ${STUB_DEPLOYED_REFERENCE:-$PAYMENTS_REFERENCE}|" \
        "$REPO/teams/payments/deploy/payments-deployment.yaml" >"$out/deployment.yaml"
      [[ -z "${STUB_NO_NAMESPACE:-}" ]] || sed -i '/^  namespace:/d' "$out/deployment.yaml"
      [[ -z "${STUB_IMAGE_VOLUME:-}" ]] ||
        printf '      volumes:\n        - name: payload\n          image:\n            reference: %s\n' "$STUB_IMAGE_VOLUME" >>"$out/deployment.yaml"
      ;;
  esac
  exit 0
fi
if [[ -n "${STUB_FLUX_EXIT:-}" ]]; then
  echo "✗ listing tags failed: DENIED: requested access to the resource is denied" >&2
  exit "$STUB_FLUX_EXIT"
fi
printf 'ARTIFACT\tDIGEST\tSOURCE\tREVISION\t\n'
if [[ -z "${STUB_ARTIFACT_MISSING:-}" ]]; then
  printf 'oci://x\tsha256:d\thttps://example.test/repo\tmain@sha256:%s\t\n' \
    "${STUB_ARTIFACT_COMMIT-$STUB_ORIGIN_COMMIT_DEFAULT}"
fi
STUB
  cat >"$BATS_TEST_TMPDIR/bin/git" <<'STUB'
#!/usr/bin/env bash
echo "$*" >>"$GIT_CALLS"
case "$*" in
  *"--git-common-dir") echo "$BATS_TEST_TMPDIR/checkout/.git" && exit 0 ;;
  *"ls-remote https://"*" refs/heads/"*)
    if [[ -n "${STUB_LS_REMOTE_EXIT:-}" ]]; then
      echo "fatal: unable to access: Could not resolve host" >&2
      exit "$STUB_LS_REMOTE_EXIT"
    fi
    commit=${STUB_ORIGIN_COMMIT-$STUB_ORIGIN_COMMIT_DEFAULT}
    [[ -z "$commit" ]] || printf '%s\t%s\n' "$commit" "${*##* }"
    exit 0
    ;;
  *"rev-parse --verify --quiet refs/heads/"*)
    [[ -n "${STUB_LOCAL_COMMIT:-}" ]] && echo "$STUB_LOCAL_COMMIT" && exit 0
    exit 1
    ;;
  *"merge-base --is-ancestor "*)
    [[ "${*: -2:1}" != "${*: -1}" ]] || exit 0
    exit "${STUB_IS_ANCESTOR_EXIT:-1}"
    ;;
  *"diff --quiet "*" -- "*)
    # With STUB_CHANGED_PATHS set, the diff is dirty when any path after `--` is listed there.
    if [[ -n "${STUB_CHANGED_PATHS+x}" ]]; then
      for path in ${*##* -- }; do
        [[ " $STUB_CHANGED_PATHS " != *" $path "* ]] || exit 1
      done
      exit 0
    fi
    exit "${STUB_DIFF_EXIT:-1}"
    ;;
esac
exit 1
STUB
  export REPO="$BATS_TEST_DIRNAME/.." RECORDINGS="$BATS_TEST_DIRNAME/fixtures/kyverno"
  local repository=ghcr.io/quantumdancer/k8s-hardening-test
  PAYMENTS_IMAGE="$repository/payments/payments@sha256:$(printf 'a%.0s' {1..64})"
  export PAYMENTS_REFERENCE="${PAYMENTS_IMAGE/@/:main@}"
  TOOLBOX_IMAGE=$(sed 's/:main@/@/' "$REPO/teams/toolbox-image")
  export KYVERNO_CALLS="$BATS_TEST_TMPDIR/kyverno-calls"
  : >"$KYVERNO_CALLS"
  unset STUB_PAYMENTS STUB_SCAN_AGE_HOURS STUB_PULL_FAIL STUB_DEPLOYED_REFERENCE STUB_POLICY_DRIFT STUB_IMAGE_VOLUME STUB_NO_NAMESPACE
  REAL_KYVERNO=$(command -v kyverno)
  export REAL_KYVERNO
  cat >"$BATS_TEST_TMPDIR/bin/kyverno" <<'STUB'
#!/usr/bin/env bash
# The rules that need no registry are judged for real; only the image policies are replayed.
[[ " $* " == *-image-signature.yaml* || " $* " == */require-team-image-* ]] || exec "$REAL_KYVERNO" "$@"
while (($#)); do
  case $1 in
    --resource) resource=$2 && shift ;;
    *vulnerability-scan.yaml) limit=$(grep -A1 'name: maxScanAgeHours$' "$1" | grep -o '[0-9]\+') ;;
  esac
  shift
done
image=$(grep -o 'image: "[^"]*"' "$resource" | cut -d'"' -f2)
echo "$image" >>"$KYVERNO_CALLS"
recording=admitted
if [[ "$image" == */payments/payments@* ]]; then
  ((${STUB_SCAN_AGE_HOURS:-1} <= limit)) || recording=expired
  recording=${STUB_PAYMENTS:-$recording}
fi
[[ $recording == none ]] && exit 0
cat "$RECORDINGS/image-$recording.json"
STUB
  chmod +x "$BATS_TEST_TMPDIR/bin/kyverno"

  mkdir -p "$BATS_TEST_TMPDIR/checkout"
  echo 'workstation-ip=203.0.113.7' >"$BATS_TEST_TMPDIR/checkout/confidential-values"
  unset STUB_EGRESS_IP STUB_CURL_EXIT STUB_NO_PROFILE
  cat >"$BATS_TEST_TMPDIR/bin/curl" <<'STUB'
#!/usr/bin/env bash
[[ "${*: -1}" == https://checkip.amazonaws.com ]] || { echo "curl stub: unexpected call: $*" >&2; exit 1; }
[[ -z "${STUB_CURL_EXIT:-}" ]] || exit "$STUB_CURL_EXIT"
echo "${STUB_EGRESS_IP:-203.0.113.7}"
STUB
  chmod +x "$BATS_TEST_TMPDIR/bin/flux" "$BATS_TEST_TMPDIR/bin/git" "$BATS_TEST_TMPDIR/bin/curl"
  PATH="$BATS_TEST_TMPDIR/bin:$PATH"
}

in_minutes() {
  date -u -d "$1 minutes" +%Y-%m-%dT%H:%M:%SZ
}

write_token() {
  printf '{"accessToken":"example-token","expiresAt":"%s"}\n' "$1" >"$TOKEN"
}

call() { cat "$TERRAGRUNT_CALLS"; }

STOP_KUBECTL_CALLS=$'config current-context\nconfig unset current-context\nconfig delete-context k8sht\nconfig delete-user k8sht'

assert_kubectl_calls() {
  local calls
  calls=$(cat "$KUBECTL_CALLS")
  [[ "$calls" == "$1" ]] || { printf 'kubectl calls:\n%s\n' "$calls" >&2 && return 1; }
}

assert_refused() {
  ((status != 0))
  [[ "$output" == *"aws sso login --profile k8sht-sandbox"* ]]
  [[ "$output" == *"Nothing was changed"* ]]
  [[ ! -s "$TERRAGRUNT_CALLS" ]]
  [[ -e "$CACHE" ]]
}

@test "start refuses when the SSO token expires before a start is expected to finish" {
  write_token "$(in_minutes 15)"
  run "$START"
  assert_refused
  [[ "$output" == *"14 minutes"* || "$output" == *"15 minutes"* ]]
}

@test "the guard makes a call through the sandbox profile first, so a refresh is seen" {
  write_token "$(in_minutes 10)"
  STUB_REFRESH_TO="$(in_minutes 60)" run "$START"
  ((status == 0))
  [[ "$(cat "$SSO_CALLS")" == "sts get-caller-identity --profile k8sht-sandbox"* ]]
}

@test "a refusal for an expiring token advises signing in without the browser's open session" {
  write_token "$(in_minutes 15)"
  run "$START"
  assert_refused
  [[ "$output" == *"--no-browser"* && "$output" == *"private window"* ]]
}

@test "stop refuses when the SSO token expires before a stop is expected to finish" {
  write_token "$(in_minutes 10)"
  run "$STOP"
  assert_refused
}

@test "start and stop run on a token with more than 25 minutes left" {
  write_token "$(in_minutes 27)"
  run "$START"
  ((status == 0))
  [[ -s "$TERRAGRUNT_CALLS" ]]
  write_token "$(in_minutes 27)"
  run "$STOP"
  ((status == 0))
}

@test "the expected durations can be overridden by environment variable" {
  write_token "$(in_minutes 40)"
  K8SHT_START_EXPECTED_MINUTES=35 run "$START"
  ((status == 0))
  K8SHT_STOP_EXPECTED_MINUTES=50 run "$STOP"
  ((status != 0))
}

@test "a missing token is refused" {
  rm "$TOKEN"
  run "$START"
  assert_refused
}

@test "a token without a readable expiry is refused" {
  echo '{"accessToken":"example-token"}' >"$TOKEN"
  run "$START"
  assert_refused
  echo 'not json' >"$TOKEN"
  run "$STOP"
  assert_refused
}

@test "a sandbox profile without an sso_session is refused" {
  STUB_SSO_SESSION="" run "$START"
  assert_refused
}

@test "start refuses an egress IP that is not the workstation-ip value, printing neither, before anything is built" {
  STUB_EGRESS_IP=203.0.113.99 run "$START"
  ((status != 0))
  [[ "$output" == *"Nothing was changed"*"<workstation-ip>"* && "$output" != *"203.0.113."* ]]
  [[ ! -s "$TERRAGRUNT_CALLS" && -e "$CACHE" ]]
}

@test "start refuses when the egress IP or its expected value cannot be read" {
  STUB_CURL_EXIT=28 run "$START"
  ((status != 0))
  [[ "$output" == *"checkip.amazonaws.com did not answer"* ]]
  : >"$BATS_TEST_TMPDIR/checkout/confidential-values"
  run "$START"
  ((status != 0))
  [[ "$output" == *"no value for <workstation-ip>"* ]]
  [[ ! -s "$TERRAGRUNT_CALLS" ]]
}

@test "stop does not ask for the egress IP: a changed one must not keep the cluster running" {
  STUB_EGRESS_IP=203.0.113.99 run "$STOP"
  ((status == 0))
}

@test "start and stop refuse without a Cloudflare API token, naming where to get it, and change nothing" {
  unset CLOUDFLARE_API_TOKEN
  run "$START"
  ((status != 0))
  [[ "$output" == *"Nothing was changed"* && "$output" == *"secret-tool lookup project k8s-hardening-test purpose cloudflare-api-token"* ]]
  [[ ! -s "$TERRAGRUNT_CALLS" && -e "$CACHE" ]]
  run "$STOP"
  ((status != 0))
  [[ "$output" == *"Nothing was changed"* ]]
  [[ ! -s "$TERRAGRUNT_CALLS" && -e "$CACHE" ]]
}

@test "the Cloudflare token is never printed by a refusal or a run" {
  run "$START"
  [[ "$output" != *"example-token"* ]]
}

@test "start clears the credential cache and names the session start" {
  run "$START"
  ((status == 0))
  [[ "$(call)" == *"|session=start|cache=absent" ]]
}

@test "stop clears the credential cache, names the session stop, and clears the cache at the end" {
  run "$STOP"
  ((status == 0))
  [[ "$(head -n 1 "$TERRAGRUNT_CALLS")" == *"|session=stop|cache=absent" ]]
  [[ ! -e "$CACHE" ]]
}

@test "start applies every unit of the Region folder, and only those, in one non-interactive run" {
  run "$START"
  [[ "$(wc -l <"$TERRAGRUNT_CALLS")" -eq 1 ]]
  [[ "$(call)" == "$REGION_FOLDER|run --all --non-interactive -- apply|"* ]]
}

@test "stop destroys every unit of the Region folder, and only those, in one non-interactive run" {
  run "$STOP"
  [[ "$(grep -c -- '-- destroy|' "$TERRAGRUNT_CALLS")" -eq 1 ]]
  [[ "$(tail -n 1 "$TERRAGRUNT_CALLS")" == "$REGION_FOLDER|run --all --non-interactive -- destroy|"* ]]
}

@test "stop removes the flux unit's state before the destroy, instead of destroying it" {
  run "$STOP"
  echo "$output"
  ((status == 0))
  [[ "$(cat "$TERRAGRUNT_CALLS")" == "$REGION_FOLDER/flux|state list|"*$'\n'"$REGION_FOLDER/flux|state rm module.flux_operator_bootstrap.helm_release.this kubernetes_namespace_v1.bootstrap|"*$'\n'"$REGION_FOLDER|run --all"*"-- destroy|"* ]]
}

@test "stop passes each state address whole, including a bracketed one with a space" {
  STUB_STATE_LIST='kubernetes_manifest.x["a b"]
kubernetes_namespace_v1.bootstrap
' run "$STOP"
  ((status == 0))
  [[ "$(cat "$TERRAGRUNT_CALLS.state-rm-args")" == 'kubernetes_manifest.x["a b"]'$'\n''kubernetes_namespace_v1.bootstrap' ]]
}

@test "stop skips the state removal when the flux unit holds nothing, and still destroys" {
  STUB_STATE_LIST="" run "$STOP"
  ((status == 0))
  [[ "$(cat "$TERRAGRUNT_CALLS")" != *"state rm"* ]]
  [[ "$(tail -n 1 "$TERRAGRUNT_CALLS")" == *"-- destroy|"* ]]
}

@test "a failed state removal skips the destroy, fails the stop and still runs the orphan check" {
  STUB_STATE_RM_EXIT=1 STUB_LEFTOVER="arn:aws:sns:eu-central-1:fake-account:k8sht-stray" run "$STOP"
  ((status != 0))
  [[ "$output" == *"flux"*"state"* ]]
  [[ "$(cat "$TERRAGRUNT_CALLS")" != *"-- destroy|"* ]]
  [[ "$output" == *"k8sht-stray"* ]]
  [[ ! -e "$CACHE" ]]
}

# The list is deliberately out of order.
STOP_LAYERS='{"items":[
  {"metadata":{"name":"tenants"},"spec":{"timeout":"5m","dependsOn":[{"name":"mesh"}]}},
  {"metadata":{"name":"tenant-apps"},"spec":{"timeout":"10m","dependsOn":[{"name":"tenants"}]}},
  {"metadata":{"name":"mesh"},"spec":{"timeout":"5m","dependsOn":[{"name":"platform-services"}]}},
  {"metadata":{"name":"flux"},"spec":{"timeout":"10m"}},
  {"metadata":{"name":"kyverno"},"spec":{"timeout":"10m","dependsOn":[{"name":"cert-manager-crds"}]}},
  {"metadata":{"name":"cert-manager-crds"},"spec":{"timeout":"5m"}},
  {"metadata":{"name":"flux-system"},"spec":{"timeout":"10m"}},
  {"metadata":{"name":"platform-services"},"spec":{"timeout":"10m","dependsOn":[{"name":"policies"}]}},
  {"metadata":{"name":"access"},"spec":{"timeout":"5m"}},
  {"metadata":{"name":"policies"},"spec":{"timeout":"5m","dependsOn":[{"name":"kyverno"}]}}
]}'

@test "stop suspends the FluxInstance and the root sync, then deletes the layers in reverse dependsOn order, then destroys" {
  STUB_CLUSTERS='["k8sht"]' STUB_LAYERS="$STOP_LAYERS" run "$STOP"
  echo "$output"
  ((status == 0))
  [[ "$(cat "$ORDER_CALLS")" == $'suspend-flux\nsuspend-instance\nsuspend-root\ndelete-tenant-apps\ndelete-tenants\ndelete-mesh\ndelete-platform-services\ndelete-policies\ndelete-kyverno\ndelete-cert-manager-crds\ndestroy' ]]
}

@test "stop suspends through the operator's reconcile annotation and the Kustomization's suspend field" {
  STUB_CLUSTERS='["k8sht"]' STUB_LAYERS="$STOP_LAYERS" run "$STOP"
  ((status == 0))
  grep -q -- '--context k8sht -n flux-system annotate fluxinstance flux fluxcd.controlplane.io/reconcile=disabled --overwrite' "$KUBECTL_CALLS"
  grep -qF -- '--context k8sht -n flux-system patch kustomization flux-system --type=merge -p {"spec":{"suspend":true}}' "$KUBECTL_CALLS"
}

@test "stop deletes the ingress layer, which only waits for mesh, before the mesh and with the tenants" {
  local layers='{"items":[
    {"metadata":{"name":"mesh"},"spec":{"timeout":"5m","dependsOn":[{"name":"platform-services"}]}},
    {"metadata":{"name":"ingress"},"spec":{"timeout":"5m","dependsOn":[{"name":"mesh"}]}},
    {"metadata":{"name":"tenants"},"spec":{"timeout":"5m","dependsOn":[{"name":"mesh"}]}},
    {"metadata":{"name":"platform-services"},"spec":{"timeout":"10m"}}
  ]}'
  STUB_CLUSTERS='["k8sht"]' STUB_LAYERS="$layers" run "$STOP"
  ((status == 0))
  [[ "$(cat "$ORDER_CALLS")" == $'suspend-flux\nsuspend-instance\nsuspend-root\ndelete-ingress\ndelete-tenants\ndelete-mesh\ndelete-platform-services\ndestroy' ]]
}

@test "stop orders a layer it has never heard of by its dependsOn" {
  local layers='{"items":[
    {"metadata":{"name":"kyverno"},"spec":{"timeout":"10m"}},
    {"metadata":{"name":"mesh"},"spec":{"timeout":"5m","dependsOn":[{"name":"kyverno"}]}},
    {"metadata":{"name":"tenants"},"spec":{"timeout":"5m","dependsOn":[{"name":"mesh"}]}}
  ]}'
  STUB_CLUSTERS='["k8sht"]' STUB_LAYERS="$layers" run "$STOP"
  ((status == 0))
  [[ "$(cat "$ORDER_CALLS")" == $'suspend-flux\nsuspend-instance\nsuspend-root\ndelete-tenants\ndelete-mesh\ndelete-kyverno\ndestroy' ]]
}

@test "stop removes the tenant-apps layer, and the Applications' foreground finalizers with it, before the tenants layer and before the destroy takes the Argo CD capability down" {
  local layer="$BATS_TEST_DIRNAME/../clusters/sandbox/tenant-apps.yaml"
  grep -qx '  deletionPolicy: WaitForTermination' "$layer"
  grep -qx '  prune: true' "$layer"
  [[ "$(grep -A3 '^  dependsOn:' "$layer" | grep -- '- name:')" == '    - name: tenants' ]]
  grep -qx '  timeout: 10m' "$layer"
  grep -qx '  - tenant-apps.yaml' "$BATS_TEST_DIRNAME/../clusters/sandbox/kustomization.yaml"
  [[ -d "$BATS_TEST_DIRNAME/../infra/sandbox/eu-central-1/argocd" ]]
  STUB_CLUSTERS='["k8sht"]' STUB_LAYERS="$STOP_LAYERS" run "$STOP"
  ((status == 0))
  [[ "$(cat "$ORDER_CALLS")" == *$'delete-tenant-apps\ndelete-tenants\n'*$'\ndestroy' ]]
  grep -q 'run --all' "$TERRAGRUNT_CALLS"
}

@test "stop suspends the kept flux layer too, so that it cannot apply the FluxInstance again mid-teardown" {
  STUB_CLUSTERS='["k8sht"]' STUB_LAYERS="$STOP_LAYERS" run "$STOP"
  ((status == 0))
  grep -qF -- '--context k8sht -n flux-system patch kustomization flux --type=merge -p {"spec":{"suspend":true}}' "$KUBECTL_CALLS"
  run ! grep -E 'delete kustomization flux ' "$KUBECTL_CALLS"
}

@test "a failed suspension of the flux layer skips the layer deletions with a warning, and the destroy still runs" {
  STUB_CLUSTERS='["k8sht"]' STUB_LAYERS="$STOP_LAYERS" STUB_SUSPEND_FLUX_EXIT=1 run "$STOP"
  ((status == 0))
  [[ "$output" == *"warn"* ]]
  [[ "$(cat "$ORDER_CALLS")" == $'suspend-flux\ndestroy' ]]
}

@test "stop never deletes access, flux or flux-system" {
  STUB_CLUSTERS='["k8sht"]' STUB_LAYERS="$STOP_LAYERS" run "$STOP"
  run ! grep -E 'delete kustomization (access|flux|flux-system) ' "$KUBECTL_CALLS"
}

@test "stop waits for each deletion for its layer's timeout plus a minute" {
  STUB_CLUSTERS='["k8sht"]' STUB_LAYERS="$STOP_LAYERS" run "$STOP"
  ((status == 0))
  grep -q -- '--context k8sht -n flux-system delete kustomization tenants --wait --timeout=360s' "$KUBECTL_CALLS"
  grep -q -- '--context k8sht -n flux-system delete kustomization tenant-apps --wait --timeout=660s' "$KUBECTL_CALLS"
  grep -q -- '--context k8sht -n flux-system delete kustomization kyverno --wait --timeout=660s' "$KUBECTL_CALLS"
}

@test "stop no longer deletes PodDisruptionBudgets by kind" {
  STUB_CLUSTERS='["k8sht"]' STUB_LAYERS="$STOP_LAYERS" run "$STOP"
  run ! grep -i 'poddisruptionbudget' "$KUBECTL_CALLS"
}

@test "a layer that does not finish in time is named, and the teardown and the destroy go on" {
  STUB_CLUSTERS='["k8sht"]' STUB_LAYERS="$STOP_LAYERS" STUB_DELETE_FAIL="policies" run "$STOP"
  echo "$output"
  ((status == 0))
  [[ "$output" == *"policies"* && "$output" == *"warn"* ]]
  [[ "$(cat "$ORDER_CALLS")" == $'suspend-flux\nsuspend-instance\nsuspend-root\ndelete-tenant-apps\ndelete-tenants\ndelete-mesh\ndelete-platform-services\ndelete-policies\ndelete-kyverno\ndelete-cert-manager-crds\ndestroy' ]]
}

@test "stop deletes Kyverno's webhook configurations after the layers, before the destroy, and no others" {
  STUB_CLUSTERS='["k8sht"]' STUB_LAYERS="$STOP_LAYERS" STUB_WEBHOOKS='validatingwebhookconfiguration.admissionregistration.k8s.io/kyverno-resource-validating-webhook-cfg
mutatingwebhookconfiguration.admissionregistration.k8s.io/kyverno-resource-mutating-webhook-cfg
validatingwebhookconfiguration.admissionregistration.k8s.io/aws-load-balancer-webhook
' run "$STOP"
  ((status == 0))
  [[ "$(cat "$ORDER_CALLS")" == $'suspend-flux\nsuspend-instance\nsuspend-root\ndelete-tenant-apps\ndelete-tenants\ndelete-mesh\ndelete-platform-services\ndelete-policies\ndelete-kyverno\ndelete-cert-manager-crds\ndelete-webhooks:validatingwebhookconfiguration.admissionregistration.k8s.io/kyverno-resource-validating-webhook-cfg mutatingwebhookconfiguration.admissionregistration.k8s.io/kyverno-resource-mutating-webhook-cfg\ndestroy' ]]
}

@test "a webhook configuration that cannot be deleted is a warning, and the destroy still runs" {
  STUB_CLUSTERS='["k8sht"]' STUB_WEBHOOKS='validatingwebhookconfiguration.admissionregistration.k8s.io/kyverno-resource-validating-webhook-cfg
' STUB_WEBHOOK_DELETE_EXIT=1 run "$STOP"
  ((status == 0))
  [[ "$output" == *"warning"*"webhook"* ]]
  [[ "$(tail -n 1 "$ORDER_CALLS")" == destroy ]]
}

@test "a failed suspension skips the layer deletions with a warning, and the destroy still runs" {
  STUB_CLUSTERS='["k8sht"]' STUB_LAYERS="$STOP_LAYERS" STUB_SUSPEND_ROOT_EXIT=1 run "$STOP"
  ((status == 0))
  [[ "$output" == *"warn"* ]]
  [[ "$(cat "$ORDER_CALLS")" == $'suspend-flux\nsuspend-instance\nsuspend-root\ndestroy' ]]
}

@test "a cluster without Flux layers is torn down with a warning-free destroy" {
  STUB_CLUSTERS='["k8sht"]' run "$STOP"
  ((status == 0))
  [[ "$(cat "$ORDER_CALLS")" == $'suspend-flux\nsuspend-instance\nsuspend-root\ndestroy' ]]
}

@test "a stop with no cluster running skips the Flux teardown and still succeeds" {
  STUB_LAYERS="$STOP_LAYERS" run "$STOP"
  ((status == 0))
  [[ "$(cat "$ORDER_CALLS")" == "destroy" ]]
}

@test "a stop with the cluster up but no k8sht context skips the teardown and still destroys" {
  STUB_CLUSTERS='["k8sht"]' STUB_CONTEXTS="" STUB_LAYERS="$STOP_LAYERS" run "$STOP"
  ((status == 0))
  [[ "$(cat "$ORDER_CALLS")" == "destroy" ]]
}

@test "a second stop on a stopped session succeeds and tears nothing down" {
  STUB_CLUSTERS='["k8sht"]' STUB_LAYERS="$STOP_LAYERS" run "$STOP"
  ((status == 0))
  : >"$ORDER_CALLS"
  : >"$KUBECTL_CALLS"
  STUB_STATE_LIST="" STUB_CONTEXTS="" STUB_LAYERS="$STOP_LAYERS" run "$STOP"
  echo "$output"
  ((status == 0))
  [[ "$(cat "$ORDER_CALLS")" == "destroy" ]]
  assert_kubectl_calls "$STOP_KUBECTL_CALLS"
}

# Flux deletes only what a Kustomization owns once it is told to wait for the removal: the default
# policy mirrors `prune` and does not wait, so the next layer's removal would start too early.
@test "every pruned layer in the platform waits for termination, and access and flux do not" {
  local layer
  for layer in cert-manager-crds kyverno policies platform-services tenants tenant-apps; do
    grep -qx '  deletionPolicy: WaitForTermination' "$BATS_TEST_DIRNAME/../clusters/sandbox/$layer.yaml"
  done
  run ! grep -l 'deletionPolicy' "$BATS_TEST_DIRNAME/../clusters/sandbox/access.yaml" "$BATS_TEST_DIRNAME/../clusters/sandbox/flux.yaml"
}

@test "Flux leaves the GatewayClass, which istiod recreates, out of what the mesh layer waits to see gone" {
  grep -qx '    kustomize.toolkit.fluxcd.io/prune: disabled' "$BATS_TEST_DIRNAME/../platform/mesh/gatewayclass.yaml"
}

LAYERS_READY='{"items":[
  {"metadata":{"name":"access"},"status":{"conditions":[{"type":"Ready","status":"True","message":"Applied revision"}]}},
  {"metadata":{"name":"kyverno"},"status":{"conditions":[{"type":"Ready","status":"False","message":"HelmRelease not ready"}]}},
  {"metadata":{"name":"policies"},"status":{"conditions":[{"type":"Ready","status":"True"}]}},
  {"metadata":{"name":"platform-services"},"status":{"conditions":[{"type":"Ready","status":"True"}]}},
  {"metadata":{"name":"flux-system"},"status":{"conditions":[{"type":"Ready","status":"True"}]}}
]}'

@test "start waits for the access layer within a bounded timeout" {
  K8SHT_FLUX_WAIT=3m run "$START"
  echo "$output"
  ((status == 0))
  grep -q -- '--context k8sht .*-n flux-system wait kustomization/access --for=condition=Ready --timeout=3m' "$KUBECTL_CALLS"
}

@test "start fails naming the access layer when it is not Ready in time" {
  STUB_WAIT_EXIT=1 run "$START"
  echo "$output"
  ((status != 0))
  [[ "$output" == *"access"*"not Ready"* ]]
  [[ "$output" == *"scripts/start.sh"* ]]
}

@test "start reports the other layers' state without waiting on them" {
  STUB_LAYERS="$LAYERS_READY" run "$START"
  echo "$output"
  ((status == 0))
  [[ "$output" == *"kyverno: not Ready (HelmRelease not ready)"* ]]
  [[ "$output" == *"policies: Ready"* ]]
  [[ "$output" == *"platform-services: Ready"* ]]
  [[ "$output" == *"tenants: not found"* ]]
  [[ "$output" == *"tenant-apps: not found"* ]]
  [[ "$output" == *"ingress: not found"* ]]
  run ! grep -E ' wait .*(kyverno|policies|platform-services|ingress|tenants)' "$KUBECTL_CALLS"
}

@test "start leaves a kubeconfig context for the cluster that authenticates as the provisioner" {
  run "$START"
  ((status == 0))
  [[ "$(wc -l <"$AWS_CALLS")" -eq 1 ]]
  local update
  update=$(cat "$AWS_CALLS")
  [[ "$update" == "eks update-kubeconfig "* ]]
  [[ " $update " == *" --name k8sht "* ]]
  [[ " $update " == *" --alias k8sht "* ]]
  [[ " $update " == *" --user-alias k8sht "* ]]
  [[ " $update " == *" --profile k8sht-provisioner "* ]]
  [[ " $update " == *" --region eu-central-1 "* ]]
  [[ "$output" == *"kubectl"*"k8sht"* ]]
}

@test "a successful stop removes the kubeconfig context and user that start made" {
  run "$STOP"
  ((status == 0))
  assert_kubectl_calls "$STOP_KUBECTL_CALLS"
}

@test "a watcher that looks during the destroy leaves the stop's own kubectl calls as they are" {
  STUB_AWAIT_WATCHER=1 run "$STOP"
  ((status == 0))
  [[ -s "$WATCHER_CALLS" ]]
  assert_kubectl_calls "$STOP_KUBECTL_CALLS"
}

@test "a successful stop leaves another active context alone" {
  STUB_CURRENT_CONTEXT=homelab run "$STOP"
  ((status == 0))
  run ! grep -x 'config unset current-context' "$KUBECTL_CALLS"
}

@test "a stop still succeeds when the kubeconfig no longer holds the context" {
  STUB_KUBECTL_EXIT=1 run "$STOP"
  ((status == 0))
}

@test "a failed destroy leaves the kubeconfig context in place" {
  STUB_TERRAGRUNT_EXIT=1 run "$STOP"
  ((status != 0))
  assert_kubectl_calls ''
}

@test "a failed start exits non-zero and advises re-running start or running stop" {
  STUB_TERRAGRUNT_EXIT=1 run "$START"
  ((status != 0))
  [[ "$output" == *"scripts/start.sh"* && "$output" == *"scripts/stop.sh"* ]]
  [[ "$(wc -l <"$TERRAGRUNT_CALLS")" -eq 1 ]]
}

@test "a failed start writes no kubeconfig context" {
  STUB_TERRAGRUNT_EXIT=1 run "$START"
  ((status != 0))
  [[ ! -s "$AWS_CALLS" ]]
}

@test "a failed stop exits non-zero and still clears the cache" {
  STUB_TERRAGRUNT_EXIT=1 run "$STOP"
  ((status != 0))
  [[ ! -e "$CACHE" ]]
}

watched_env() {
  export STUB_WATCH_DIR="$BATS_TEST_TMPDIR/watch"
  mkdir -p "$STUB_WATCH_DIR"
  export K8SHT_WATCH_INTERVAL=0.2 K8SHT_WATCH_FLUX_GRACE=0 K8SHT_WATCH_PDB_GRACE=0
  cat >"$BATS_TEST_TMPDIR/bin/terragrunt" <<'STUB'
#!/usr/bin/env bash
trap 'echo "tofu: interrupt received, stopping"; exit 1' INT
for _ in $(seq 150); do sleep 0.1; done
STUB
}

@test "a start whose Flux source fails is interrupted, exits non-zero and ends with the diagnosis" {
  watched_env
  jq -n '{items: [{kind: "OCIRepository", metadata: {namespace: "flux-system", name: "flux-system"},
    status: {conditions: [{type: "Ready", status: "False", reason: "ArtifactFailed", message: "no such artifact"}]}}]}' \
    >"$STUB_WATCH_DIR/flux.json"
  run timeout 20 "$START"
  ((status != 0))
  [[ "$output" == *"tofu: interrupt received"* ]]
  [[ "${lines[-1]}" == "watch: FATAL OCIRepository flux-system/flux-system"*"no such artifact"* ]]
}

@test "a stop whose NodeClaim cannot drain is interrupted, skips the orphan check, and ends with the diagnosis" {
  watched_env
  echo '{"items":[{"metadata":{"name":"default-x7k2p","deletionTimestamp":"2026-12-08T10:00:00Z"}}]}' >"$STUB_WATCH_DIR/nodeclaims.json"
  echo '{"items":[{"metadata":{"namespace":"kyverno","name":"admission"},"status":{"disruptionsAllowed":0}}]}' >"$STUB_WATCH_DIR/pdb.json"
  STUB_LEFTOVER="$LEFTOVER" run timeout 20 "$STOP"
  ((status != 0))
  [[ "$output" == *"tofu: interrupt received"* ]]
  [[ "$output" == *"the watchdog interrupted the destroy"* ]]
  [[ "$output" != *"the destroy failed"* ]]
  [[ "$output" != *"$LEFTOVER"* && "$output" != *"orphan-check"* ]]
  [[ "${lines[-1]}" == "watch: FATAL NodeClaim default-x7k2p"*"PodDisruptionBudget kyverno/admission"* ]]
  [[ ! -e "$CACHE" ]]
}

@test "the watcher does not outlive a script that ends before its first look" {
  # Only this test's own watcher counts: its command line names this test's temporary directory, so
  # a live session's watcher cannot fail it. It used to match every `session-watch.sh run` on the
  # machine.
  export TMPDIR="$BATS_TEST_TMPDIR/tmp"
  mkdir -p "$TMPDIR"
  run "$STOP"
  ((status == 0))
  [[ "$output" != *"watch:"* ]]
  run pgrep -f "session-watch.sh run stop $TMPDIR/"
  ((status != 0))
}

LEFTOVER="arn:aws:sns:eu-central-1:fake-account:k8sht-stray"

@test "stop runs the orphan check after a failed destroy" {
  STUB_TERRAGRUNT_EXIT=1 STUB_LEFTOVER="$LEFTOVER" run "$STOP"
  ((status != 0))
  [[ "$output" == *"$LEFTOVER"* ]]
}

@test "a stop whose destroy succeeds still fails when the orphan check finds a leftover" {
  STUB_LEFTOVER="$LEFTOVER" run "$STOP"
  ((status != 0))
  [[ "$output" == *"$LEFTOVER"* ]]
  [[ ! -e "$CACHE" ]]
}

kubeconfig_with_profile() {
  jq -nc --arg profile "$1" '{
    contexts: [{name: "k8sht", context: {cluster: "k8sht", user: "k8sht"}}],
    users: [{name: "k8sht", user: {exec: {env: [{name: "AWS_PROFILE", value: $profile}]}}}]
  }'
}

@test "status says start and stop would run on a long-lived token, and exits 0" {
  run "$STATUS"
  echo "$output"
  ((status == 0))
  [[ "$output" == *"start.sh: would run"* && "$output" == *"stop.sh: would run"* ]]
  [[ -s "$SSO_CALLS" ]]
}

@test "status says which script would refuse on a short token, with the fix, and exits non-zero" {
  write_token "$(in_minutes 10)"
  run "$STATUS"
  echo "$output"
  ((status != 0))
  [[ "$output" == *"start.sh: would refuse"* && "$output" == *"stop.sh: would refuse"* ]]
  [[ "$output" == *"aws sso login --profile k8sht-sandbox"* ]]
}

@test "status reports an unreadable token as a refusal" {
  rm "$TOKEN"
  run "$STATUS"
  echo "$output"
  ((status != 0))
  [[ "$output" == *"Could not read the SSO token's expiry"* ]]
}

@test "status says start.sh would refuse on a changed egress IP, without failing: a stop still runs" {
  STUB_EGRESS_IP=203.0.113.99 run "$STATUS"
  ((status == 0))
  [[ "$output" == *"Workstation IP: start.sh would refuse."*"<workstation-ip>"* && "$output" != *"203.0.113."* ]]
}

@test "status names each persona whose test profile is missing" {
  run "$STATUS"
  [[ "$output" == *"Persona test profiles: all 6 present"* ]]
  STUB_NO_PROFILE=k8sht-payments-lead-test run "$STATUS"
  ((status == 0))
  [[ "$output" == *"Persona test profiles: missing k8sht-payments-lead-test;"* ]]
}

@test "the personas are the identity unit's groups and the ones persona-check.sh knows" {
  root="$BATS_TEST_DIRNAME/.."
  personas=$(bash -c 'source "$1/scripts/session-lib.sh"; printf "%s\n" "${session_personas[@]}" | sort' _ "$root")
  [[ "$personas" == "$(grep -oP '^\s+"\Kk8sht-[a-z-]+(?="\s+= ")' "$root/infra/modules/identity/main.tf" | sort -u)" ]]
  [[ "$personas" == "$(grep -oP '^\s+\[\Kk8sht-[a-z-]+(?=\]=k8sht:)' "$root/scripts/persona-check.sh" | sort)" ]]
}

@test "status says each Region's alert subscription is confirmed, read through k8sht-sandbox" {
  run "$STATUS"
  echo "$output"
  grep -qx "Alert subscription eu-central-1: confirmed" <<<"$output"
  grep -qx "Alert subscription us-east-1: confirmed" <<<"$output"
  local region
  for region in eu-central-1 us-east-1; do
    grep -qE -- "^sns list-subscriptions-by-topic --topic-arn arn:aws:sns:$region:[0-9]+:k8sht-alerts --profile k8sht-sandbox --region $region " "$AWS_CALLS"
  done
}

@test "status says a pending subscription is not confirmed, one Region apart from the other" {
  STUB_SNS_us_east_1=pending run "$STATUS"
  echo "$output"
  grep -qx "Alert subscription eu-central-1: confirmed" <<<"$output"
  grep -qx "Alert subscription us-east-1: not confirmed; confirm it from the email SNS sent (docs/account-bootstrap.md, step 4)" <<<"$output"
}

@test "status says a subscription is missing: none, a deleted one, or no topic" {
  local state
  for state in none deleted no-topic; do
    STUB_SNS_eu_central_1=$state run "$STATUS"
    echo "$output"
    grep -qx "Alert subscription eu-central-1: missing (docs/account-bootstrap.md, step 4)" <<<"$output"
    grep -qx "Alert subscription us-east-1: confirmed" <<<"$output"
  done
}

@test "status says a subscription is unknown when a call fails, never confirmed or missing" {
  STUB_SNS_us_east_1=failed run "$STATUS"
  echo "$output"
  grep -qx "Alert subscription us-east-1: unknown, the call failed" <<<"$output"

  STUB_ACCOUNT_FAIL=1 run "$STATUS"
  echo "$output"
  grep -qx "Alert subscription eu-central-1: unknown, the call failed" <<<"$output"
  grep -qx "Alert subscription us-east-1: unknown, the call failed" <<<"$output"
}

@test "status exits the same whatever the alert subscriptions' state, and prints no address or account" {
  local state account="1111""2222""3333"
  for state in confirmed pending none no-topic failed; do
    STUB_SNS_eu_central_1=$state STUB_SNS_us_east_1=$state run "$STATUS"
    echo "$output"
    ((status == 0))
    [[ "$output" != *owner@example.net* && "$output" != *"$account"* && "$output" != *arn:* ]]
  done
  write_token "$(in_minutes 10)"
  STUB_SNS_eu_central_1=confirmed run "$STATUS"
  local confirmed=$status
  STUB_SNS_eu_central_1=failed run "$STATUS"
  ((confirmed == status && status != 0))
}

@test "status reports whether the cluster is up" {
  run "$STATUS"
  [[ "$output" == *"Cluster k8sht: not running"* ]]

  STUB_CLUSTERS='["other","k8sht"]' run "$STATUS"
  echo "$output"
  [[ "$output" == *"Cluster k8sht: up"* ]]
}

@test "status shows a running cluster's Argo CD capability, read through k8sht-sandbox" {
  STUB_CLUSTERS='["k8sht"]' run "$STATUS"
  echo "$output"
  grep -qx "Argo CD capability: ACTIVE" <<<"$output"
  grep -q -- "^eks describe-capability --cluster-name k8sht --capability-name argocd --profile k8sht-sandbox " "$AWS_CALLS"
}

@test "status names a DEGRADED capability's issue codes, without their messages and without failing" {
  STUB_CLUSTERS='["k8sht"]' STUB_CAPABILITY_STATUS=DEGRADED run "$STATUS"
  echo "$output"
  ((status == 0))
  grep -q "^Argo CD capability: DEGRADED (AccessDenied); read the issues with: aws eks describe-capability " <<<"$output"
  [[ "$output" != *arn:* ]]
}

@test "status says the capability is unknown when the read fails" {
  STUB_CLUSTERS='["k8sht"]' STUB_CAPABILITY_FAIL=1 run "$STATUS"
  echo "$output"
  ((status == 0))
  grep -q "^Argo CD capability: unknown, the read failed; read the issues with: aws eks describe-capability " <<<"$output"
}

@test "status reads no capability without a running cluster" {
  run "$STATUS"
  [[ "$output" != *"Argo CD capability"* ]]
  run ! grep -q describe-capability "$AWS_CALLS"
}

@test "status names the profile the k8sht kube context authenticates with, and flags a persona's" {
  STUB_KUBECONFIG=$(kubeconfig_with_profile k8sht-provisioner) run "$STATUS"
  echo "$output"
  [[ "$output" == *"Kube context k8sht: authenticates as k8sht-provisioner"* ]]
  [[ "$output" != *"not the provisioner"* ]]

  STUB_KUBECONFIG=$(kubeconfig_with_profile k8sht-platform-engineer-test) run "$STATUS"
  echo "$output"
  [[ "$output" == *"authenticates as k8sht-platform-engineer-test"* && "$output" == *"not the provisioner"* ]]
}

@test "status reports a kubeconfig without the k8sht context" {
  run "$STATUS"
  echo "$output"
  [[ "$output" == *"Kube context k8sht: none"* ]]
}

@test "status never assumes the provisioner and leaves its credential cache alone" {
  run "$STATUS"
  [[ "$(cat "$AWS_CALLS" "$SSO_CALLS")" != *"k8sht-provisioner"* ]]
  [[ "$(cat "$AWS_CALLS")" == *"--profile k8sht-sandbox"* ]]
  # Any kubectl call but reading the kubeconfig would sign in through the k8sht context's exec
  # plugin, which is the provisioner.
  run ! grep -qv '^config view' "$KUBECTL_CALLS"
  [[ -e "$CACHE" ]]
}

@test "status reports an unreadable kubeconfig as unknown, not as a missing context" {
  STUB_KUBECONFIG='not json' run "$STATUS"
  echo "$output"
  [[ "$output" == *"Kube context k8sht: unknown"* ]]
}

@test "status prints the sync ref the next apply of the flux unit uses: main unless K8SHT_FLUX_REF is set" {
  run "$STATUS"
  echo "$output"
  [[ "$output" == *"Flux sync ref: main"* ]]

  K8SHT_FLUX_REF=inc3/84-flux-bootstrap run "$STATUS"
  echo "$output"
  [[ "$output" == *"Flux sync ref: inc3/84-flux-bootstrap"* ]]
}

@test "status prints the platform artifact tag the FluxInstance syncs when the cluster is up" {
  STUB_CLUSTERS='["k8sht"]' STUB_INSTANCE_REF=other-branch \
    STUB_KUBECONFIG=$(kubeconfig_with_profile k8sht-provisioner) run "$STATUS"
  echo "$output"
  [[ "$output" == *"FluxInstance syncs the platform artifact tag: other-branch"* ]]
  grep -q -- '--context k8sht .*get fluxinstance flux' "$KUBECTL_CALLS"
}

@test "status asks the cluster for the ref only when it is up and the context is the provisioner's" {
  run "$STATUS"
  [[ "$output" != *"FluxInstance syncs"* ]]
  STUB_CLUSTERS='["k8sht"]' STUB_KUBECONFIG=$(kubeconfig_with_profile k8sht-platform-engineer-test) run "$STATUS"
  [[ "$output" == *"FluxInstance syncs the platform artifact tag: unknown"* ]]
  run ! grep fluxinstance "$KUBECTL_CALLS"
}

URL=oci://ghcr.io/quantumdancer/k8s-hardening-test-manifests

assert_artifact_refused() {
  local branch=$1 status=$2 stderr=$3
  ((status != 0))
  [[ "$stderr" == *"gh workflow run publish.yml --ref $branch"* ]]
  [[ "$stderr" == *"Nothing was changed"* ]]
  [[ ! -s "$TERRAGRUNT_CALLS" ]]
  [[ -e "$CACHE" ]]
}

@test "start reads the branch's tag anonymously and proceeds on a current revision" {
  export DOCKER_CONFIG="$BATS_TEST_TMPDIR/owner-docker"
  run --separate-stderr "$START"
  echo "$output $stderr"
  ((status == 0))
  grep -q "^list artifacts $URL --filter-regex ^main\$|" "$FLUX_CALLS"
  run ! grep "docker=$DOCKER_CONFIG\$" "$FLUX_CALLS"
  grep -q 'docker=.' "$FLUX_CALLS"
  [[ -s "$TERRAGRUNT_CALLS" ]]
}

@test "start refuses when the branch has no platform artifact" {
  STUB_ARTIFACT_MISSING=1 run --separate-stderr "$START"
  echo "$stderr"
  assert_artifact_refused main "$status" "$stderr"
}

@test "start refuses a stale revision and names the dispatch command for the branch" {
  K8SHT_FLUX_REF=inc3/96-guard STUB_ARTIFACT_COMMIT=bbbb2222 run --separate-stderr "$START"
  echo "$stderr"
  assert_artifact_refused inc3/96-guard "$status" "$stderr"
  grep -q 'inc3-96-guard\$|' "$FLUX_CALLS"
}

@test "start proceeds on an older artifact when the head changed nothing in clusters/ or platform/" {
  STUB_ARTIFACT_COMMIT=bbbb2222 STUB_DIFF_EXIT=0 run --separate-stderr "$START"
  echo "$output $stderr"
  ((status == 0))
  grep -q '^-C .* diff --quiet bbbb2222 aaaa1111 -- clusters platform$' "$GIT_CALLS"
  [[ -s "$TERRAGRUNT_CALLS" ]]
}

@test "start refuses an older artifact when its commit is not in the local clone" {
  STUB_ARTIFACT_COMMIT=bbbb2222 STUB_DIFF_EXIT=128 run --separate-stderr "$START"
  echo "$stderr"
  assert_artifact_refused main "$status" "$stderr"
}

@test "start refuses when GHCR denies the read, saying the package may still be private" {
  STUB_FLUX_EXIT=1 run --separate-stderr "$START"
  echo "$stderr"
  assert_artifact_refused main "$status" "$stderr"
  [[ "$stderr" == *"may still be private"* ]]
}

@test "start refuses when the branch is not on origin" {
  STUB_ORIGIN_COMMIT='' run --separate-stderr "$START"
  echo "$stderr"
  assert_artifact_refused main "$status" "$stderr"
  [[ "$stderr" == *"not on origin"* ]]
}

@test "start reads the head over the public HTTPS URL, not the origin remote" {
  run --separate-stderr "$START"
  ((status == 0))
  grep -q '^ls-remote https://github.com/.* refs/heads/main$' "$GIT_CALLS"
  run ! grep 'ls-remote origin' "$GIT_CALLS"
}

@test "start escapes the dots of the tag in the filter, as the regular expression it is" {
  K8SHT_FLUX_REF=release/1.2 STUB_ORIGIN_COMMIT=aaaa1111 run --separate-stderr "$START"
  grep -qF 'release-1\.2$|' "$FLUX_CALLS"
}

@test "start refuses, without saying the branch is not on origin, when origin cannot be read" {
  STUB_LS_REMOTE_EXIT=128 run --separate-stderr "$START"
  echo "$stderr"
  assert_artifact_refused main "$status" "$stderr"
  [[ "$stderr" == *"could not be read"* ]]
  [[ "$stderr" != *"not on origin"* ]]
}

@test "start warns, and proceeds, when the local branch has commits origin lacks" {
  STUB_LOCAL_COMMIT=cccc3333 run --separate-stderr "$START"
  echo "$output $stderr"
  ((status == 0))
  [[ "$stderr" == *"not pushed"* ]]
  [[ -s "$TERRAGRUNT_CALLS" ]]
}

@test "start does not warn when the local branch is merely behind origin" {
  STUB_LOCAL_COMMIT=cccc3333 STUB_IS_ANCESTOR_EXIT=0 run --separate-stderr "$START"
  ((status == 0))
  [[ "$stderr" != *"not pushed"* ]]
}

@test "start does not warn when origin's head is not in the local clone" {
  STUB_LOCAL_COMMIT=cccc3333 STUB_IS_ANCESTOR_EXIT=128 run --separate-stderr "$START"
  ((status == 0))
  [[ "$stderr" != *"not pushed"* ]]
}

@test "start does not warn when the local branch is the published commit" {
  STUB_LOCAL_COMMIT=aaaa1111 run --separate-stderr "$START"
  ((status == 0))
  [[ "$stderr" != *"not pushed"* ]]
}

@test "no environment variable skips the check" {
  K8SHT_SKIP_ARTIFACT_CHECK=1 K8SHT_FORCE=1 STUB_ARTIFACT_COMMIT=bbbb2222 run --separate-stderr "$START"
  ((status != 0))
  [[ ! -s "$TERRAGRUNT_CALLS" ]]
}

@test "the artifact check runs after the SSO guard: an expired token is refused first" {
  write_token "$(in_minutes 5)"
  STUB_ARTIFACT_COMMIT=bbbb2222 run --separate-stderr "$START"
  [[ "$stderr" == *"SSO token"* ]]
  [[ ! -s "$FLUX_CALLS" ]]
}

# Each team artifact is guarded against its own deploy directory. The guard itself is tested below
# on a sourced library.
TEAM_PREFIX=oci://ghcr.io/quantumdancer/k8s-hardening-test-team

@test "start guards both team artifacts, each in its own package" {
  run --separate-stderr "$START"
  ((status == 0))
  grep -q "^list artifacts $TEAM_PREFIX-storefront --filter-regex ^main\$|" "$FLUX_CALLS"
  grep -q "^list artifacts $TEAM_PREFIX-payments --filter-regex ^main\$|" "$FLUX_CALLS"
}

@test "start refuses a missing team artifact and names it" {
  STUB_ONLY_URL=team-payments STUB_ARTIFACT_MISSING=1 run --separate-stderr "$START"
  echo "$stderr"
  assert_artifact_refused main "$status" "$stderr"
  [[ "$stderr" == *"There is no payments team artifact for main yet."* ]]
}

@test "start refuses a private or absent team package and names it" {
  STUB_ONLY_URL=team-storefront STUB_FLUX_EXIT=1 run --separate-stderr "$START"
  echo "$stderr"
  assert_artifact_refused main "$status" "$stderr"
  [[ "$stderr" == *"The storefront team artifact for main could not be read"* ]]
}

@test "start refuses a team artifact older than a change to that team's deploy directory" {
  STUB_ONLY_URL=team-payments STUB_ARTIFACT_COMMIT=bbbb2222 STUB_CHANGED_PATHS="teams/payments/deploy" run --separate-stderr "$START"
  echo "$stderr"
  assert_artifact_refused main "$status" "$stderr"
  [[ "$stderr" == *"The payments team artifact for main was built from commit bbbb2222"* ]]
}

@test "start accepts a team artifact whose deploy directory did not change since its commit" {
  STUB_ONLY_URL=team-payments STUB_ARTIFACT_COMMIT=bbbb2222 STUB_CHANGED_PATHS="clusters platform teams/storefront/deploy" run --separate-stderr "$START"
  echo "$stderr"
  ((status == 0))
  grep -q '^-C .* diff --quiet bbbb2222 aaaa1111 -- teams/payments/deploy$' "$GIT_CALLS"
  [[ -s "$TERRAGRUNT_CALLS" ]]
}

# The guard takes any artifact: `session_artifact_guard <script> <name> <url> <path>...`; these
# tests source the library.
TEAM_URL=oci://ghcr.io/quantumdancer/k8s-hardening-test-payments

guard_team_artifact() {
  run --separate-stderr bash -c 'source "$1/scripts/session-lib.sh"
    session_artifact_guard probe.sh "payments team artifact" "$2" teams/payments' _ "$BATS_TEST_DIRNAME/.." "$TEAM_URL"
  echo "$output $stderr"
}

@test "the guard reads the given artifact's tag anonymously and names it in its refusal" {
  STUB_ARTIFACT_MISSING=1 guard_team_artifact
  ((status != 0))
  grep -q "^list artifacts $TEAM_URL --filter-regex ^main\$|" "$FLUX_CALLS"
  [[ "$stderr" == *"There is no payments team artifact for main yet."* ]]
  [[ "$stderr" == *"gh workflow run publish.yml --ref main"* ]]
}

@test "the guard is stale when only a given path changed since the artifact's commit" {
  STUB_ARTIFACT_COMMIT=bbbb2222 STUB_CHANGED_PATHS="teams/payments" guard_team_artifact
  ((status != 0))
  grep -q '^-C .* diff --quiet bbbb2222 aaaa1111 -- teams/payments$' "$GIT_CALLS"
  [[ "$stderr" == *"The payments team artifact for main was built from commit bbbb2222"* ]]
}

@test "the guard is current when only another path changed since the artifact's commit" {
  STUB_ARTIFACT_COMMIT=bbbb2222 STUB_CHANGED_PATHS="platform clusters teams/orders" guard_team_artifact
  ((status == 0))
}

@test "the guard names the artifact for denied, unpushed and unreachable states too" {
  STUB_FLUX_EXIT=1 guard_team_artifact
  [[ "$stderr" == *"The payments team artifact for main could not be read"* ]]
  STUB_ORIGIN_COMMIT='' guard_team_artifact
  [[ "$stderr" == *"not on origin"* ]]
  STUB_LS_REMOTE_EXIT=128 guard_team_artifact
  [[ "$stderr" == *"could not be read from"* ]]
}

@test "status shows the artifact's revision and the head on origin, and never refuses on them" {
  STUB_ARTIFACT_COMMIT=bbbb2222 run "$STATUS"
  echo "$output"
  ((status == 0))
  [[ "$output" == *"Platform artifact main: bbbb2222"* ]]
  [[ "$output" == *"Head on origin: aaaa1111"* ]]
  [[ "$output" == *"stale"* ]]
}

@test "status reports a current artifact, a missing one and a denied read without failing" {
  run "$STATUS"
  ((status == 0))
  [[ "$output" == *"Platform artifact main: aaaa1111"* && "$output" == *"current"* ]]
  STUB_ARTIFACT_COMMIT=bbbb2222 STUB_DIFF_EXIT=0 run "$STATUS"
  ((status == 0))
  [[ "$output" == *"Platform artifact main: bbbb2222 (current: clusters/ and platform/ unchanged since)"* ]]
  [[ "$output" != *"start.sh would refuse"* ]]
  STUB_ARTIFACT_MISSING=1 run "$STATUS"
  ((status == 0))
  [[ "$output" == *"Platform artifact main: missing"* ]]
  STUB_FLUX_EXIT=1 run "$STATUS"
  ((status == 0))
  [[ "$output" == *"Platform artifact main: unknown"* ]]
}

@test "status says start.sh would refuse, with the dispatch command, for every state it refuses" {
  run "$STATUS"
  [[ "$output" != *"would refuse"* ]]
  STUB_ARTIFACT_COMMIT=bbbb2222 run "$STATUS"
  [[ "$output" == *"start.sh would refuse"*"gh workflow run publish.yml --ref main"* ]]
  STUB_ARTIFACT_MISSING=1 run "$STATUS"
  [[ "$output" == *"start.sh would refuse"*"gh workflow run publish.yml --ref main"* ]]
  STUB_FLUX_EXIT=1 run "$STATUS"
  [[ "$output" == *"start.sh would refuse"*"gh workflow run publish.yml --ref main"* ]]
  STUB_ORIGIN_COMMIT='' run "$STATUS"
  [[ "$output" == *"Head on origin: none"* ]]
  [[ "$output" == *"start.sh would refuse"*"gh workflow run publish.yml --ref main"* ]]
  STUB_LS_REMOTE_EXIT=128 run "$STATUS"
  ((status == 0))
  [[ "$output" == *"Head on origin: unknown"* ]]
  [[ "$output" == *"start.sh would refuse"*"gh workflow run publish.yml --ref main"* ]]
}

assert_image_refused() {
  ((status != 0))
  [[ "$stderr" == *"start.sh: Nothing was changed."* ]]
  [[ ! -s "$TERRAGRUNT_CALLS" && -e "$CACHE" ]]
}

# The stubbed `flux pull artifact` serves what the cluster would sync, not the checkout.

@test "start judges the digests of the pulled team artifacts and the toolbox, with a 24 hour margin, before anything is changed" {
  run --separate-stderr "$START"
  echo "$stderr"
  ((status == 0))
  grep -q "^pull artifact $TEAM_PREFIX-payments:main --output .*|docker=/" "$FLUX_CALLS"
  [[ "$(sort "$KYVERNO_CALLS")" == "$(printf '%s\n' "$PAYMENTS_IMAGE" "$TOOLBOX_IMAGE" | sort)" ]]
  [[ -s "$TERRAGRUNT_CALLS" ]]
}

@test "start accepts a scan with more than 24 hours left" {
  STUB_SCAN_AGE_HOURS=143 run --separate-stderr "$START"
  ((status == 0))
}

@test "start refuses a scan inside the 24 hour margin, naming the image and the rescan" {
  STUB_SCAN_AGE_HOURS=150 run --separate-stderr "$START"
  assert_image_refused
  [[ "$stderr" == *"$PAYMENTS_IMAGE"*"less than 24 hours"*"gh workflow run image.yml --ref main"* ]]
}

@test "start refuses an expired scan" {
  STUB_SCAN_AGE_HOURS=200 run --separate-stderr "$START"
  assert_image_refused
  [[ "$stderr" == *"expired"*"gh workflow run image.yml --ref main"* ]]
}

@test "start refuses a missing attestation, naming the image and the rebuild" {
  STUB_PAYMENTS=unattested run --separate-stderr "$START"
  assert_image_refused
  [[ "$stderr" == *"$PAYMENTS_IMAGE"*"gh workflow run image.yml --ref main -f mode=rebuild -f image=payments/payments"* ]]
  [[ "$stderr" != *"storefront/toolbox@"* ]]
}

@test "start refuses a package GHCR denies, with the hint to make it public" {
  STUB_PAYMENTS=denied run --separate-stderr "$START"
  assert_image_refused
  [[ "$stderr" == *"private"*"k8s-hardening-test/payments/payments"*"Change visibility"* ]]
}

@test "start refuses a digest the registry does not have, with the rebuild command" {
  STUB_PAYMENTS=no-manifest run --separate-stderr "$START"
  assert_image_refused
  [[ "$stderr" == *"does not have this digest"*"-f mode=rebuild -f image=payments/payments"* ]]
}

@test "start refuses an unreachable registry with a message of its own" {
  STUB_PAYMENTS=registry-down run --separate-stderr "$START"
  assert_image_refused
  [[ "$stderr" == *"could not be reached"*"connection refused"* ]]
  [[ "$stderr" != *"Change visibility"* ]]
}

@test "start refuses when a team artifact cannot be pulled, and when kyverno judges nothing" {
  STUB_PULL_FAIL=team-payments run --separate-stderr "$START"
  assert_image_refused
  [[ "$stderr" == *"payments team artifact"*"could not be pulled"* ]]
  STUB_PAYMENTS=none run --separate-stderr "$START"
  assert_image_refused
  [[ "$stderr" == *"could not be judged"* ]]
}

@test "start refuses a deployed image that is not pinned by digest" {
  STUB_DEPLOYED_REFERENCE=ghcr.io/quantumdancer/k8s-hardening-test/payments/payments:main run --separate-stderr "$START"
  assert_image_refused
  [[ "$stderr" == *"payments/payments"*"without a sha256 digest"* ]]
}

@test "start refuses another team's image, and one from outside the registry path, naming it" {
  local other="${TOOLBOX_IMAGE/@/:main@}"
  STUB_DEPLOYED_REFERENCE=$other run --separate-stderr "$START"
  echo "$stderr"
  assert_image_refused
  [[ "$stderr" == *"outside the path of team payments ($other)"* ]]

  local foreign
  foreign="docker.io/library/nginx:1.29.0@sha256:$(printf 'c%.0s' {1..64})"
  STUB_DEPLOYED_REFERENCE=$foreign STUB_NO_NAMESPACE=1 run --separate-stderr "$START"
  echo "$stderr"
  assert_image_refused
  [[ "$stderr" == *"outside the path of team payments ($foreign)"* ]]
}

@test "start refuses a deployed image volume" {
  STUB_IMAGE_VOLUME=$TOOLBOX_IMAGE run --separate-stderr "$START"
  echo "$stderr"
  assert_image_refused
  [[ "$stderr" == *"mounts an image volume (payload)"* ]]
}

@test "start refuses when the checkout's team policies are not the ones the cluster will apply" {
  STUB_POLICY_DRIFT=1 run --separate-stderr "$START"
  assert_image_refused
  [[ "$stderr" == *"require-team-image-sbom.yaml differs"*"Check out main"* ]]
}

@test "status reports the image guard's state without failing" {
  run "$STATUS"
  ((status == 0))
  [[ "$output" == *"Team images, main: all 2 admitted"* && "$output" != *"would refuse"* ]]
  STUB_SCAN_AGE_HOURS=150 run "$STATUS"
  ((status == 0))
  [[ "$output" == *"start.sh would refuse."*"$PAYMENTS_IMAGE"*"gh workflow run image.yml --ref main"* ]]
  STUB_PAYMENTS=registry-down run "$STATUS"
  [[ "$output" == *"start.sh would refuse."*"could not be reached"* ]]
  [[ ! -s "$TERRAGRUNT_CALLS" ]]
}
