#!/usr/bin/env bats
# scripts/start.sh and scripts/stop.sh, run as the owner runs them. `terragrunt` and `aws` are stubs
# on PATH, so nothing is planned, applied or destroyed. The terragrunt stub records its working
# directory, its arguments, the provisioner session name it was given and whether the provisioner
# credential cache existed when it ran. HOME points into the test's directory, which moves the AWS
# CLI's SSO token cache (~/.aws/sso/cache) there too, and so does $XDG_RUNTIME_DIR.
#
# SSO token cache layout, read from botocore (the system copy, /usr/lib/python3.14, matching the AWS
# CLI v2.42.5's): utils.py `SSOTokenLoader` keys the file by the SHA-1 hex digest of the profile's
# `sso_session` name, tokens.py `SSOTokenProvider` keeps it in ~/.aws/sso/cache/<key>.json, and the
# token carries an ISO 8601 `expiresAt`.

bats_require_minimum_version 1.5.0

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
  # A cache an earlier `apply` left behind, which each script must not reuse.
  echo '{"Version":1}' >"$CACHE"

  # Neither override may leak in from the developer's shell.
  unset K8SHT_START_EXPECTED_MINUTES K8SHT_STOP_EXPECTED_MINUTES K8SHT_PROVISIONER_SESSION

  mkdir -p "$BATS_TEST_TMPDIR/bin"
  export TERRAGRUNT_CALLS="$BATS_TEST_TMPDIR/terragrunt-calls"
  : >"$TERRAGRUNT_CALLS"
  # The order of the destroy and the Flux teardown's calls, which the stubs append to.
  export ORDER_CALLS="$BATS_TEST_TMPDIR/order-calls"
  : >"$ORDER_CALLS"
  # The stub can also leave a fresh cache behind, as a real run's credential_process would.
  cat >"$BATS_TEST_TMPDIR/bin/terragrunt" <<'STUB'
#!/usr/bin/env bash
cache=absent
[[ -e "$CACHE" ]] && cache=present
printf '%s|%s|session=%s|cache=%s\n' "$PWD" "$*" "${K8SHT_PROVISIONER_SESSION:-}" "$cache" >>"$TERRAGRUNT_CALLS"
echo '{"Version":1}' >"$CACHE"
# `state list` prints the unit's addresses, one per line; STUB_STATE_LIST replaces them (empty for
# a unit with nothing in state). `state rm` fails with STUB_STATE_RM_EXIT.
case "$1 $2" in
  "state list")
    printf '%s' "${STUB_STATE_LIST-module.flux_operator_bootstrap.helm_release.this
kubernetes_namespace_v1.bootstrap
}"
    exit 0
    ;;
  "state rm")
    # One argument per line, to tell an address that was split or globbed from one passed whole.
    printf '%s\n' "${@:3}" >"$TERRAGRUNT_CALLS.state-rm-args"
    exit "${STUB_STATE_RM_EXIT:-0}"
    ;;
esac
[[ "$*" == *"-- destroy" ]] && echo destroy >>"$ORDER_CALLS"
exit "${STUB_TERRAGRUNT_EXIT:-0}"
STUB
  # `aws configure get` prints the value, or exits 1 silently when it is not set. The orphan check's
  # searches find an empty account, unless STUB_LEFTOVER names an ARN for the tagging API to list.
  # The kubeconfig update is recorded and succeeds.
  export K8SHT_ORPHAN_CHECK_WAIT_SECONDS=0
  unset STUB_LEFTOVER
  export AWS_CALLS="$BATS_TEST_TMPDIR/aws-calls"
  : >"$AWS_CALLS"
  # The guard's call through the SSO profile is recorded apart, so it is not taken for a session call.
  export SSO_CALLS="$BATS_TEST_TMPDIR/sso-calls"
  : >"$SSO_CALLS"
  export TOKEN
  unset STUB_REFRESH_TO
  cat >"$BATS_TEST_TMPDIR/bin/aws" <<'STUB'
#!/usr/bin/env bash
if [[ "$1 $2" == "configure get" ]]; then
  if [[ "$*" == "configure get sso_session --profile k8sht-sandbox" && -n "$STUB_SSO_SESSION" ]]; then
    printf '%s\n' "$STUB_SSO_SESSION"
    exit 0
  fi
  exit 1
fi
case "$1 $2" in
  "sts get-caller-identity")
    # A call through the SSO profile makes the CLI refresh a token with under 15 minutes left;
    # STUB_REFRESH_TO stands for that, as the new `expiresAt` it writes.
    printf '%s\n' "$*" >>"$SSO_CALLS"
    if [[ -n "${STUB_REFRESH_TO:-}" ]]; then
      printf '{"accessToken":"example-token","expiresAt":"%s"}\n' "$STUB_REFRESH_TO" >"$TOKEN"
    fi
    echo '{"Account":"fake-account"}'
    exit 0
    ;;
  "eks update-kubeconfig") printf '%s\n' "$*" >>"$AWS_CALLS" && exit 0 ;;
  "resourcegroupstaggingapi get-resources")
    if [[ -n "${STUB_LEFTOVER:-}" ]]; then
      jq -n --arg arn "$STUB_LEFTOVER" '{ResourceTagMappingList: [{ResourceARN: $arn, Tags: []}]}'
    else
      echo '{"ResourceTagMappingList":[]}'
    fi
    exit 0
    ;;
  "eks list-clusters") printf '%s\n' "$*" >>"$AWS_CALLS" && echo "{\"clusters\":${STUB_CLUSTERS:-[]}}" && exit 0 ;;
  "logs describe-log-groups") echo '{"logGroups":[]}' && exit 0 ;;
  "iam list-roles") echo '{"Roles":[]}' && exit 0 ;;
esac
exit 1
STUB
  # kubectl records the kubeconfig edits stop.sh asks for; STUB_KUBECTL_EXIT stands for a
  # kubeconfig that no longer holds the context. `config view` prints STUB_KUBECONFIG, by default
  # an empty kubeconfig.
  export KUBECTL_CALLS="$BATS_TEST_TMPDIR/kubectl-calls"
  : >"$KUBECTL_CALLS"
  unset STUB_KUBECTL_EXIT STUB_KUBECONFIG STUB_CLUSTERS STUB_WAIT_EXIT STUB_LAYERS STUB_INSTANCE_REF
  unset STUB_STATE_LIST STUB_STATE_RM_EXIT K8SHT_FLUX_REF K8SHT_FLUX_WAIT STUB_CONTEXTS STUB_CURRENT_CONTEXT
  unset STUB_SUSPEND_INSTANCE_EXIT STUB_SUSPEND_ROOT_EXIT STUB_DELETE_FAIL STUB_WEBHOOKS STUB_WEBHOOK_DELETE_EXIT
  cat >"$BATS_TEST_TMPDIR/bin/kubectl" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$KUBECTL_CALLS"
if [[ "$1 $2" == "config view" ]]; then
  printf '%s\n' "${STUB_KUBECONFIG:-{\"contexts\":[],\"users\":[]\}}"
  exit 0
fi
# stop.sh's check for the k8sht context lists the context names (STUB_CONTEXTS). Its Flux
# teardown suspends the FluxInstance (`annotate`, failing with STUB_SUSPEND_INSTANCE_EXIT) and the
# root Kustomization (`patch`, STUB_SUSPEND_ROOT_EXIT), then deletes the layers one by one
# (`delete kustomization <layer>`; the layers named in STUB_DELETE_FAIL fail, as kubectl does when
# its --timeout passes). Each is recorded in ORDER_CALLS.
# Stub, not recorded: the answers are hand-written, as no session has kept the output of
# `kubectl config get-contexts -o name` or of `kubectl delete kustomization --wait`; capture them
# at the next session.
if [[ "$1 $2 $3" == "config get-contexts -o" ]]; then
  printf '%s\n' "${STUB_CONTEXTS-k8sht}"
  exit 0
fi
# The active context, `k8sht` by default as start.sh leaves it; an empty STUB_CURRENT_CONTEXT
# stands for none, which kubectl reports by failing.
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
  *" patch kustomization flux-system "*)
    echo suspend-root >>"$ORDER_CALLS"
    exit "${STUB_SUSPEND_ROOT_EXIT:-0}"
    ;;
  # The webhook configurations the cluster holds, as `-o name` lists them (STUB_WEBHOOKS, one per
  # line, empty by default), and their deletion, which records the names it was given.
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
# start.sh's wait on the `access` layer succeeds unless STUB_WAIT_EXIT says it timed out; the
# layers' states come from STUB_LAYERS (a Kustomization list) and the FluxInstance's sync ref from
# STUB_INSTANCE_REF.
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

  # The platform artifact guard's two reads, current by default. `flux list artifacts` prints a
  # table of ARTIFACT, DIGEST, SOURCE and REVISION, tab-separated with a trailing tab (flux2
  # v2.10.1, cmd/flux/list_artifact.go: `printers.TablePrinter`; the tab separation was observed
  # with the v2.10.1 binary), with only the header for a tag that does not exist, and exits 1 for
  # a package GHCR denies (missing or still private). The artifact was built from
  # STUB_ARTIFACT_COMMIT, by default the head on origin. `git ls-remote` of a URL answers
  # STUB_ORIGIN_COMMIT, nothing when that is set empty (a branch not on origin), and fails with
  # STUB_LS_REMOTE_EXIT (origin unreachable). `git rev-parse` gives the local branch,
  # STUB_LOCAL_COMMIT (no such branch when unset), and `git merge-base --is-ancestor` exits
  # STUB_IS_ANCESTOR_EXIT: 1 by default (the local branch holds commits origin lacks), 0 for one
  # behind origin, 128 when origin's head is not in the clone.
  export STUB_ORIGIN_COMMIT_DEFAULT=aaaa1111
  unset STUB_ORIGIN_COMMIT STUB_ARTIFACT_COMMIT STUB_FLUX_EXIT STUB_ARTIFACT_MISSING STUB_LOCAL_COMMIT \
    STUB_LS_REMOTE_EXIT STUB_IS_ANCESTOR_EXIT
  export FLUX_CALLS="$BATS_TEST_TMPDIR/flux-calls"
  export GIT_CALLS="$BATS_TEST_TMPDIR/git-calls"
  : >"$FLUX_CALLS"
  : >"$GIT_CALLS"
  cat >"$BATS_TEST_TMPDIR/bin/flux" <<'STUB'
#!/usr/bin/env bash
printf '%s|docker=%s\n' "$*" "${DOCKER_CONFIG:-}" >>"$FLUX_CALLS"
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
    # A commit is its own ancestor, as in Git.
    [[ "${*: -2:1}" != "${*: -1}" ]] || exit 0
    exit "${STUB_IS_ANCESTOR_EXIT:-1}"
    ;;
esac
exit 1
STUB
  chmod +x "$BATS_TEST_TMPDIR/bin/flux" "$BATS_TEST_TMPDIR/bin/git"
  PATH="$BATS_TEST_TMPDIR/bin:$PATH"
}

# An ISO 8601 UTC time the given number of minutes from now, as botocore writes `expiresAt`.
in_minutes() {
  date -u -d "$1 minutes" +%Y-%m-%dT%H:%M:%SZ
}

write_token() {
  printf '{"accessToken":"example-token","expiresAt":"%s"}\n' "$1" >"$TOKEN"
}

call() { cat "$TERRAGRUNT_CALLS"; }

# A refusal: non-zero, the fix and the reassurance in what the person reads, and nothing touched.
assert_refused() {
  ((status != 0))
  [[ "$output" == *"aws sso login --profile k8sht-sandbox"* ]]
  [[ "$output" == *"Nothing was changed"* ]]
  [[ ! -s "$TERRAGRUNT_CALLS" ]]
  [[ -e "$CACHE" ]]
}

# --- Credential lifetime guard ----------------------------------------------------------------

@test "start refuses when the SSO token expires before a start is expected to finish" {
  write_token "$(in_minutes 15)"
  run "$START"
  assert_refused
  [[ "$output" == *"14 minutes"* || "$output" == *"15 minutes"* ]]
}

# The CLI refreshes a token with under 15 minutes left when it makes a call through the profile, so
# the guard makes one before it reads the expiry (it helps only partly: the default is 20 minutes).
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

# The defaults cover the measured durations (start 13 minutes, stop 10) with margin, yet leave a
# freshly signed-in owner most of the token's hour to start or stop in.
@test "start and stop run on a token with 25 minutes left" {
  write_token "$(in_minutes 25)"
  run "$START"
  ((status == 0))
  [[ -s "$TERRAGRUNT_CALLS" ]]
  write_token "$(in_minutes 25)"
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

# --- Session ----------------------------------------------------------------------------------

@test "start clears the credential cache and names the session start" {
  run "$START"
  ((status == 0))
  [[ "$(call)" == *"|session=start|cache=absent" ]]
}

@test "stop clears the credential cache, names the session stop, and clears the cache at the end" {
  run "$STOP"
  ((status == 0))
  # The first Terragrunt call of the run: the stub leaves a cache behind, as a real run would.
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

# --- Flux ------------------------------------------------------------------------------------
# The `flux` unit installs Flux into the cluster the session is about to delete (ADR 0007).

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

# A destroy of the flux unit would try to uninstall Flux from a cluster that is about to go, which
# can hang on finalizers, so a state that cannot be removed stops the destroy.
@test "a failed state removal skips the destroy, fails the stop and still runs the orphan check" {
  STUB_STATE_RM_EXIT=1 STUB_LEFTOVER="arn:aws:sns:eu-central-1:fake-account:k8sht-stray" run "$STOP"
  ((status != 0))
  [[ "$output" == *"flux"*"state"* ]]
  [[ "$(cat "$TERRAGRUNT_CALLS")" != *"-- destroy|"* ]]
  [[ "$output" == *"k8sht-stray"* ]]
  [[ ! -e "$CACHE" ]]
}

# --- Flux teardown ----------------------------------------------------------------------------
# With the NodePools destroyed first, a PodDisruptionBudget that allows no disruption (Kyverno's
# admission controller) blocks Karpenter's drain for good (seen live on 2026-12-08), so Flux removes
# the layers before the destroy: Flux has no root-app cascade, so stop.sh deletes the layer
# Kustomizations in reverse `dependsOn` order (ADR 0007). The list is deliberately out of order.

STOP_LAYERS='{"items":[
  {"metadata":{"name":"tenants"},"spec":{"timeout":"5m","dependsOn":[{"name":"mesh"}]}},
  {"metadata":{"name":"mesh"},"spec":{"timeout":"5m","dependsOn":[{"name":"platform-services"}]}},
  {"metadata":{"name":"flux"},"spec":{"timeout":"10m"}},
  {"metadata":{"name":"kyverno"},"spec":{"timeout":"10m"}},
  {"metadata":{"name":"flux-system"},"spec":{"timeout":"10m"}},
  {"metadata":{"name":"platform-services"},"spec":{"timeout":"10m","dependsOn":[{"name":"policies"}]}},
  {"metadata":{"name":"access"},"spec":{"timeout":"5m"}},
  {"metadata":{"name":"policies"},"spec":{"timeout":"5m","dependsOn":[{"name":"kyverno"}]}}
]}'

@test "stop suspends the FluxInstance and the root sync, then deletes the layers in reverse dependsOn order, then destroys" {
  STUB_CLUSTERS='["k8sht"]' STUB_LAYERS="$STOP_LAYERS" run "$STOP"
  echo "$output"
  ((status == 0))
  [[ "$(cat "$ORDER_CALLS")" == $'suspend-instance\nsuspend-root\ndelete-tenants\ndelete-mesh\ndelete-platform-services\ndelete-policies\ndelete-kyverno\ndestroy' ]]
}

@test "stop suspends through the operator's reconcile annotation and the Kustomization's suspend field" {
  STUB_CLUSTERS='["k8sht"]' STUB_LAYERS="$STOP_LAYERS" run "$STOP"
  ((status == 0))
  grep -q -- '--context k8sht -n flux-system annotate fluxinstance flux fluxcd.controlplane.io/reconcile=disabled --overwrite' "$KUBECTL_CALLS"
  grep -qF -- '--context k8sht -n flux-system patch kustomization flux-system --type=merge -p {"spec":{"suspend":true}}' "$KUBECTL_CALLS"
}

# Nothing in stop.sh names a layer, so the next layer needs no change there: here a `mesh` layer
# between platform-services and tenants appears from the cluster alone.
@test "stop orders a layer it has never heard of by its dependsOn" {
  local layers='{"items":[
    {"metadata":{"name":"kyverno"},"spec":{"timeout":"10m"}},
    {"metadata":{"name":"mesh"},"spec":{"timeout":"5m","dependsOn":[{"name":"kyverno"}]}},
    {"metadata":{"name":"tenants"},"spec":{"timeout":"5m","dependsOn":[{"name":"mesh"}]}}
  ]}'
  STUB_CLUSTERS='["k8sht"]' STUB_LAYERS="$layers" run "$STOP"
  ((status == 0))
  [[ "$(cat "$ORDER_CALLS")" == $'suspend-instance\nsuspend-root\ndelete-tenants\ndelete-mesh\ndelete-kyverno\ndestroy' ]]
}

# `access` is RBAC only and people keep their rights during teardown; `flux` and `flux-system` are
# Flux itself, which stays (ADR 0007).
@test "stop never deletes access, flux or flux-system" {
  STUB_CLUSTERS='["k8sht"]' STUB_LAYERS="$STOP_LAYERS" run "$STOP"
  run ! grep -E 'delete kustomization (access|flux|flux-system) ' "$KUBECTL_CALLS"
}

# The layer's own `spec.timeout` is its teardown budget (WaitForTermination), and the client waits a
# little longer so that the controller's give-up comes first.
@test "stop waits for each deletion for its layer's timeout plus a minute" {
  STUB_CLUSTERS='["k8sht"]' STUB_LAYERS="$STOP_LAYERS" run "$STOP"
  ((status == 0))
  grep -q -- '--context k8sht -n flux-system delete kustomization tenants --wait --timeout=360s' "$KUBECTL_CALLS"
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
  [[ "$(cat "$ORDER_CALLS")" == $'suspend-instance\nsuspend-root\ndelete-tenants\ndelete-mesh\ndelete-platform-services\ndelete-policies\ndelete-kyverno\ndestroy' ]]
}

# The `kyverno` layer's Namespace is pruned beside its HelmRelease, so the chart's pre-delete hook
# may never run; a fail-closed webhook with no backend would then reject the destroy's NodePool and
# NodeClass deletions. Only Kyverno's own configurations go, and only after the layers.
@test "stop deletes Kyverno's webhook configurations after the layers, before the destroy, and no others" {
  STUB_CLUSTERS='["k8sht"]' STUB_LAYERS="$STOP_LAYERS" STUB_WEBHOOKS='validatingwebhookconfiguration.admissionregistration.k8s.io/kyverno-resource-validating-webhook-cfg
mutatingwebhookconfiguration.admissionregistration.k8s.io/kyverno-resource-mutating-webhook-cfg
validatingwebhookconfiguration.admissionregistration.k8s.io/aws-load-balancer-webhook
' run "$STOP"
  ((status == 0))
  [[ "$(cat "$ORDER_CALLS")" == $'suspend-instance\nsuspend-root\ndelete-tenants\ndelete-mesh\ndelete-platform-services\ndelete-policies\ndelete-kyverno\ndelete-webhooks:validatingwebhookconfiguration.admissionregistration.k8s.io/kyverno-resource-validating-webhook-cfg mutatingwebhookconfiguration.admissionregistration.k8s.io/kyverno-resource-mutating-webhook-cfg\ndestroy' ]]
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
  [[ "$(cat "$ORDER_CALLS")" == $'suspend-instance\nsuspend-root\ndestroy' ]]
}

@test "a cluster without Flux layers is torn down with a warning-free destroy" {
  STUB_CLUSTERS='["k8sht"]' run "$STOP"
  ((status == 0))
  [[ "$(cat "$ORDER_CALLS")" == $'suspend-instance\nsuspend-root\ndestroy' ]]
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

# The state is empty and the cluster gone after the first stop: the second must change nothing and
# still succeed.
@test "a second stop on a stopped session succeeds and tears nothing down" {
  STUB_CLUSTERS='["k8sht"]' STUB_LAYERS="$STOP_LAYERS" run "$STOP"
  ((status == 0))
  : >"$ORDER_CALLS"
  : >"$KUBECTL_CALLS"
  STUB_STATE_LIST="" STUB_CONTEXTS="" STUB_LAYERS="$STOP_LAYERS" run "$STOP"
  echo "$output"
  ((status == 0))
  [[ "$(cat "$ORDER_CALLS")" == "destroy" ]]
  [[ "$(cat "$KUBECTL_CALLS")" == $'config current-context\nconfig unset current-context\nconfig delete-context k8sht\nconfig delete-user k8sht' ]]
}

# Flux deletes only what a Kustomization owns once it is told to wait for the removal: the default
# policy mirrors `prune` and does not wait, so the next layer's removal would start too early.
@test "every pruned layer in the platform waits for termination, and access and flux do not" {
  local layer
  for layer in kyverno policies platform-services tenants; do
    grep -qx '  deletionPolicy: WaitForTermination' "$BATS_TEST_DIRNAME/../clusters/sandbox/$layer.yaml"
  done
  run ! grep -l 'deletionPolicy' "$BATS_TEST_DIRNAME/../clusters/sandbox/access.yaml" "$BATS_TEST_DIRNAME/../clusters/sandbox/flux.yaml"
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
  # The session itself stands, as after any failed start.
  [[ "$output" == *"scripts/start.sh"* ]]
}

@test "start reports the other layers' state without waiting on them" {
  STUB_LAYERS="$LAYERS_READY" run "$START"
  echo "$output"
  ((status == 0))
  [[ "$output" == *"kyverno: not Ready (HelmRelease not ready)"* ]]
  [[ "$output" == *"policies: Ready"* ]]
  # `platform-services` is Ready and `tenants` does not exist yet: both are named, neither waited on.
  [[ "$output" == *"platform-services: Ready"* ]]
  [[ "$output" == *"tenants: not found"* ]]
  run ! grep -E ' wait .*(kyverno|policies|platform-services|tenants)' "$KUBECTL_CALLS"
}

# --- Kubeconfig -------------------------------------------------------------------------------

# update-kubeconfig writes the `--profile` it was called with into the user's exec env as
# AWS_PROFILE (aws-cli v2, awscli/customizations/eks/update_kubeconfig.py), so the context then
# authenticates through the provisioner profile whatever profile the shell has selected.
@test "start leaves a kubeconfig context for the cluster that authenticates as the provisioner" {
  run "$START"
  ((status == 0))
  [[ "$(wc -l <"$AWS_CALLS")" -eq 1 ]]
  local update
  update=$(cat "$AWS_CALLS")
  [[ "$update" == "eks update-kubeconfig "* ]]
  [[ " $update " == *" --name k8sht "* ]]
  [[ " $update " == *" --alias k8sht "* ]]
  # Its own kubeconfig user: without --user-alias the user is named after the cluster ARN, and a
  # persona's update-kubeconfig for the same cluster overwrote it (seen live on 2026-12-06).
  [[ " $update " == *" --user-alias k8sht "* ]]
  [[ " $update " == *" --profile k8sht-provisioner "* ]]
  [[ " $update " == *" --region eu-central-1 "* ]]
  [[ "$output" == *"kubectl"*"k8sht"* ]]
}

# start.sh made the context and its user; once the cluster is gone they only point at nothing.
@test "a successful stop removes the kubeconfig context and user that start made" {
  run "$STOP"
  ((status == 0))
  [[ "$(cat "$KUBECTL_CALLS")" == $'config current-context\nconfig unset current-context\nconfig delete-context k8sht\nconfig delete-user k8sht' ]]
}

# delete-context leaves current-context naming a context that no longer exists, and prompts that
# read the kubeconfig (starship) then warn after every command. Another active context is the
# owner's choice and stays.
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
  [[ ! -s "$KUBECTL_CALLS" ]]
}

# --- Failure ----------------------------------------------------------------------------------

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

# --- Watchdog -----------------------------------------------------------------------------------
# scripts/session-watch.sh has its own tests; these cover how start.sh and stop.sh run it (#102).
# The Terragrunt stub hangs until interrupted, as a stuck apply does, and answers SIGINT with a
# clean shutdown, as OpenTofu did in the first incident. The watcher looks every 0.2 s, and the
# grace windows are 0.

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

# After an interrupt the destroy was cut short on purpose, so the orphan check would list nearly the
# whole session as left behind and look again for minutes (30 resources, 5 looks, in the live run of
# 2026-12-12, #107), burying the diagnosis the owner needs. The stop says what the interrupt left
# and ends with the diagnosis; the orphan check runs after the re-run, or by hand.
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
  # Only this test's own watcher counts: its command line names this test's temporary directory
  # (the state directory is made under $TMPDIR), so a live session's watcher, or a command line that
  # merely mentions the script, cannot fail it. It used to match every `session-watch.sh run` on the
  # machine.
  export TMPDIR="$BATS_TEST_TMPDIR/tmp"
  mkdir -p "$TMPDIR"
  run "$STOP"
  ((status == 0))
  [[ "$output" != *"watch:"* ]]
  run pgrep -f "session-watch.sh run stop $TMPDIR/"
  ((status != 0))
}

# --- Orphan check -----------------------------------------------------------------------------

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

# --- Session status -------------------------------------------------------------------------
# What an agent holding the live slot checks before a live step. In increment 2 agents read the
# SSO cache with ad-hoc jq 17 times, and a persona's kubeconfig entry once silently replaced the
# provisioner's. The status reads the same token the guard reads and assumes the provisioner only
# for a running cluster (below), whose every assumption emails the owner (ADR 0014).

# A kubeconfig whose k8sht context authenticates through the given AWS profile.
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

@test "status reports whether the cluster is up" {
  run "$STATUS"
  [[ "$output" == *"Cluster k8sht: not running"* ]]

  STUB_CLUSTERS='["other","k8sht"]' run "$STATUS"
  echo "$output"
  [[ "$output" == *"Cluster k8sht: up"* ]]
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

# A branch session looks like a `main` session until something says otherwise (ADR 0007).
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

# --- Platform artifact staleness guard --------------------------------------------------------
# Flux syncs the signed platform artifact CI published for the branch, not the repository (ADR
# 0008). start.sh refuses to start on a missing or stale one, with no override.

URL=oci://ghcr.io/quantumdancer/k8s-hardening-test-manifests

# A refusal that names the dispatch command for the branch and touched nothing: no apply, and the
# provisioner cache survives. Reads $stderr, so the test runs with --separate-stderr.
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
  # Anonymous: the workstation's registry credentials are hidden from the read.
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
