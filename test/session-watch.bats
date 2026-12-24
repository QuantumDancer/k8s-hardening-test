#!/usr/bin/env bats
# Recorded: the NodeClaim and PodDisruptionBudget answers of the failing stop of 2026-12-12
# (test/fixtures/kubectl/), which the stop-mode tests below replay.
#
# Stub, not recorded: the other kubectl answers (Flux sources, pods) are hand-written to the fields
# the watcher reads (status conditions, container states), as are the Terragrunt log lines, in the
# OpenTofu format documented in session-watch.sh. The live session's `Still destroying... [2m50s
# elapsed]`, `Creation complete after 1m18s` and `Still creating... [1m10s elapsed]` lines matched
# that format (#107), but only the start and stop logs of the session hold them, gitignored; the
# format tests below use lines of exactly that shape.

bats_require_minimum_version 1.5.0

WATCH="$BATS_TEST_DIRNAME/../scripts/session-watch.sh"
FIXTURES="$BATS_TEST_DIRNAME/fixtures"

setup() {
  export HOME="$BATS_TEST_TMPDIR/home"
  export XDG_RUNTIME_DIR="$BATS_TEST_TMPDIR/runtime"
  mkdir -p "$HOME" "$XDG_RUNTIME_DIR" "$BATS_TEST_TMPDIR/bin"
  export KDIR="$BATS_TEST_TMPDIR/kube"
  mkdir -p "$KDIR"
  STATE="$BATS_TEST_TMPDIR/state"
  mkdir -p "$STATE"
  LOG="$BATS_TEST_TMPDIR/terragrunt.log"
  : >"$LOG"
  unset K8SHT_WATCH_INTERVAL

  cat >"$BATS_TEST_TMPDIR/bin/kubectl" <<'STUB'
#!/usr/bin/env bash
while [[ "$1" != get && $# -gt 0 ]]; do shift; done
[[ -r "$KDIR/$2.json" ]] || exit 1
cat "$KDIR/$2.json"
STUB
  cat >"$BATS_TEST_TMPDIR/bin/aws" <<'STUB'
#!/usr/bin/env bash
exit 0
STUB
  chmod +x "$BATS_TEST_TMPDIR/bin/kubectl" "$BATS_TEST_TMPDIR/bin/aws"
  export PATH="$BATS_TEST_TMPDIR/bin:$PATH"
  T0=1000000
}

tick() {
  K8SHT_WATCH_NOW=$((T0 + $1)) run "$WATCH" once "${2:-start}" "$STATE" "$LOG"
}

flux() {
  jq -n --arg s "$1" --arg r "$2" --arg m "$3" '{items: [
    {kind: "OCIRepository", metadata: {namespace: "flux-system", name: "flux-system"},
     status: {conditions: [{type: "Ready", status: $s, reason: $r, message: $m}]}}]}' >"$KDIR/ocirepositories,fluxinstances.json"
}

pods() { # pods <name> <phase> [waiting reason]
  jq -n --arg n "$1" --arg p "$2" --arg w "${3:-}" '{items: [
    {metadata: {namespace: "kyverno", name: $n}, status: ({phase: $p} +
      (if $w == "" then {} else {containerStatuses: [{state: {waiting: {reason: $w}}}]} end))}]}' >"$KDIR/pods.json"
}

nodeclaim() { # nodeclaim <name> [deleting]
  jq -n --arg n "$1" --arg d "${2:-}" '{items: [
    {metadata: ({name: $n} + (if $d == "" then {} else {deletionTimestamp: "2026-12-08T10:00:00Z"} end))}]}' >"$KDIR/nodeclaims.json"
}

budget() { # budget <namespace/name> <disruptionsAllowed>
  jq -n --arg ref "$1" --argjson n "$2" '{items: [
    {metadata: {namespace: ($ref | split("/")[0]), name: ($ref | split("/")[1])}, status: {disruptionsAllowed: $n}}]}' >"$KDIR/pdb.json"
}

@test "a Flux source not Ready with a failure reason for over 2 minutes is fatal, and names it" {
  flux False ArtifactFailed "failed to pull artifact"
  tick 0
  tick 121
  ((status != 0))
  [[ "$output" == "watch: FATAL "*"OCIRepository flux-system/flux-system"*"ArtifactFailed"*"failed to pull artifact"* ]]
  [[ "$(wc -l <<<"$output")" -eq 1 ]]
}

@test "a failure is announced when it first appears, not fatal yet, and only once" {
  flux False ArtifactFailed "failed to pull artifact"
  tick 0
  ((status == 0))
  [[ "$output" == "watch: OCIRepository flux-system/flux-system is not Ready"*"ArtifactFailed"*"fatal if it lasts 120s)" ]]
  [[ "$output" != *FATAL* ]]
  tick 30
  [[ -z "$output" ]]
}

@test "a Flux source still progressing is not a failure, however long it takes" {
  flux Unknown Progressing "reconciliation in progress"
  tick 0
  tick 600
  [[ -z "$output" && $status -eq 0 ]]
}

@test "a failure inside its grace window is not fatal, and an unchanged state stays silent" {
  flux False ArtifactFailed "failed to pull artifact"
  tick 0
  tick 60
  [[ -z "$output" && $status -eq 0 ]]
  tick 119
  [[ -z "$output" && $status -eq 0 ]]
}

@test "a failure that clears within its grace window restarts the window" {
  flux False ArtifactFailed "failed to pull artifact"
  tick 0
  flux True Succeeded "stored artifact"
  tick 100
  flux False ArtifactFailed "failed to pull artifact"
  tick 150
  tick 250
  [[ -z "$output" && $status -eq 0 ]]
}

@test "a FluxInstance that fails for over 2 minutes is fatal" {
  jq -n '{items: [{kind: "FluxInstance", metadata: {namespace: "flux-system", name: "flux"},
    status: {conditions: [{type: "Ready", status: "False", reason: "ReconciliationFailed", message: "verification failed"}]}}]}' \
    >"$KDIR/ocirepositories,fluxinstances.json"
  tick 0
  tick 130
  [[ "$output" == "watch: FATAL "*"FluxInstance flux-system/flux"*"verification failed"* ]]
}

@test "a cluster that cannot be read yet is not a failure" {
  tick 0
  tick 600
  [[ -z "$output" && $status -eq 0 ]]
}

@test "a pod Pending for over 3 minutes is fatal, and names it" {
  pods kyverno-admission-0 Pending
  tick 0
  tick 170
  [[ -z "$output" ]]
  tick 181
  [[ "$output" == "watch: FATAL "*"kyverno/kyverno-admission-0"*"Pending"* ]]
}

@test "a pod in ImagePullBackOff or CrashLoopBackOff for over 3 minutes is fatal" {
  pods api-0 Running ImagePullBackOff
  tick 0
  tick 181
  [[ "$output" == "watch: FATAL "*"kyverno/api-0"*"ImagePullBackOff"* ]]
  rm -f "${STATE:?}"/*
  pods api-0 Running CrashLoopBackOff
  tick 0
  tick 181
  [[ "$output" == "watch: FATAL "*"kyverno/api-0"*"CrashLoopBackOff"* ]]
}

@test "a Running pod is not a failure" {
  pods api-0 Running
  tick 0
  tick 1000
  [[ -z "$output" && $status -eq 0 ]]
}

# Regression (82dee89): `run` calls `once` in one process, and `findings` used to carry over from
# one look to the next, so a pod that was Pending at the first look and Running at the second was
# still a finding at the second and turned FATAL once its window had passed. The tests above call
# `once` as separate processes and could not see it. Here the real clock and a 1 second window
# stand in for K8SHT_WATCH_NOW, which is fixed for a whole process.
@test "run: a pod that was Pending at one look and Running at the next is not fatal" {
  cat >"$BATS_TEST_TMPDIR/bin/kubectl" <<'STUB'
#!/usr/bin/env bash
while [[ "$1" != get && $# -gt 0 ]]; do shift; done
[[ "$2" == pods ]] || exit 1
phase=Running
[[ -e "$KDIR/looked" ]] || phase=Pending
touch "$KDIR/looked"
jq -n --arg p "$phase" '{items: [{metadata: {namespace: "kyverno", name: "kyverno-admission-0"}, status: {phase: $p}}]}'
STUB
  sleep 30 &
  parent=$!
  K8SHT_WATCH_INTERVAL=1.2 K8SHT_WATCH_POD_GRACE=1 run timeout 4 "$WATCH" run start "$STATE" "$parent"
  kill "$parent"
  [[ "$output" == *"kyverno/kyverno-admission-0"*"Pending"* ]]
  [[ "$output" != *FATAL* ]]
}

@test "pods and Flux are not judged at stop, where Flux is suspended and pods are drained" {
  pods api-0 Pending
  flux False ArtifactFailed "x"
  tick 0 stop
  tick 1000 stop
  [[ -z "$output" && $status -eq 0 ]]
}

@test "a NodeClaim deleting for over 2 minutes beside a budget allowing no disruption is fatal, naming both" {
  nodeclaim default-x7k2p deleting
  budget kyverno/kyverno-admission-controller 0
  tick 0 stop
  tick 121 stop
  ((status != 0))
  [[ "$output" == "watch: FATAL "*"NodeClaim default-x7k2p"*"PodDisruptionBudget kyverno/kyverno-admission-controller"* ]]
}

# The real failing run of 2026-12-12 (#107): a Deployment on the `product` pool behind a budget
# with `maxUnavailable: 0`, and its NodeClaim deleting once the NodePools went. The two files are
# `kubectl get nodeclaims -o json` and `kubectl get pdb -A -o json` at that moment.
@test "the recorded failing stop is fatal, naming the real NodeClaim and budget" {
  cp "$FIXTURES/kubectl/nodeclaims-deleting.json" "$KDIR/nodeclaims.json"
  cp "$FIXTURES/kubectl/poddisruptionbudgets-blocker.json" "$KDIR/pdb.json"
  tick 0 stop
  tick 121 stop
  ((status != 0))
  [[ "$output" == "watch: FATAL NodeClaim product-bdfp7 is being deleted beside PodDisruptionBudget blocker-test/blocker"* ]]
}

@test "the recorded budget alone, without a deleting NodeClaim, is not a failure" {
  cp "$FIXTURES/kubectl/poddisruptionbudgets-blocker.json" "$KDIR/pdb.json"
  nodeclaim product-bdfp7
  tick 0 stop
  tick 600 stop
  [[ -z "$output" && $status -eq 0 ]]
}

@test "a NodeClaim deleting beside budgets that allow disruption is not a failure" {
  nodeclaim default-x7k2p deleting
  budget kyverno/kyverno-admission-controller 1
  tick 0 stop
  tick 600 stop
  [[ -z "$output" && $status -eq 0 ]]
}

@test "a budget allowing no disruption without a NodeClaim being deleted is not a failure" {
  nodeclaim default-x7k2p
  budget kyverno/kyverno-admission-controller 0
  tick 0 stop
  tick 600 stop
  [[ -z "$output" && $status -eq 0 ]]
}

@test "NodeClaims are not judged at start" {
  nodeclaim default-x7k2p deleting
  budget kyverno/kyverno-admission-controller 0
  tick 0
  tick 600
  [[ -z "$output" && $status -eq 0 ]]
}

@test "a resource still creating past its budget is reported once, and is not fatal" {
  printf '%s\n' '[cluster] aws_eks_cluster.this: Still creating... [14m50s elapsed]' >"$LOG"
  tick 0
  [[ -z "$output" && $status -eq 0 ]]
  printf '%s\n' '[cluster] aws_eks_cluster.this: Still creating... [15m10s elapsed]' >>"$LOG"
  tick 30
  [[ $status -eq 0 && "$output" == "watch: over budget: aws_eks_cluster.this still creating after 15m10s"* ]]
  [[ "$(wc -l <<<"$output")" -eq 1 ]]
  printf '%s\n' '[cluster] aws_eks_cluster.this: Still creating... [15m20s elapsed]' >>"$LOG"
  tick 60
  [[ -z "$output" ]]
}

@test "a resource still destroying past its budget is reported" {
  printf '%s\n' 'aws_eks_cluster.this: Still destroying... [10m0s elapsed]' >"$LOG"
  tick 0 stop
  [[ "$output" == "watch: over budget: aws_eks_cluster.this still destroying after 10m0s"* ]]
}

# The lines as Terragrunt printed them on 2026-12-12 (#107): a time and `STDOUT [unit] tofu:` before
# the OpenTofu message, the `1m10s` form past a minute, and `Destruction complete after 3m19s`.
@test "real log lines: a slow destroy is reported, and a completed one is not" {
  printf '%s\n' \
    '18:31:57.834 STDOUT [node-pools] tofu: kubernetes_manifest.node_class: Still destroying... [5m10s elapsed]' \
    '18:12:29.203 STDOUT [flux] tofu: module.flux_operator_bootstrap.helm_release.this: Still creating... [1m10s elapsed]' \
    '18:44:00.001 STDOUT [cluster] tofu: aws_eks_cluster.session: Still destroying... [3m10s elapsed]' \
    '18:44:10.001 STDOUT [cluster] tofu: aws_eks_cluster.session: Destruction complete after 3m19s' >"$LOG"
  tick 0 stop
  [[ "$output" == "watch: over budget: kubernetes_manifest.node_class still destroying after 5m10s"* ]]
  [[ "$(wc -l <<<"$output")" -eq 1 ]]
}

@test "the helm_release creating budget is the flux module's timeout plus a minute" {
  local timeout_minutes
  timeout_minutes=$(sed -n 's/^  timeout = "\([0-9]*\)m"$/\1/p' "$BATS_TEST_DIRNAME/../infra/modules/flux/main.tf")
  [[ -n "$timeout_minutes" ]]
  # shellcheck source=scripts/session-lib.sh
  source "$BATS_TEST_DIRNAME/../scripts/session-lib.sh"
  [[ "$(session_resource_budget_seconds helm_release creating)" -eq $((timeout_minutes * 60 + 60)) ]]
}

@test "the aws_eks_capability creating budget covers its measured six minutes" {
  # shellcheck source=scripts/session-lib.sh
  source "$BATS_TEST_DIRNAME/../scripts/session-lib.sh"
  [[ "$(session_resource_budget_seconds aws_eks_capability creating)" -ge 480 ]]
}

@test "a resource that finished is not reported" {
  printf '%s\n' 'aws_eks_cluster.this: Still creating... [20m0s elapsed]' \
    'aws_eks_cluster.this: Creation complete after 20m3s [id=k8sht]' >"$LOG"
  tick 0
  [[ -z "$output" ]]
}

# The stub kubectl is slow to answer, so the run ends while the watcher is in a call. It logs after
# its delay, as a stray call would turn up in a later reader's log (#120).
watched_run() { # watched_run <start|stop> [the stub kubectl's delay]
  export DELAY=${2:-sleep 1} STARTED="$BATS_TEST_TMPDIR/started" LOGGED="$BATS_TEST_TMPDIR/logged"
  : >"$LOGGED"
  cat >"$BATS_TEST_TMPDIR/bin/kubectl" <<'STUB'
#!/usr/bin/env bash
echo $$ >"$STARTED"
eval "$DELAY"
echo "$*" >>"$LOGGED"
echo '{"items":[]}'
STUB
  # Not `run`: it waits for every holder of its output pipe, an orphan included, and so hides one.
  bash -c 'source "$1"; session_run_watched "$2" . bash -c "until [[ -e \$STARTED ]]; do sleep 0.05; done"' \
    _ "$BATS_TEST_DIRNAME/../scripts/session-lib.sh" "$1" >"$BATS_TEST_TMPDIR/run.log" 2>&1
}

assert_no_watcher_call_left() {
  local at_return
  at_return=$(cat "$LOGGED")
  run ! kill -0 "$(<"$STARTED")"
  sleep 1.5
  [[ "$(cat "$LOGGED")" == "$at_return" ]] || { printf 'logged after the return:\n%s\n' "$(cat "$LOGGED")" >&2 && return 1; }
}

@test "no kubectl of a start's watcher outlives session_run_watched" {
  watched_run start
  assert_no_watcher_call_left
}

@test "a kubectl that ignores TERM does not hang session_run_watched" {
  watched_run start 'trap "" TERM; for _ in {1..300}; do sleep 0.1; done'
  assert_no_watcher_call_left
  ((SECONDS < 25))
}

@test "no kubectl of a stop's watcher outlives session_run_watched" {
  watched_run stop
  assert_no_watcher_call_left
}
