#!/usr/bin/env bash
# The watchdog start.sh and stop.sh run beside Terragrunt (#102): it reads the cluster every 30
# seconds, prints a `watch:` line when it finds something wrong, and on a known failure interrupts
# the run, so a hang ends in minutes with a diagnosis instead of at a tool's default timeout.
#
# Increment 3 lost twenty minutes twice to a script nobody was reading the cluster for: a start
# whose FluxInstance could never be Ready because source-controller could not pull the artifact,
# and a stop whose last node could not drain because a PodDisruptionBudget allowed no disruption.
#
#   session-watch.sh run <start|stop> <state-dir> <script-pid>
#       The loop session_run_watched (session-lib.sh) starts. Reads <state-dir>/terragrunt.log, the
#       run's output; interrupts the process in <state-dir>/terragrunt.pid on a FATAL; ends when
#       <script-pid> does, so it never outlives the script.
#   session-watch.sh once <start|stop> <state-dir> <terragrunt-log>
#       One look at the cluster. Prints nothing when nothing changed; exits 10 (`fatal_exit`)
#       after printing a `watch: FATAL` line, which it also writes to <state-dir>/fatal.
#
# A failure prints a `watch:` line when it first appears, which only says it is being watched, and
# a `watch: FATAL` line once it has held for its grace window: only then does it end the run, so a
# failure that clears (a pod pending while Karpenter adds a node) is never fatal. The first
# sighting of a condition is kept in <state-dir>, one file per finding, and dropped when the
# condition clears. Only the first FATAL of a look is printed: the script ends with one diagnosis.
#
# K8SHT_WATCH_NOW replaces the clock and K8SHT_WATCH_*_GRACE the windows, for the tests.
set -euo pipefail

script_dir=$(dirname "${BASH_SOURCE[0]}")
# shellcheck source=scripts/session-lib.sh
source "$script_dir/session-lib.sh"

# The exit status of `once` after a FATAL, which `run` reads as "interrupt the script".
readonly fatal_exit=10

# The state directory, set once by the dispatch at the bottom and only read by the functions, so
# that `kube` need not be handed it.
state_dir=''

# Grace windows in seconds, from the ticket: a failing Flux object 2 minutes, a pod 3 (Karpenter
# needs about a minute for a node and an image pull more), a NodeClaim blocked by a budget 2.
flux_grace=${K8SHT_WATCH_FLUX_GRACE:-120}
pod_grace=${K8SHT_WATCH_POD_GRACE:-180}
pdb_grace=${K8SHT_WATCH_PDB_GRACE:-120}

now() { echo "${K8SHT_WATCH_NOW:-$(date +%s)}"; }

# Usage: kube <kubectl args>
# Failures are silent and set the marker `run` reads: before the cluster exists, and while its API
# is restarting, nothing can be read, and that is not a finding.
kube() {
  kubectl --context "$session_cluster" "$@" 2>/dev/null || {
    : >"$state_dir/unreadable"
    echo '{"items":[]}'
  }
}

# ── Findings ────────────────────────────────────────────────────────────────────────────────────
# One tab-separated line per finding, `<fatal|report> <grace seconds> <key> <message>`, in
# $findings. A `fatal` one ends the run once it has held for its grace window; a `report` one is
# printed once, at once, and is not fatal.
findings=''
finding() { findings+=$(printf '%s\t%s\t%s\t%s' "$@")$'\n'; }

# A Flux source or the FluxInstance whose Ready condition is False, which is a failure with a
# reason. Unknown is "still working" and never counts: a bootstrap takes minutes. Start only: at
# stop, Flux is suspended and its layers are being deleted on purpose.
watch_flux() {
  local kind namespace name reason message
  while IFS=$'\t' read -r kind namespace name reason message; do
    [[ -n "$name" ]] || continue
    finding fatal "$flux_grace" "flux/$kind/$namespace/$name" \
      "$kind $namespace/$name is not Ready: $reason: $message"
  done < <(kube -n flux-system get ocirepositories,fluxinstances -o json | jq -r '
    .items[]? | . as $o
    | (.status.conditions // [] | map(select(.type == "Ready" and .status == "False")) | first) as $ready
    | select($ready != null)
    | [$o.kind, $o.metadata.namespace, $o.metadata.name, ($ready.reason // "no reason"),
       (($ready.message // "") | gsub("[\t\n]"; " ") | .[0:200])] | join("\t")')
}

# A pod that is Pending, or a container that is in ImagePullBackOff or CrashLoopBackOff. Start only:
# at stop, drained pods are Pending by design.
watch_pods() {
  local namespace name reason
  while IFS=$'\t' read -r namespace name reason; do
    [[ -n "$name" ]] || continue
    finding fatal "$pod_grace" "pod/$namespace/$name/$reason" "pod $namespace/$name is $reason"
  done < <(kube get pods -A -o json | jq -r '
    .items[]? | . as $p
    | ([(if .status.phase == "Pending" then "Pending" else empty end),
        (((.status.containerStatuses // []) + (.status.initContainerStatuses // []))[]?
          | .state.waiting.reason // empty | select(. == "ImagePullBackOff" or . == "CrashLoopBackOff"))]
       | unique[]) as $reason
    | [$p.metadata.namespace, $p.metadata.name, $reason] | join("\t")')
}

# Stop only: a NodeClaim being deleted beside a PodDisruptionBudget that allows no disruption. That
# is the pair that hung the first stop of increment 3: the drain evicts the last pod of a budgeted
# set never. A budget with no healthy pod behind it blocks nothing, so it is left out. The budget
# is not tied to the NodeClaim's pods, only named: the ticket's reading is "beside", and the name
# is what the person needs.
watch_nodeclaims() {
  local claims budgets claim
  claims=$(kube get nodeclaims -o json | jq -r '.items[]? | select(.metadata.deletionTimestamp) | .metadata.name')
  [[ -n "$claims" ]] || return 0
  budgets=$(kube get pdb -A -o json | jq -r '
    .items[]? | select(.status.disruptionsAllowed == 0 and (.status.currentHealthy // 1) > 0)
    | "\(.metadata.namespace)/\(.metadata.name)"' | paste -sd, -)
  [[ -n "$budgets" ]] || return 0
  while IFS= read -r claim; do
    finding fatal "$pdb_grace" "nodeclaim/$claim" \
      "NodeClaim $claim is being deleted beside PodDisruptionBudget ${budgets//,/, } allowing no disruption"
  done <<<"$claims"
}

# Usage: seconds <duration>
# OpenTofu's elapsed time, `1h2m3s`, `15m10s` or `40s`, as seconds. stop.sh has a second parser
# (`def seconds` in its jq) for a Flux `spec.timeout`, which is a Go duration like `10m` or `1h30m`
# with no seconds-only guarantee. They stay apart on purpose: this one runs in bash on a log line
# per look, stop.sh's inside the jq program that already orders the layers, and sharing one
# means shelling out to jq per log line or to bash per layer, for twelve lines of arithmetic.
seconds() {
  local rest=$1 total=0 n
  [[ $rest =~ ^([0-9]+)h(.*)$ ]] && { total=$((total + BASH_REMATCH[1] * 3600)) rest=${BASH_REMATCH[2]}; }
  [[ $rest =~ ^([0-9]+)m(.*)$ ]] && { total=$((total + BASH_REMATCH[1] * 60)) rest=${BASH_REMATCH[2]}; }
  [[ $rest =~ ^([0-9]+)s$ ]] && { n=${BASH_REMATCH[1]} total=$((total + n)); }
  echo "$total"
}

# A resource OpenTofu is still creating or destroying past its budget (session-lib.sh), read from
# the run's log: OpenTofu prints `<address>: Still creating... [10s elapsed]` every 10 seconds
# until `Creation complete`. Format source: OpenTofu's "Machine-readable UI" page (website/docs/
# internals/machine-readable-ui.mdx), whose `apply_progress` message is
# `null_resource.none[4]: Still creating... [30s elapsed]` and whose `apply_complete` message is
# `random_pet.animal: Creation complete after 0s [id=smart-lizard]`, checked with Context7 on
# 2026-12-08. That page shows only the seconds-only elapsed form and the create action: the
# `Still destroying...` / `Still modifying...` / `Destruction complete` / `Modifications complete`
# lines and the `1m30s` form for longer waits are not on that page. A live session's logs
# (2026-12-12, #107) show the first, the `Destruction complete after 3m19s` line and the `1m10s`
# form, each behind Terragrunt's `<time> STDOUT [<unit>] tofu: ` prefix, which the pattern below
# skips; `Still modifying...` and `Modifications complete` are still unseen.
# The address and the unit's prefix are not told apart, as one address
# repeating across units is not a case today. Reported only: a slow resource may still finish.
watch_budgets() {
  local address action elapsed type limit
  [[ -r "$1" ]] || return 0
  while IFS=$'\t' read -r address action elapsed; do
    [[ -n "$address" ]] || continue
    type=${address%%\[*}
    type=${type%.*}
    type=${type##*.}
    limit=$(session_resource_budget_seconds "$type" "$action")
    if (($(seconds "$elapsed") > limit)); then
      finding report 0 "budget/$address/$action" \
        "over budget: $address still $action after $elapsed (budget ${limit}s)"
    fi
  done < <(sed 's/\x1b\[[0-9;]*m//g' "$1" | awk '
    match($0, /[^ ]+: Still (creating|destroying|modifying)\.\.\. \[[0-9hms]+ elapsed\]/) {
      entry = substr($0, RSTART, RLENGTH)
      address = entry; sub(/: Still .*/, "", address)
      action = entry; sub(/^[^ ]+: Still /, "", action); sub(/\.\.\..*/, "", action)
      elapsed = entry; sub(/^.*\[/, "", elapsed); sub(/ elapsed\]$/, "", elapsed)
      open[address] = action "\t" elapsed
    }
    match($0, /[^ ]+: (Creation|Destruction|Modifications) complete after/) {
      entry = substr($0, RSTART, RLENGTH); sub(/: .*/, "", entry); delete open[entry]
    }
    END { for (address in open) print address "\t" open[address] }')
}

# ── One look ────────────────────────────────────────────────────────────────────────────────────
once() {
  local mode=$1 log=$3 now key grace kind message first seen state_file fatal_line=''
  # Each look judges only what it sees itself. `run` calls this function in one process, so
  # without the reset a pod that was Pending once stayed a finding in every later look and turned
  # FATAL after its window although it ran (the first live start of increment 4).
  findings=''
  mkdir -p "$state_dir"
  rm -f "$state_dir/unreadable"
  now=$(now)
  case $mode in
    start)
      watch_flux
      watch_pods
      ;;
    stop) watch_nodeclaims ;;
  esac
  watch_budgets "$log"

  # State files are named by the finding's key; one that is not seen again this look is dropped,
  # so a condition that clears starts its window afresh when it returns.
  local keep
  keep=$'\n'
  while IFS=$'\t' read -r kind grace key message; do
    [[ -n "$key" ]] || continue
    state_file="$state_dir/f-$(printf '%s' "$key" | sha1sum | cut -c1-40)"
    keep+="$state_file"$'\n'
    [[ -e "$state_file" ]] || printf '%s\n' "$now" >"$state_file"
    first=$(head -n1 "$state_file")
    # Printed once, at the first sighting: a `report` finding's message as it is, a `fatal` one's
    # with what is being waited for.
    if [[ -z $(sed -n 2p "$state_file") ]]; then
      if [[ $kind == fatal ]]; then
        echo "watch: $message (fatal if it lasts ${grace}s)"
      else
        echo "watch: $message"
      fi
      echo announced >>"$state_file"
    fi
    if [[ $kind == fatal && -z "$fatal_line" ]] && ((now - first >= grace)); then
      fatal_line="watch: FATAL $message (for $((now - first))s)"
    fi
  done <<<"$findings"
  for seen in "$state_dir"/f-*; do
    [[ -e "$seen" && "$keep" != *$'\n'"$seen"$'\n'* ]] && rm -f "$seen"
  done

  if [[ -n "$fatal_line" ]]; then
    echo "$fatal_line"
    echo "$fatal_line" >"$state_dir/fatal"
    return "$fatal_exit"
  fi
}

# ── The loop ────────────────────────────────────────────────────────────────────────────────────
# kubectl reads through a kubeconfig of its own in the state directory, not the owner's: during a
# start the `k8sht` context does not exist yet (start.sh writes it after the run), and the
# watcher must not write into the owner's file. It is written as soon as the cluster can be
# described, and again after a look that could not read, because one written while the cluster was
# still creating has no endpoint. The mode is not needed for it.
run() {
  local mode=$1 parent=$3 interval=${K8SHT_WATCH_INTERVAL:-30} sleeper='' status
  export KUBECONFIG="$state_dir/kubeconfig"
  trap '[[ -z "$sleeper" ]] || kill "$sleeper" 2>/dev/null; exit 0' TERM INT
  while kill -0 "$parent" 2>/dev/null; do
    if [[ ! -s "$KUBECONFIG" || -e "$state_dir/unreadable" ]]; then
      aws eks update-kubeconfig --name "$session_cluster" --alias "$session_cluster" \
        --profile "$session_provisioner_profile" --region "$session_region" \
        --kubeconfig "$KUBECONFIG" >/dev/null 2>&1 || rm -f "$KUBECONFIG"
    fi
    status=0
    once "$mode" "$state_dir" "$state_dir/terragrunt.log" || status=$?
    if ((status == fatal_exit)); then
      # OpenTofu stopped cleanly on SIGINT during the first incident of #102.
      [[ ! -s "$state_dir/terragrunt.pid" ]] || kill -INT "$(<"$state_dir/terragrunt.pid")" 2>/dev/null || true
      exit 0
    fi
    sleep "$interval" &
    sleeper=$!
    wait "$sleeper" || true
  done
}

case ${1:-} in
  once | run)
    state_dir=$3
    "$@"
    ;;
  *)
    echo "usage: session-watch.sh run <start|stop> <state-dir> <script-pid> | once <start|stop> <state-dir> <log>" >&2
    exit 2
    ;;
esac
