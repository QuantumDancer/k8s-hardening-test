#!/usr/bin/env bash
# Usage: netpol-node-log.sh deny [--raw|--json] [node]
#        netpol-node-log.sh cpu [node] [seconds]
#
# Reads what Auto Mode's network policy agent logs on a node, for a live phase (ADR 0011): which
# flows `DefaultDeny` dropped, so a missing allow shows up as a `DENY` line instead of a hung
# bootstrap, and what the event logs cost in CPU. Without a node, it takes every node, in turn.
# Needs the NodeClass's `networkPolicyEventLogs: Enabled` and a running session (docs/session.md).
#
# `deny` prints each distinct dropped flow with its count (`--raw`: every DENY line as the agent
# wrote it; `--json`: every DENY flow as one JSON object, which scripts/evidence.sh reads). Read the output against the platform's allows: a DENY of DNS (UDP/TCP 53 to the
# Service CIDR's .10), of the API server (TCP 443 to a private-subnet address), or of a Flux or
# Kyverno pod talking to a pod of its own namespace is a missing allow. A DENY of the probes of
# `mise run evidence` is the segmentation working.
#
# `cpu` samples the agent's processes for the given window (default 60 seconds) and prints their
# CPU in millicores, with the number of log lines written in the window and the log's size, so the
# cost can be set against the flow rate. Run it on a busy node (right after start.sh, while the
# layers reconcile) and on an idle one, and record both with the node's instance size.
#
# How it reads the node: AWS's documented `kubectl debug node --profile=sysadmin` (EKS user
# guide, automode/create-node-class.adoc, "Network policy event logs": the log is
# /var/log/aws-routed-eni/network-policy-agent.log, read from the debug container's /host). The
# debug pod goes into `kube-system` by default, which the Kyverno webhook and PSA leave alone, so no
# policy exception is needed; a hostNetwork pod is not subject to network policy. The pod is
# deleted afterwards. Authentication is the owner's, through the `k8sht` kube context.
#
# `K8SHT_DEBUG_NAMESPACE` moves the pod to another namespace. `mise run evidence` sets it to its
# throwaway `k8sht-evidence-netpol` namespace, so that an evidence run does not write into
# `kube-system`; the namespace must then be platform-labelled, at PSA `privileged`, and covered by
# platform/policies/exceptions/netpol-node-debug.yaml, which admits the pod.
set -euo pipefail

script_dir=$(dirname "${BASH_SOURCE[0]}")
# shellcheck source=scripts/session-lib.sh
source "$script_dir/session-lib.sh"

debug_image=${K8SHT_DEBUG_IMAGE:-public.ecr.aws/amazonlinux/amazonlinux:2023}
debug_namespace=${K8SHT_DEBUG_NAMESPACE:-kube-system}
log_file=/host/var/log/aws-routed-eni/network-policy-agent.log
# The agent's process name is not documented. On an Auto Mode Bottlerocket node its `comm` is
# `aws-network-pol` (the kernel's 15-character cut of the name), seen on the first live run of
# increment 4; the older guesses stay as fallbacks. Override it when `cpu` finds nothing (it then
# lists the busiest processes).
agent_pattern=${K8SHT_NETPOL_AGENT_PATTERN:-aws-network-pol|nodeag|netpol|network-policy|eks-na}

usage() {
  echo "usage: ${0##*/} deny [--raw|--json] [node] | cpu [node] [seconds]" >&2
  exit 2
}

kubectl_session() {
  kubectl --context "$session_cluster" "$@"
}

# Runs a script in a debug container on a node and prints its output. `kubectl debug` names the
# pod itself and prints the name, so the name is read from that message; the pod is waited for and
# read with `logs`, not attached, which works the same without a terminal.
node_run() {
  local node=$1 payload=$2 created pod
  created=$(kubectl_session debug "node/$node" -n "$debug_namespace" --profile=sysadmin --image="$debug_image" -- bash -c "$payload")
  pod=$(grep -oE 'node-debugger-[a-z0-9.-]+' <<<"$created" | head -n 1)
  if [[ -z "$pod" ]]; then
    echo "netpol-node-log.sh: kubectl debug did not name its pod: $created" >&2
    return 1
  fi
  # shellcheck disable=SC2064 # $pod is meant to be expanded now
  trap "kubectl --context '$session_cluster' -n '$debug_namespace' delete pod '$pod' --ignore-not-found --wait=false >/dev/null" RETURN
  kubectl_session -n "$debug_namespace" wait "pod/$pod" --for=jsonpath='{.status.phase}'=Succeeded --timeout=300s >/dev/null
  kubectl_session -n "$debug_namespace" logs "$pod"
}

nodes_of() {
  if [[ -n "${1:-}" ]]; then
    echo "$1"
  else
    kubectl_session get nodes -o name | sed 's|^node/||'
  fi
}

# ── deny ───────────────────────────────────────────────────────────────────────────────────────
# The agent writes a flow as JSON whose only flow field is the `msg` text (recorded in
# test/fixtures/netpol/network-policy-agent.log):
#   Flow Info: Src IP: 10.0.127.208 Src Port: 47564 Dest IP: 172.20.0.1 Dest Port: 443 Proto TCP Verdict DENY Direction egress, Tier DEFAULT
# so there is no `Verdict` field to select on. This filter reads it back out of `msg` into an
# object, with ports as numbers; a line that is not JSON, or not a DENY flow (the agent also logs
# its DNS proxy health checks), yields nothing. `Direction` and `Tier` are optional in the
# pattern, in case an older agent omits them.
flow_filter='fromjson? | select(.msg | type == "string") | .msg
  | capture("^Flow Info: Src IP: (?<s>\\S+) Src Port: (?<sp>[0-9]+) Dest IP: (?<d>\\S+) Dest Port: (?<dp>[0-9]+) Proto (?<p>\\S+) Verdict (?<v>\\S+)(?: Direction (?<dir>[^, ]+),? Tier (?<tier>\\S+))?")?
  | select(.v == "DENY")
  | {"Src IP": .s, "Src Port": (.sp | tonumber), "Dest IP": .d, "Dest Port": (.dp | tonumber),
     "Proto": .p, "Verdict": .v, "Direction": .dir, "Tier": .tier}'

deny() {
  local mode=summary node
  if [[ "${1:-}" == --raw ]]; then
    mode=raw
    shift
  elif [[ "${1:-}" == --json ]]; then
    mode=json
    shift
  fi
  for node in $(nodes_of "${1:-}"); do
    echo "== $node"
    local lines
    # shellcheck disable=SC2016 # expanded on the node
    lines=$(node_run "$node" 'grep Verdict "'"$log_file"'" || true')
    case $mode in
      raw) grep -E 'Verdict DENY' <<<"$lines" || true ;;
      json) jq -Rc "$flow_filter" <<<"$lines" ;;
      *)
        # One line per distinct flow: the source port is ephemeral, so it is left out.
        jq -Rc "$flow_filter | del(.\"Src Port\")" <<<"$lines" | sort | uniq -c | sort -rn || true
        ;;
    esac
  done
}

# ── cpu ────────────────────────────────────────────────────────────────────────────────────────
# Runs on the node. CPU is the agent processes' utime+stime (fields 14 and 15 of /proc/<pid>/stat,
# after the parenthesised name, which may hold spaces) over the window, in millicores of one core.
# shellcheck disable=SC2016 # everything below is expanded on the node
cpu_payload='
ticks_per_second=$(getconf CLK_TCK)
sample() {
  local total=0 pid rest
  for dir in /proc/[0-9]*; do
    pid=${dir#/proc/}
    [[ -r $dir/comm ]] || continue
    read -r comm <"$dir/comm" 2>/dev/null || continue
    [[ $comm =~ $pattern ]] || continue
    rest=$(sed "s/^.*) //" "$dir/stat" 2>/dev/null) || continue
    set -- $rest
    total=$((total + ${12} + ${13}))
    echo "process $pid $comm" >&2
  done
  echo "$total"
}
lines_before=$(wc -l <"$log")
ticks_before=$(sample 2>/dev/null)
sleep "$window"
lines_after=$(wc -l <"$log")
ticks_after=$(sample 2>/tmp/processes)
sort -u /tmp/processes
if [[ ! -s /tmp/processes ]]; then
  echo "no process matched $pattern; the busiest by CPU time:"
  for dir in /proc/[0-9]*; do
    read -r comm <"$dir/comm" 2>/dev/null || continue
    rest=$(sed "s/^.*) //" "$dir/stat" 2>/dev/null) || continue
    set -- $rest
    echo "$((${12} + ${13})) $comm"
  done | sort -rn | head -n 8
fi
echo "window_seconds=$window"
echo "agent_cpu_millicores=$(( (ticks_after - ticks_before) * 1000 / (ticks_per_second * window) ))"
echo "flows_logged=$((lines_after - lines_before))"
echo "log_bytes=$(stat -c %s "$log")"
echo "node_vcpus=$(nproc)"
'

cpu() {
  local node window=${2:-60}
  for node in $(nodes_of "${1:-}"); do
    echo "== $node"
    # The values go in as the payload's first line; none of them holds a quote.
    node_run "$node" "window=$window; pattern='$agent_pattern'; log=$log_file"$'\n'"$cpu_payload" || true
  done
}

case "${1:-}" in
  deny)
    shift
    deny "$@"
    ;;
  cpu)
    shift
    cpu "$@"
    ;;
  *) usage ;;
esac
