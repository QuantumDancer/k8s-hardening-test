#!/usr/bin/env bash
# Stops a session: destroys every per-session unit in the cluster Region folder (docs/session.md),
# so nothing billable is left. The account bootstrap under `_global/` is never touched.
#
# One Terragrunt run destroys them all, in the reverse of their `dependency` order, as start.sh
# built them; see start.sh for why the run starts in the Region folder and runs non-interactively.
# With nothing to destroy, each unit's destroy is a no-op and the run succeeds, so running stop.sh
# twice is harmless.
#
# The orphan check (scripts/orphan-check.sh) runs after the destroy whatever its outcome: after a
# failed destroy, its list of leftovers is what tells the owner what is still billable.
set -euo pipefail

script_dir=$(dirname "${BASH_SOURCE[0]}")
# shellcheck source=scripts/session-lib.sh
source "$script_dir/session-lib.sh"

# The expected duration and its measurements are in session-lib.sh, shared with session-status.sh.
session_guard stop.sh "${K8SHT_STOP_EXPECTED_MINUTES:-$session_stop_expected_minutes}"
session_begin stop

status=0

# ── Flux ────────────────────────────────────────────────────────────────────────────────────────
# The `flux` unit is dropped from state, not destroyed (ADR 0007): destroying it would uninstall
# Flux from a cluster that is about to be deleted, and Flux's finalizers can hang that. Nothing in
# the cluster creates AWS resources (no load balancers, Pod Identity is OpenTofu's), so nothing
# needs pruning first, and the orphan check below is the evidence for it. After the removal the unit's destroy
# in the run below finds an empty state and does nothing. Removed by address, as `state list`
# gives them, so that a second stop, which finds no addresses, skips the removal (`state rm`
# fails on nothing to remove). A removal that fails stops the destroy: the cluster would then
# stay, and the destroy would take the unit down the way this avoids.
flux_unit="$script_dir/../infra/sandbox/eu-central-1/flux"
if ! flux_state=$(cd "$flux_unit" && terragrunt state list); then
  echo "stop.sh: could not list the flux unit's state, so it was not removed; the destroy was skipped." \
    "Fix the cause and run scripts/stop.sh again." >&2
  status=1
else
  # An array, quoted below: an address can carry brackets and quotes (`kubernetes_manifest.x["a"]`),
  # which an unquoted expansion would glob or split.
  mapfile -t flux_addresses <<<"$flux_state"
fi
if ((status == 0 && ${#flux_addresses[@]} > 0)) && [[ -n "${flux_addresses[0]}" ]]; then
  if ! (cd "$flux_unit" && terragrunt state rm "${flux_addresses[@]}"); then
    echo "stop.sh: could not remove the flux unit from state; the destroy was skipped." \
      "Fix the cause and run scripts/stop.sh again." >&2
    status=1
  fi
fi

# ── PodDisruptionBudgets ────────────────────────────────────────────────────────────────────────
# The destroy takes the NodePools down before the NodeClass, and Karpenter then drains the nodes.
# A PodDisruptionBudget that allows no disruption (the Kyverno chart's admission controller: one
# replica, `minAvailable: 1`) blocks evicting its last pod, and with the NodePools gone no
# replacement can schedule. The NodeClaim then never goes away and the NodeClass finalizer waits
# until the destroy times out (seen live on 2026-12-08: 10 minutes, then failure). The NodePools set
# no `terminationGracePeriod`, so nothing caps the drain. The cluster is about to be deleted, so the
# budgets protect nothing: delete every one outside `kube-system` (EKS's own) first.
# TODO(retro, increment 3): this is a stopgap. The owner wants Flux to clean up after itself at
# teardown, so the platform layers go before the nodes do; decide how in the increment's retro.
#
# Only while the cluster is up and the `k8sht` context exists, so that a second stop, which finds
# neither, still succeeds. Whether the cluster is up is read as session-status.sh does, through the
# owner's profile; a list call that fails is taken as up, so that a deletion is tried and a failure
# stops the destroy rather than letting it hang. When the cluster is up but the deletion fails, the
# destroy is skipped, as after a failed state removal: it would hang the same way.
cluster_up=1
if ((status == 0)) && clusters=$(aws eks list-clusters --profile k8sht-sandbox --region "$session_region" --output json 2>/dev/null) &&
  ! jq -e --arg name "$session_cluster" '.clusters | index($name)' <<<"$clusters" >/dev/null; then
  cluster_up=0
fi
if ((status == 0 && cluster_up)) && kubectl config get-contexts -o name 2>/dev/null | grep -qxF "$session_cluster"; then
  # No `--all`: kubectl refuses it next to a selector ("setting 'all' parameter but found a non
  # empty selector", seen in a server dry-run on 2026-12-08); the field selector alone selects.
  if ! kubectl --context "$session_cluster" delete poddisruptionbudgets --all-namespaces \
    --field-selector=metadata.namespace!=kube-system; then
    echo "stop.sh: could not delete the PodDisruptionBudgets, which would block the nodes' drain; the destroy was skipped." \
      "Fix the cause and run scripts/stop.sh again." >&2
    status=1
  fi
fi

destroy_status=0
if ((status == 0)); then
  (cd "$script_dir/../infra/sandbox/eu-central-1" && terragrunt run --all --non-interactive -- destroy) || destroy_status=$?
  status=$destroy_status
fi
if ((destroy_status != 0)); then
  echo "stop.sh: the destroy failed; what it left is still billable. Fix the cause and run scripts/stop.sh again." >&2
fi

orphan_status=0
"$script_dir/orphan-check.sh" || orphan_status=$?

# No provisioner credentials outlive the session, whatever failed.
rm -f "$(provisioner_cache)"

# start.sh's kubeconfig context and user point at a cluster that no longer exists once the destroy
# succeeds, and a stale `kubectl --context k8sht` would only fail slowly against a dead endpoint.
# After a failed destroy the cluster may still be there, so they stay. The cluster entry is left:
# it is named by the cluster ARN, which the next session reuses. A kubeconfig that no longer holds
# them (deleted by hand, say) is not a failed stop, so the commands' status is ignored.
if ((status == 0)); then
  kubectl config delete-context "$session_cluster" >/dev/null 2>&1 || true
  kubectl config delete-user "$session_cluster" >/dev/null 2>&1 || true
fi

if ((status == 0 && orphan_status != 0)); then
  status=$orphan_status
fi
exit "$status"
