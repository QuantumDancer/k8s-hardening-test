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

# The expected duration the guard compares the SSO token with. Measured on 2026-12-06: all three
# units with two pool nodes running 770 s, about 13 minutes, the orphan check included; a second
# run 294 s for the destroy (node-pools 24 s, cluster 189 s, network 81 s) plus 49 s for a clean
# orphan check; network and cluster 292 s; the network alone 69 s; seconds with nothing to destroy.
# 20 minutes leaves margin for more nodes and later increments' units; session-lib.sh explains
# why the token's hour is all the guard can see.
session_guard stop.sh "${K8SHT_STOP_EXPECTED_MINUTES:-20}"
session_begin stop

status=0
(cd "$script_dir/../infra/sandbox/eu-central-1" && terragrunt run --all --non-interactive -- destroy) || status=$?
if ((status != 0)); then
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
