#!/usr/bin/env bash
# Stops a session: destroys every per-session unit in the cluster Region folder (docs/session.md),
# so nothing billable is left. The account bootstrap under `_global/` is never touched.
#
# One Terragrunt run destroys them all, in the reverse of their `dependency` order, as start.sh
# built them; see start.sh for why the run starts in the Region folder and runs non-interactively.
# With nothing to destroy, each unit's destroy is a no-op and the run succeeds, so running stop.sh
# twice is harmless.
#
# TODO: run the orphan check after the destroy, whatever the destroy's outcome (its own ticket).
set -euo pipefail

script_dir=$(dirname "${BASH_SOURCE[0]}")
# shellcheck source=scripts/session-lib.sh
source "$script_dir/session-lib.sh"

# The expected duration the guard compares the SSO token with.
# Measured so far: network and cluster, about 5 minutes (cluster 3.5, network 1), and seconds with
# nothing to destroy.
# TODO: replace the default with the time measured at increment 2's closing gate, with the cluster.
session_guard stop.sh "${K8SHT_STOP_EXPECTED_MINUTES:-30}"
session_begin stop

status=0
(cd "$script_dir/../infra/sandbox/eu-central-1" && terragrunt run --all --non-interactive -- destroy) || status=$?

# No provisioner credentials outlive the session, whether the destroy worked or not.
rm -f "$(provisioner_cache)"

if ((status != 0)); then
  echo "stop.sh: the destroy failed; what it left is still billable. Fix the cause and run scripts/stop.sh again." >&2
fi
exit "$status"
