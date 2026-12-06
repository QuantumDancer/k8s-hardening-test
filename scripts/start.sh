#!/usr/bin/env bash
# Starts a session: builds every per-session unit in the cluster Region folder (docs/session.md).
#
# One Terragrunt run applies them all; their `dependency` blocks order the run, so this script
# never lists units. Starting at infra/sandbox/eu-central-1 confines the run to that folder: the
# account bootstrap under `_global/` is never touched, and a dependency outside the folder stays
# out of the run (Terragrunt 1.2.3 excludes external dependencies by default). --non-interactive
# answers every prompt yes, and `run --all` adds -auto-approve to apply itself (Terragrunt v1.2.3,
# docs/src/data/commands/run.mdx).
#
# A re-run converges whatever is already there, so a failed start is fixed by running it again.
# It never tears down by itself: a half-built session stays for inspection until stop.sh.
#
# TODO: write the kubeconfig context for the cluster, through the provisioner profile, once the
# cluster unit exists.
set -euo pipefail

script_dir=$(dirname "${BASH_SOURCE[0]}")
# shellcheck source=scripts/session-lib.sh
source "$script_dir/session-lib.sh"

# The expected duration the guard compares the SSO token with.
# Measured so far: the network unit alone, about 2 minutes from empty and seconds on a re-run.
# TODO: replace the default with the time measured at increment 2's closing gate, with the cluster.
session_guard start.sh "${K8SHT_START_EXPECTED_MINUTES:-45}"
session_begin start

cd "$script_dir/../infra/sandbox/eu-central-1"
if ! terragrunt run --all --non-interactive -- apply; then
  echo "start.sh failed; nothing was torn down. Re-run scripts/start.sh to converge what is there," \
    "or run scripts/stop.sh to remove it." >&2
  exit 1
fi
