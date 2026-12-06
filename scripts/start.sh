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
# It ends by writing a kubeconfig context for the cluster that authenticates as the provisioner.
set -euo pipefail

script_dir=$(dirname "${BASH_SOURCE[0]}")
# shellcheck source=scripts/session-lib.sh
source "$script_dir/session-lib.sh"

# The expected duration the guard compares the SSO token with. Measured on 2026-12-06 from empty:
# all three units (network, cluster, node-pools) 718 s, about 12 minutes; network and cluster
# 696 s; the network alone 125 s. The cluster resource is nearly all of it. 20 minutes leaves
# margin for a slow EKS create and for the units later increments add, while a start still passes
# for the first 40 minutes of the token's hour; session-lib.sh explains why that hour is all the
# guard can see.
session_guard start.sh "${K8SHT_START_EXPECTED_MINUTES:-20}"
session_begin start

cd "$script_dir/../infra/sandbox/eu-central-1"
if ! terragrunt run --all --non-interactive -- apply; then
  echo "start.sh failed; nothing was torn down. Re-run scripts/start.sh to converge what is there," \
    "or run scripts/stop.sh to remove it." >&2
  exit 1
fi

# ── Kubeconfig ──────────────────────────────────────────────────────────────────────────────────
# The cluster name is `session_cluster` (session-lib.sh), the shell's copy of the `cluster_name`
# local of infra/root.hcl. `--profile` does double duty: the
# CLI reads the cluster through it, and writes it into the context's exec env as AWS_PROFILE
# (aws-cli 2.42.5, awscli/customizations/eks/update_kubeconfig.py, `get_user_entry`), so kubectl
# authenticates as the provisioner whatever profile the shell has selected. The alias replaces the
# default context name, the cluster ARN, which would put the account ID into every prompt.
# --user-alias does the same for the kubeconfig user, which is otherwise also named after the
# cluster ARN and so shared by every context for this cluster: a persona's update-kubeconfig
# replaced it, and `--context k8sht` then authenticated as the persona (seen live on 2026-12-06).
if ! aws eks update-kubeconfig --name "$session_cluster" --alias "$session_cluster" --user-alias "$session_cluster" \
  --profile "$session_provisioner_profile" --region "$session_region"; then
  echo "start.sh: the session is up, but writing the kubeconfig context failed. Re-run scripts/start.sh." >&2
  exit 1
fi
echo "start.sh: the session is up. Use it with: kubectl --context $session_cluster get nodes"
