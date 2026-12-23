#!/usr/bin/env bash
# Starting at infra/sandbox/eu-central-1 confines the run to that folder: the account bootstrap
# under `_global/` is never touched, and a dependency outside the folder stays out of the run
# (Terragrunt 1.2.3 excludes external dependencies by default). --non-interactive answers every
# prompt yes, and `run --all` adds -auto-approve to apply itself (Terragrunt v1.2.3,
# docs/src/data/commands/run.mdx).
set -euo pipefail

script_dir=$(dirname "${BASH_SOURCE[0]}")
# shellcheck source=scripts/session-lib.sh
source "$script_dir/session-lib.sh"

session_guard start.sh "${K8SHT_START_EXPECTED_MINUTES:-$session_start_expected_minutes}"
session_cloudflare_guard start.sh
session_workstation_ip_guard start.sh
session_artifact_guard start.sh "$session_platform_artifact_name" "$session_platform_artifact_url" \
  "${session_platform_artifact_paths[@]}"
for team in "${session_teams[@]}"; do
  session_team_artifact "$team"
  session_artifact_guard start.sh "${session_team_artifact_args[@]}"
done
session_image_guard start.sh
session_begin start

cd "$script_dir/../infra/sandbox/eu-central-1"
if ! session_run_watched start . terragrunt run --all --non-interactive -- apply; then
  echo "start.sh failed; nothing was torn down. Re-run scripts/start.sh to converge what is there," \
    "or run scripts/stop.sh to remove it." >&2
  session_watch_report
  exit 1
fi

# `--profile` does double duty: the CLI reads the cluster through it, and writes it into the
# context's exec env as AWS_PROFILE (aws-cli 2.42.5, awscli/customizations/eks/update_kubeconfig.py,
# `get_user_entry`), so kubectl authenticates as the provisioner whatever profile the shell has
# selected. The alias replaces the default context name, the cluster ARN, which would put the
# account ID into every prompt. --user-alias does the same for the kubeconfig user, which is
# otherwise also named after the cluster ARN and so shared by every context for this cluster: a
# persona's update-kubeconfig replaced it, and `--context k8sht` then authenticated as the persona
# (seen live on 2026-12-06).
if ! aws eks update-kubeconfig --name "$session_cluster" --alias "$session_cluster" --user-alias "$session_cluster" \
  --profile "$session_provisioner_profile" --region "$session_region"; then
  echo "start.sh: the session is up, but writing the kubeconfig context failed. Re-run scripts/start.sh." >&2
  exit 1
fi

# Only `access` is waited for (ADR 0007); the other layers are only reported, since a broken policy
# must not stop a session from starting. `--for=create` first, because `kubectl wait` fails at
# once on an object that does not exist yet, and Flux creates the layers a moment after the
# FluxInstance is Ready. Both waits print the same "condition met" line, so the first one's stdout
# is dropped; its errors still reach stderr.
flux_wait=${K8SHT_FLUX_WAIT:-5m}
kubectl_flux=(kubectl --context "$session_cluster" -n flux-system)
if ! "${kubectl_flux[@]}" wait "kustomization/$session_flux_wait_layer" --for=create --timeout="$flux_wait" >/dev/null ||
  ! "${kubectl_flux[@]}" wait "kustomization/$session_flux_wait_layer" --for=condition=Ready --timeout="$flux_wait"; then
  echo "start.sh: the session is up, but the Flux layer $session_flux_wait_layer is not Ready after $flux_wait." \
    "Look at it with: kubectl --context $session_cluster -n flux-system describe kustomization $session_flux_wait_layer." \
    "Re-run scripts/start.sh to converge, or run scripts/stop.sh to remove the session." >&2
  exit 1
fi

if layers=$("${kubectl_flux[@]}" get kustomizations -o json 2>/dev/null); then
  for layer in "${session_flux_layers[@]}"; do
    jq -r --arg layer "$layer" '
      (.items // [] | map(select(.metadata.name == $layer)) | first) as $ks
      | if $ks == null then "not found"
        else ($ks.status.conditions // [] | map(select(.type == "Ready")) | first) as $ready
          | if $ready.status == "True" then "Ready"
            else "not Ready (\($ready.message // "no Ready condition yet"))" end
        end | "Flux layer \($layer): \(.)"' <<<"$layers" || echo "Flux layer $layer: unknown"
  done
else
  echo "start.sh: could not read the Flux layers' state."
fi

echo "start.sh: the session is up. Use it with: kubectl --context $session_cluster get nodes"
