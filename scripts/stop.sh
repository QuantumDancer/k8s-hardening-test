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
# failed destroy, its list of leftovers is what tells the owner what is still billable. The one
# exception is a destroy the watchdog interrupted (see "Orphan check" below).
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
# needs pruning first, and the orphan check below is the evidence for it. After the removal the
# unit's destroy in the run below finds an empty state and does nothing. Removed by address, as
# `state list` gives them, so that a second stop, which finds no addresses, skips the removal
# (`state rm` fails on nothing to remove). A removal that fails stops the destroy: the cluster would then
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

# ── Flux layers ─────────────────────────────────────────────────────────────────────────────────
# The destroy takes the NodePools down before the NodeClass, and Karpenter then drains the nodes.
# A PodDisruptionBudget that allows no disruption (the Kyverno chart's admission controller: two
# replicas, `minAvailable: 1`) lets the first pod be evicted but blocks the last, and with the
# NodePools gone no replacement can schedule. The NodeClaim then never goes away and the NodeClass
# finalizer waits until the destroy times out (seen live on 2026-12-08: 10 minutes, then failure).
# So Flux removes the platform layers first, and with them whatever they ship, budgets included.
#
# Flux has no root-app cascade like Argo CD's: deleting the FluxInstance uninstalls Flux and orphans
# everything it applied, and `dependsOn` orders applies, not deletions (ADR 0007). The cascade is
# built from the layer Kustomizations: each is deleted with `deletionPolicy: WaitForTermination`
# (clusters/sandbox/), so the deletion returns once what the layer applied is gone, or after its
# `spec.timeout`. They are deleted in the reverse of their `dependsOn`, read from the cluster, so
# that a new layer needs no change here: a layer goes only after every layer that depends on it.
#
# First the root `flux-system` Kustomization and the FluxInstance are suspended, or one of them
# would apply a deleted layer again from the artifact: the root Kustomization applies the layers
# and the operator re-creates the root. `access` (RBAC only: no pods, no budget, and people keep
# their rights during teardown), `flux` and the root are not deleted; nothing is deleted after
# Kyverno's fail-closed webhooks are gone: the chart's pre-delete hook and the controllers are
# meant to remove them, and the step after the layers deletes them by name in case neither did.
#
# Only while the cluster is up and the `k8sht` context exists, so that a second stop, which finds
# neither, still succeeds. Whether the cluster is up is read by session_cluster_state, as
# session-status.sh does; an `unknown` answer (the list call failed) is taken as up. A step that
# fails or times out is a warning, not a failure: the cluster is about to be deleted, so the
# destroy goes on, as it did before the layers were removed, and the orphan check below shows what
# the teardown left behind.
#
# The layer deletions run outside the watchdog (scripts/session-watch.sh), on purpose: each is
# bounded by `kubectl delete --timeout`, and the watcher's stop-mode finding (a NodeClaim being
# deleted beside a budget that allows no disruption) cannot occur before the NodePools go.
flux_kept_layers='["access","flux","flux-system"]'
# Each layer's deletion may take its `spec.timeout` (default: the interval); the client waits this
# much longer, so that the controller gives up before kubectl does.
flux_delete_margin_seconds=60
# The context list is fed to grep through process substitution, not a pipe: under `pipefail`,
# `grep -q` exiting at the first match could SIGPIPE kubectl, and the failed pipeline would skip
# the Flux teardown silently (shellcheck SC2337).
if ((status == 0)) && [[ $(session_cluster_state) != not-running ]] && grep -qxF "$session_cluster" < <(kubectl config get-contexts -o name 2>/dev/null); then
  kubectl_flux=(kubectl --context "$session_cluster" -n flux-system)
  # Suspended through the operator's `reconcile` annotation (Flux Operator docs, FluxInstance
  # "Reconciliation configuration") and the Kustomization's `spec.suspend`.
  if ! "${kubectl_flux[@]}" annotate fluxinstance flux fluxcd.controlplane.io/reconcile=disabled --overwrite ||
    ! "${kubectl_flux[@]}" patch kustomization flux-system --type=merge -p '{"spec":{"suspend":true}}'; then
    echo "stop.sh: warning: could not suspend Flux's sync, so its layers were not removed first; going on to the destroy." >&2
  elif ! layers=$("${kubectl_flux[@]}" get kustomizations -o json); then
    echo "stop.sh: warning: could not list Flux's layers, so they were not removed first; going on to the destroy." >&2
  else
    # One `<seconds> <layer>` line per layer to delete, dependents first. A dependency cycle (Flux
    # refuses one, but a stale list should not loop here) ends the order with what is left.
    layer_order=$(jq -r --argjson kept "$flux_kept_layers" --argjson margin "$flux_delete_margin_seconds" '
      def seconds: [match("([0-9]+)([hms])"; "g").captures | {n: (.[0].string | tonumber), u: .[1].string}]
        | map(.n * ({h: 3600, m: 60, s: 1}[.u])) | add;
      def waves($rest):
        if ($rest | length) == 0 then []
        else ($rest | map(select(. as $l | all($rest[]; (.deps | index($l.name)) | not)))) as $wave
          | (if ($wave | length) == 0 then $rest else $wave end) as $take
          | $take + waves($rest - $take)
        end;
      [.items[] | select(.metadata.name as $n | $kept | index($n) | not)
        | {name: .metadata.name, deps: [.spec.dependsOn[]?.name],
           timeout: ((.spec.timeout // .spec.interval // "5m") | seconds)}]
      | sort_by(.name) | waves(.)[] | "\(.timeout + $margin) \(.name)"' <<<"$layers") || layer_order=
    while read -r seconds layer; do
      [[ -n "$layer" ]] || continue
      if ! "${kubectl_flux[@]}" delete kustomization "$layer" --wait --timeout="${seconds}s"; then
        echo "stop.sh: warning: Flux layer $layer was not removed within ${seconds}s; going on." >&2
      fi
    done <<<"$layer_order"
  fi

  # Kyverno's webhook configurations. The `kyverno` layer is pruned with its Namespace, in the
  # same Kustomization as the HelmRelease, so nothing orders the two: the chart's pre-delete hook
  # (`webhooksCleanup`, on by default, pinned in platform/kyverno/helmrelease.yaml: a Job that
  # runs `delete-webhooks`, chart 3.10.0 templates/hooks) may have to start a Job in a Namespace
  # that is already Terminating, which the NamespaceLifecycle admission plugin refuses (Kubernetes
  # docs, "Admission Controllers"). The webhook configurations are cluster-scoped, so the Namespace's deletion does not
  # remove them, and the controllers that delete them on termination (Kyverno docs,
  # "Uninstalling Kyverno", "Clean up Webhooks": "by default will try to clean up all its webhooks
  # when terminated for helm based installations") may have lost their RBAC by then. Whether the
  # hook, the controllers or neither won the race has not been observed live. A fail-closed
  # webhook with no backend would reject the destroy's NodePool and NodeClass deletions, so they
  # are deleted here by name: the configurations are the `kyverno-*-webhook-cfg` ones of the
  # docs' manual-cleanup list. Deleting one that is already gone is no error.
  mapfile -t kyverno_webhooks < <("${kubectl_flux[@]}" get validatingwebhookconfigurations,mutatingwebhookconfigurations -o name 2>/dev/null |
    grep -E '/kyverno-.*-webhook-cfg$' || true)
  if ((${#kyverno_webhooks[@]} > 0)); then
    "${kubectl_flux[@]}" delete --ignore-not-found "${kyverno_webhooks[@]}" ||
      echo "stop.sh: warning: could not delete Kyverno's webhook configurations; a fail-closed one with no backend may block the destroy." >&2
  fi
fi

destroy_status=0
if ((status == 0)); then
  # Watched (scripts/session-watch.sh): a NodeClaim that cannot drain interrupts the destroy,
  # and the diagnosis is printed again as the last line of the script.
  session_run_watched stop "$script_dir/../infra/sandbox/eu-central-1" terragrunt run --all --non-interactive -- destroy || destroy_status=$?
  status=$destroy_status
fi

# ── Orphan check ────────────────────────────────────────────────────────────────────────────────
# After a watchdog interrupt the destroy was cut short on purpose, so what is left is the half of
# the session that was not yet destroyed: the check would list about thirty resources and look
# again for minutes (seen live on 2026-12-12, #107), and its output would stand between the owner
# and the diagnosis. It is skipped then; the re-run's check, after the cause is fixed, is the one
# that tells whether anything outlived the session. Any other failed destroy still runs it: there
# its list of leftovers is what names what is billable.
orphan_status=0
if [[ -n "${session_watch_fatal:-}" ]]; then
  echo "stop.sh: the watchdog interrupted the destroy; what it left is still billable, so the orphan check was skipped." \
    "Fix the cause below and run scripts/stop.sh again." >&2
else
  if ((destroy_status != 0)); then
    echo "stop.sh: the destroy failed; what it left is still billable. Fix the cause and run scripts/stop.sh again." >&2
  fi
  "$script_dir/orphan-check.sh" || orphan_status=$?
fi

# No provisioner credentials outlive the session, whatever failed.
rm -f "$(provisioner_cache)"

# start.sh's kubeconfig context and user point at a cluster that no longer exists once the destroy
# succeeds, and a stale `kubectl --context k8sht` would only fail slowly against a dead endpoint.
# After a failed destroy the cluster may still be there, so they stay. The cluster entry is left:
# it is named by the cluster ARN, which the next session reuses. A kubeconfig that no longer holds
# them (deleted by hand, say) is not a failed stop, so the commands' status is ignored.
# `delete-context` leaves `current-context` naming the deleted context when it was the active one,
# and tools that read the kubeconfig on every prompt (starship's kubernetes module) then warn about
# it after each command. Unset it rather than pick another context: which cluster the owner wants
# next is not this script's call.
if ((status == 0)); then
  if [[ $(kubectl config current-context 2>/dev/null) == "$session_cluster" ]]; then
    kubectl config unset current-context >/dev/null 2>&1 || true
  fi
  kubectl config delete-context "$session_cluster" >/dev/null 2>&1 || true
  kubectl config delete-user "$session_cluster" >/dev/null 2>&1 || true
fi

if ((status == 0 && orphan_status != 0)); then
  status=$orphan_status
fi
session_watch_report
exit "$status"
