#!/usr/bin/env bats
# What can be proved offline about the safety net of ADR 0011 (`DefaultDeny`): that the pieces
# that must agree do. The policies themselves are proved by the live run (the node's `DENY` log),
# so these tests only keep the wiring honest: a layer that substitutes a variable the `flux` unit
# does not write fails its first reconcile on a cluster, and a Kyverno policy that Flux prunes
# during teardown leaves the fail-closed webhook unreachable.
#
# Controls: CIS-EKSAM-1.1.0 4.3.2, OWASP-K8S-2025 K07

bats_require_minimum_version 1.5.0

setup() {
  cd "$BATS_TEST_DIRNAME/.." || exit
  MODULE=infra/modules/flux/main.tf
}

@test "every flux-runtime-info variable a layer substitutes is written by the flux unit" {
  # The pattern is a grep argument, not a shell expansion.
  # shellcheck disable=SC2016
  names=$(grep -rhoE '\$\{[a-z_]+\}' platform clusters | tr -d '${}' | sort -u)
  [[ -n "$names" ]]
  for name in $names; do
    grep -qE "^ *$name += " "$MODULE" || {
      echo "flux-runtime-info has no $name in $MODULE" >&2
      return 1
    }
  done
}

@test "both FluxInstances switch Flux's built-in network policies off, whose egress allows everything" {
  grep -qE '^      cluster = \{$' "$MODULE"
  grep -qE '^        networkPolicy = false$' "$MODULE"
  # The manifest in Git: `cluster:` with `networkPolicy: false` under it.
  [[ "$(awk '/^  cluster:/ { in_cluster = 1; next } in_cluster { print; exit }' clusters/sandbox/flux/fluxinstance.yaml)" == "    networkPolicy: false" ]]
}

@test "every network policy of the kyverno layer is kept while stop.sh removes the layer" {
  # Each document of the file names the annotation; a document that lacked it would be pruned
  # before the chart's pre-delete hook has removed the webhook configurations.
  policies=$(grep -c '^kind: NetworkPolicy$' platform/kyverno/networkpolicy.yaml)
  kept=$(grep -c '^    kustomize.toolkit.fluxcd.io/prune: disabled$' platform/kyverno/networkpolicy.yaml)
  ((policies >= 2))
  ((policies == kept))
}

@test "the flux unit applies both Admin policies before the bootstrap module runs" {
  grep -q 'kubernetes_manifest.dns,' "$MODULE"
  grep -q 'kubernetes_manifest.flux_bootstrap,' "$MODULE"
}

@test "the NodeClass sets DefaultDeny with event logs, and waits for the policy controller's ConfigMap" {
  nodepools=infra/modules/node-pools/main.tf
  grep -qE '^ +networkPolicy +\= "DefaultDeny"$' "$nodepools"
  grep -qE '^ +networkPolicyEventLogs +\= "Enabled"$' "$nodepools"
  grep -q 'depends_on = \[kubernetes_config_map_v1.network_policy_controller\]' "$nodepools"
  grep -qE '^ +"enable-network-policy-controller" += "true"$' "$nodepools"
}
