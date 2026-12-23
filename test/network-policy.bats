#!/usr/bin/env bats
# A layer that substitutes a variable the `flux` unit does not write fails its first reconcile on
# a cluster, and a Kyverno policy that Flux prunes during teardown leaves the fail-closed webhook
# unreachable.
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
  names=$({ grep -rhoE '\$\{[a-z_]+\}' clusters; for layer in platform/*/; do kubectl kustomize "$layer"; done | grep -oE '\$\{[a-z_]+\}'; } | tr -d '${}' | sort -u)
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
  [[ "$(awk '/^  cluster:/ { in_cluster = 1; next } in_cluster { print; exit }' clusters/sandbox/flux/fluxinstance.yaml)" == "    networkPolicy: false" ]]
}

@test "every network policy of the kyverno layer is kept while stop.sh removes the layer" {
  # Each document of the files names the annotation; a document that lacked it would be pruned
  # before the chart's pre-delete hook has removed the webhook configurations.
  files=(platform/kyverno/networkpolicy.yaml platform/kyverno/registry-egress.yaml)
  policies=$(cat "${files[@]}" | grep -cE '^kind: (Application)?NetworkPolicy$')
  kept=$(cat "${files[@]}" | grep -c '^    kustomize.toolkit.fluxcd.io/prune: disabled$')
  ((policies >= 3))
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

@test "the Admin rules of OpenTofu and Flux have distinct priorities, and the Pass comes last" {
  tofu=$(grep -hoE '^ +priority += [0-9]+' infra/modules/flux/network-policy.tf | grep -oE '[0-9]+')
  flux=$(grep -hoE '^  priority: [0-9]+' platform/policies/network/cluster-network-policies.yaml | grep -oE '[0-9]+')
  all=$(printf '%s\n%s\n' "$tofu" "$flux")
  [[ -z "$(sort -n <<<"$all" | uniq -d)" ]]
  pass=$(sed -n '/^  name: platform-pass$/,$p' platform/policies/network/cluster-network-policies.yaml | grep -m1 '^  priority:' | grep -oE '[0-9]+')
  [[ "$pass" == "$(sort -n <<<"$all" | tail -n 1)" ]]
}

@test "the Accept rule names an address and the Deny rule names namespaces, so no traffic matches both" {
  rules=platform/policies/network/cluster-network-policies.yaml
  accept=$(sed -n '/^  name: platform-pod-identity$/,/^---$/p' $rules)
  deny=$(sed -n '/^  name: platform-team-to-platform$/,/^---$/p' $rules)
  [[ "$accept" == *'action: Accept'* && "$accept" == *'networks: ["169.254.170.23/32"]'* ]]
  [[ "$deny" == *'action: Deny'* && "$deny" == *'operator: NotIn'* && "$deny" != *'networks:'* ]]
}

@test "each team namespace is classified, restricted and starts isolated by platform-default-deny" {
  for team in storefront payments; do
    file=$BATS_TEST_TMPDIR/$team.yaml
    kubectl kustomize platform/tenants/$team >"$file"
    grep -q "^    k8s-hardening-test/namespace-type: team$" "$file"
    grep -q "^    k8s-hardening-test/owner: $team$" "$file"
    grep -q "^    pod-security.kubernetes.io/enforce: restricted$" "$file"
    ! grep -q '^    k8s-hardening-test/pod-identity:' "$file"
    grep -q "^  name: platform-default-deny$" "$file"
    grep -q "^  namespace: $team$" "$file"
    grep -q "^  podSelector: {}$" "$file"
    # Only that document: `platform-mesh-probes` below it has an ingress rule.
    deny=$(sed -n '/^  name: platform-default-deny$/,/^---$/p' "$file")
    [[ "$deny" != *$'\n  ingress:'* && "$deny" != *$'\n  egress:'* ]]
  done
}

@test "each team namespace is enrolled in the mesh, admits ambient's kubelet probe source, and allows no meshed call" {
  for team in storefront payments; do
    file=$BATS_TEST_TMPDIR/$team.yaml
    kubectl kustomize platform/tenants/$team >"$file"
    grep -q "^    istio.io/dataplane-mode: ambient$" "$file"
    probes=$(sed -n '/^  name: platform-mesh-probes$/,/^---$/p' "$file")
    [[ "$probes" == *"namespace: $team"* && "$probes" == *'cidr: 169.254.7.127/32'* && "$probes" == *'- Ingress'* && "$probes" != *'- Egress'* ]]
    allow_nothing=$(sed -n '/^kind: AuthorizationPolicy$/,$p' "$file")
    [[ "$allow_nothing" == *$'name: platform-allow-nothing\n  namespace: '"$team"$'\nspec: {}'* ]]
  done
}

@test "the tenants layer waits for the mesh layer, which waits for platform-services" {
  [[ "$(grep -A3 '^  dependsOn:' clusters/sandbox/tenants.yaml | grep -- '- name:')" == '    - name: mesh' ]]
  [[ "$(grep -A3 '^  dependsOn:' clusters/sandbox/mesh.yaml | grep -- '- name:')" == '    - name: platform-services' ]]
}

@test "every registry a Flux source pulls from is in an egress rule for flux-system" {
  # Increment 5's first live start stuck on quay.io. Redirect hosts (cdn01.quay.io) stay live-only;
  # only `oci://` sources are read, as the platform has no HTTPS source.
  allowed=$(
    awk '/^  flux_egress_hosts = \[$/ { in_list = 1; next } in_list && /^  \]$/ { exit } in_list' infra/modules/flux/network-policy.tf | tr -d ' ",'
    find platform clusters -name '*.yaml' -exec awk '
      function flush() { if (in_flux) for (i = 1; i <= n; i++) print hosts[i]; in_flux = 0; n = 0; list_indent = -1 }
      FNR == 1 || /^---/ { flush() }
      /^  namespace: flux-system$/ { in_flux = 1 }
      /domainNames:$/ { match($0, /^ */); list_indent = RLENGTH; next }
      list_indent >= 0 {
        match($0, /^ */)
        if (RLENGTH <= list_indent) list_indent = -1
        else if ($0 ~ /^ *- /) { host = $0; sub(/^ *- */, "", host); gsub(/"/, "", host); hosts[++n] = host }
      }
      END { flush() }' {} +
  )
  [[ "$allowed" == *ghcr.io* ]]
  registries=$(grep -rhoE '^  url: oci://[^/]+' platform clusters | sed 's|.*oci://||' | sort -u)
  [[ -n "$registries" ]]
  for registry in $registries; do
    grep -qxF "$registry" <<<"$allowed" || {
      echo "no egress rule for flux-system allows $registry" >&2
      return 1
    }
  done
}

@test "Kyverno reaches the signature registries and Sigstore, and no other host" {
  [ "$(sed -n 's/^            - //p' platform/kyverno/registry-egress.yaml | LC_ALL=C sort)" = "auth.docker.io
cdn.quay.io
cdn01.quay.io
cdn02.quay.io
cdn03.quay.io
cdn04.quay.io
cdn05.quay.io
cdn06.quay.io
ghcr.io
index.docker.io
pkg-containers.githubusercontent.com
production.cloudfront.docker.com
quay.io
tuf-repo-cdn.sigstore.dev" ]
}
