#!/usr/bin/env bats
# A policy that matches a resource Kyverno's reports controller cannot read never becomes ready,
# and the `policies` layer reports Ready all the same (seen live 2026-12-23, #174).
#
# Controls: OWASP-K8S-2025 K04, OWASP-K8S-2025 K07

setup() {
  cd "$BATS_TEST_DIRNAME/.." || exit
}

@test "Kyverno's reports controller may read every subresource a policy matches" {
  matched=$(grep -rhoE '^ *resources: \[.*\]' platform/policies | grep -oE '[a-z]+/[a-z]+' | sort -u)
  [[ -n "$matched" ]]
  roles=$(kubectl kustomize platform/kyverno | awk '
    function flush() { if (role && aggregated) print doc; doc = ""; role = aggregated = 0 }
    /^---$/ { flush(); next }
    { doc = doc $0 "\n" }
    /^kind: ClusterRole$/ { role = 1 }
    /rbac.kyverno.io\/aggregate-to-reports-controller: "true"/ { aggregated = 1 }
    END { flush() }')
  for resource in $matched; do
    grep -qxE " *- $resource" <<<"$roles" || {
      echo "no ClusterRole aggregated to the reports controller grants $resource" >&2
      return 1
    }
  done
}
