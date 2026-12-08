#!/usr/bin/env bats
# The `access` layer's RBAC (platform/access, ADR 0002), judged from what Flux would apply:
# `kubectl kustomize platform/access`. No cluster is involved, so these tests prove what the
# manifests grant; that the API server honours them is proven by the can-i evidence
# (scripts/evidence.sh, `evidence/kubectl/can-i-*.json`) on a live session.
#
# The render is flattened to one `<role> <field> <value>` line per rule entry, so that a test
# asserts on the grants and not on YAML layout.

bats_require_minimum_version 1.5.0

setup() {
  cd "$BATS_TEST_DIRNAME/.." || exit
  RENDERED="$BATS_TEST_TMPDIR/access.yaml"
  kubectl kustomize platform/access >"$RENDERED"
  # kubectl kustomize emits plain block YAML: one `kind:` and `name:` per document, and rule
  # fields as `  <field>:` followed by `  - <value>` lines.
  GRANTS="$BATS_TEST_TMPDIR/grants"
  awk '
    /^---$/ { kind = ""; name = ""; field = ""; in_rules = 0; next }
    /^kind: / { kind = $2 }
    /^  name: / && name == "" && !in_rules { name = $2 }
    /^rules:/ { in_rules = 1; next }
    kind == "ClusterRole" && in_rules && /^- ?[a-zA-Z]+:/ { sub(/^- /, "  "); }
    kind == "ClusterRole" && in_rules && /^  [a-zA-Z]+:/ { field = $1; sub(/:$/, "", field); next }
    kind == "ClusterRole" && in_rules && /^  - / { value = $2; gsub(/"/, "", value); print name, field, "[" value "]" }
  ' "$RENDERED" >"$GRANTS"
}

# The ClusterRoles a persona can hold: everything the layer defines except the elevated
# identity's `cluster-admin`, which is the built-in role.
grants_of() { grep "^$1 " "$GRANTS"; }

@test "the rendered layer defines the persona roles and their bindings" {
  for name in k8sht:read-no-secrets k8sht:platform-elevate k8sht:team-lead k8sht:team-developer; do
    grep -q "^  name: $name\$" "$RENDERED"
  done
  [[ -s "$GRANTS" ]]
}

@test "read-no-secrets aggregates view and reads the kinds view leaves out" {
  grep -q 'rbac.authorization.k8s.io/aggregate-to-view: "true"' "$RENDERED"
  for resource in nodes namespaces clusterroles clusterrolebindings customresourcedefinitions \
    storageclasses validatingwebhookconfigurations validatingpolicies policyexceptions \
    policyreports clusterpolicyreports; do
    grants_of k8sht:read-no-secrets-cluster-scoped | grep -qx "k8sht:read-no-secrets-cluster-scoped resources \[$resource\]"
  done
}

@test "read-no-secrets-cluster-scoped grants only get, list and watch" {
  run grants_of k8sht:read-no-secrets-cluster-scoped
  verbs=$(grep ' verbs ' <<<"$output" | awk '{print $3}' | sort -u | tr '\n' ' ')
  [[ "$verbs" == "[get] [list] [watch] " ]]
}

@test "elevation lets the platform engineer impersonate only platform-elevated, as user and group" {
  run grants_of k8sht:platform-elevate
  [[ "$output" == *"k8sht:platform-elevate resourceNames [platform-elevated]"* ]]
  [[ "$(grep -c ' resourceNames ' <<<"$output")" == 1 ]]
  [[ "$(grep ' resources ' <<<"$output" | awk '{print $3}' | sort | tr '\n' ' ')" == "[groups] [users] " ]]
  [[ "$(grep ' verbs ' <<<"$output" | awk '{print $3}')" == "[impersonate]" ]]
}

@test "the bindings: personas read, only platform engineering elevates, platform-elevated is cluster-admin" {
  # Each binding is rendered as roleRef.name then subjects[].name; flatten to `<binding> <role> <subject>`.
  bindings=$(awk '
    /^---$/ { kind = ""; binding = ""; role = ""; section = ""; next }
    /^kind: / { kind = $2 }
    /^  name: / && section == "" && binding == "" { binding = $2 }
    /^roleRef:/ { section = "roleRef" }
    /^subjects:/ { section = "subjects" }
    kind == "ClusterRoleBinding" && section == "roleRef" && /^  name: / { role = $2 }
    kind == "ClusterRoleBinding" && section == "subjects" && /^  name: / { print binding, role, $2 }
  ' "$RENDERED" | sort)
  [[ "$bindings" == "k8sht:it-security-read-no-secrets k8sht:read-no-secrets k8sht:it-security
k8sht:platform-elevated-cluster-admin cluster-admin platform-elevated
k8sht:platform-engineer-elevate k8sht:platform-elevate k8sht:platform-engineer
k8sht:platform-engineer-read-no-secrets k8sht:read-no-secrets k8sht:platform-engineer" ]]
}

@test "no role grants bind, escalate, a wildcard, Secrets, nodes/proxy or serviceaccounts/token" {
  run ! grep -F '*' "$RENDERED"
  run ! grep -E ' verbs \[(bind|escalate)\]' "$GRANTS"
  run ! grep -E ' resources \[(secrets|nodes/proxy|serviceaccounts/token|serviceaccounts)\]' "$GRANTS"
}

@test "no role writes webhook configurations" {
  # Read access to them is deliberate (read-no-secrets); the only verbs any role holds on any
  # kind are get, list, watch, plus impersonate (elevation) and delete on pods (team lead).
  verbs=$(grep ' verbs ' "$GRANTS" | awk '{print $3}' | sort -u | tr '\n' ' ')
  [[ "$verbs" == "[delete] [get] [impersonate] [list] [watch] " ]]
}

@test "the team roles exist unbound, and no role can create pods" {
  run ! grep -E 'k8sht:team-(lead|developer)$' <(awk '/^roleRef:/ {r=1} r && /^  name: / {print $2; r=0}' "$RENDERED")
  grep -q '^  name: k8sht:team-lead$' "$RENDERED"
  run ! grep -E ' verbs \[create\]' "$GRANTS"
}
