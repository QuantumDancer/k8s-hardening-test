#!/usr/bin/env bats
# `kubectl debug` adds its container through `pods/ephemeralcontainers`, which a rule on `pods` does
# not see: a privileged one was admitted in `istio-system` (seen live 2026-12-23, #184). The Kyverno
# CLI judges whole Pods and no subresource requests, so the fixtures cannot show the gap.
#
# Controls: CIS-EKSAM-1.1.0 4.2.1, CIS-EKSAM-1.1.0 4.2.5, CIS-EKSAM-1.1.0 5.1.4

setup() {
  cd "$BATS_TEST_DIRNAME/.." || exit
}

@test "a policy that reads ephemeralContainers matches pods and their subresource in one rule" {
  local policy rules readers=0 unmatched=()
  while IFS= read -r policy; do
    grep -vE '^ *#' "$policy" | grep -q ephemeralContainers || continue
    readers=$((readers + 1))
    rules=$(grep -E '^ *(- )?resources:' "$policy")
    [[ "$rules" =~ ^\ *(-\ )?resources:\ \[pods,\ pods/ephemeralcontainers\]$ ]] || unmatched+=("$policy")
  done < <(grep -l ephemeralContainers platform/policies/*.yaml)

  ((readers > 0))
  printf '%s reads ephemeralContainers and does not match pods/ephemeralcontainers\n' "${unmatched[@]}" >&2
  ((${#unmatched[@]} == 0))
}
