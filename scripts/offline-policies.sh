#!/usr/bin/env bash
# Usage: offline-policies.sh
# Prints the policy files that `kyverno apply` can judge without a registry. Image policies need
# one, and one among the others breaks the CLI's kind lookup (kyverno 1.20.0).
# Controls: OWASP-K8S-2025 K04
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
for file in "$root"/platform/policies/*.yaml; do
  [[ "$file" == */kustomization.yaml ]] || grep -q '^kind: ImageValidatingPolicy$' "$file" || echo "$file"
done
