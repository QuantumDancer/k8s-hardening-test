#!/usr/bin/env bash
# Usage: rescan-images.sh
# Prints the weekly rescan's matrix, `[{name, digest, slug}]`. What cannot be named by digest is
# `unresolved`, not left out or fatal here, so that its own scan fails and the others still run.
# Controls: OWASP-K8S-2025 K04, CIS-EKSAM-1.1.0 5.1.1
set -euo pipefail
shopt -s inherit_errexit

prefix="${IMAGE_REPOSITORY:?}/"
cd "$(dirname "${BASH_SOURCE[0]}")/.."

references() {
  sed -E 's/(^|[[:space:]])#.*//' "$@" |
    { grep -ohE "${prefix//./\\.}[a-z0-9._/-]+(:[A-Za-z0-9._-]+)?(@sha256:[0-9a-f]+)?" || true; }
}

pinned() {
  local reference name digest
  while read -r reference; do
    [[ -n "$reference" ]] || continue
    reference=${reference#"$prefix"}
    name=${reference%%[:@]*}
    digest=${reference##*@}
    [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || digest=unresolved
    echo "$name $digest"
  done
}

deployed() {
  local manifests
  mapfile -t manifests < <(find teams -path "teams/*/deploy/*" \( -name "*.yaml" -o -name "*.yml" \))
  ((${#manifests[@]} == 0)) || references "${manifests[@]}" | pinned
}

# No deploy manifest names the toolbox, so this file says which digest the evidence run uses.
toolbox() {
  [[ -e teams/toolbox-image ]] || return 0
  local found
  found=$(references teams/toolbox-image)
  [[ -n "$found" ]] || {
    echo "rescan-images: teams/toolbox-image names no image under $prefix" >&2
    return 1
  }
  pinned <<<"$found"
}

newest() {
  local name digest
  jq -r '.[].name' teams/images.json | while read -r name; do
    digest=$(oras resolve "$prefix$name:main") || digest=
    [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || digest=unresolved
    echo "$name $digest"
  done
}

images=$(
  deployed
  toolbox
  newest
)
sort -u <<<"$images" | jq -Rnc '
  [inputs | split(" ") | {name: .[0], digest: .[1]}
    | .slug = "\(.name | gsub("/"; "-"))-\(.digest | ltrimstr("sha256:")[:12])"]'
