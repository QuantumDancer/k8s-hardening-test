#!/usr/bin/env bash
# Usage: select-rescan-images.sh [--deployed [<root>]]
# Prints the rescan's matrix, `[{name, digest, slug}]`; `--deployed` leaves out what only a `main`
# tag names, and reads `teams/` under <root> instead of the checkout. What cannot be named by digest is
# `unresolved`, not left out or fatal here, so that its own scan fails and the others still run.
# Controls: OWASP-K8S-2025 K04, CIS-EKSAM-1.1.0 5.1.1
set -euo pipefail
shopt -s inherit_errexit

prefix="${IMAGE_REPOSITORY:?}/"
cd "${2:-$(dirname "${BASH_SOURCE[0]}")/..}"

references() {
  sed -E 's/(^|[[:space:]])#.*//' "$@" |
    { grep -ohE "${prefix//./\\.}[a-z0-9._/-]+(:[A-Za-z0-9._-]+)?(@sha256:[0-9a-f]+)?" || true; }
}

entry() {
  if [[ "$2" =~ ^sha256:[0-9a-f]{64}$ ]]; then
    echo "$1 $2"
  else
    echo "$1 unresolved $3"
  fi
}

pinned() {
  local reference
  while read -r reference; do
    [[ -n "$reference" ]] || continue
    reference=${reference#"$prefix"}
    entry "${reference%%[:@]*}" "${reference##*@}" "a file under teams/ names it without a sha256 digest"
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
    echo "select-rescan-images: teams/toolbox-image names no image under $prefix" >&2
    return 1
  }
  pinned <<<"$found"
}

newest() {
  local name digest
  jq -r '.[].name' teams/images.json | while read -r name; do
    digest=$(oras resolve "$prefix$name:main") || digest=
    entry "$name" "$digest" "its main tag did not resolve (never published, or the registry failed)"
  done
}

images=$(
  deployed
  toolbox
  [[ ${1-} == --deployed ]] || newest
)
jq -Rnc '
  [inputs | split(" ") | {name: .[0], digest: .[1], reason: .[2:] | join(" ")}]
  | group_by([.name, .digest])
  | map((map(.reason) | unique - [""] | join("; ")) as $reason
      | (.[0] | del(.reason))
      | .slug = "\(.name | gsub("/"; "-"))-\(.digest | ltrimstr("sha256:")[:12])"
      | if $reason == "" then . else .reason = $reason end)
' <<<"$images"
