#!/usr/bin/env bash
# Usage: select-build-images.sh pull_request|push <base>
#        select-build-images.sh needs-admission-check <base>   (true or false)
#        select-build-images.sh workflow_dispatch all|<image>
# Controls: OWASP-K8S-2025 K04
set -euo pipefail
shopt -s inherit_errexit

usage="usage: select-build-images.sh pull_request|push|needs-admission-check <base> | workflow_dispatch all|<image>"
event=${1:?$usage}
argument=${2:-}
cd "$(git rev-parse --show-toplevel)"

refuse() {
  echo "select-build-images: $1" >&2
  exit 1
}

pipeline='^(\.github/workflows/(image|publish-image)\.yml|scripts/(image-[^/]*|layout-digest|select-build-images)\.sh|teams/images\.json)$'

pins() {
  local tool
  for tool in $tools; do
    git show "$1:mise.toml" | { grep -E "^$tool *=" || true; }
    git show "$1:mise.lock" | awk -v section="^\\\\[+tools\\\\.$tool(\\\\]|\\\\.)" '/^\[/ { keep = $0 ~ section } keep'
  done
}

select_images() {
  jq -c --arg all "$1" --arg changed "$2" '
    ($changed | split("\n")) as $files
    | map(select($all == "true" or (.source as $source | any($files[]; startswith($source + "/"))))
          | .slug = (.name | gsub("/"; "-")))
  ' teams/images.json
}

# Only what admission judges, or how: an expired scan or a Sigstore outage must not block a change
# that has nothing to do with either, through the required `image` check.
judged='^(platform/policies/require-[^/]*-image-[^/]*|platform/(platform-services/(istio|cert-manager)|ingress/flux-web)/helmrelease\.yaml|scripts/(admission-check|select-rescan-images|select-build-images|unattested-image)\.sh|mise-tasks/admission-check|\.github/workflows/image\.yml|teams/[^/]+/deploy/.*|teams/toolbox-image)$'

case $event in
  needs-admission-check)
    [[ -n "$argument" ]] || refuse "$usage"
    changed=$(git diff --name-only --no-renames "$argument" HEAD --)
    kyverno_pin=$(git diff "$argument" HEAD -- mise.toml | { grep -E '^[+-][^+-].*kyverno' || true; })
    if grep -qE "$judged" <<<"$changed" || [[ -n "$kyverno_pin" ]]; then
      echo true
    else
      echo false
    fi
    ;;
  pull_request | push)
    [[ -n "$argument" ]] || refuse "$usage"
    changed=$(git diff --name-only --no-renames "$argument" HEAD --)
    all=false
    # A push to `main` publishes what it builds, and an unchanged source has nothing new to
    # publish. A pull request publishes nothing, so there a pipeline change builds everything.
    if [[ "$event" == pull_request ]]; then
      tools=$(sed -n 's/^ *install_args: *//p' .github/workflows/{image,publish-image}.yml | tr ' ' '\n' | sort -u)
      for tool in $tools; do
        grep -qE "^\[\[tools\.$tool\]\]" mise.lock || refuse "mise.lock has no pin for '$tool'."
      done
      before=$(pins "$argument")
      after=$(pins HEAD)
      if grep -qE "$pipeline" <<<"$changed" || [[ "$before" != "$after" ]]; then
        all=true
      fi
    fi
    select_images "$all" "$changed"
    ;;
  workflow_dispatch)
    [[ "${GITHUB_REF:?}" == refs/heads/main ]] ||
      refuse "images are rebuilt from refs/heads/main only, not from '$GITHUB_REF'."
    if [[ "$argument" == all ]]; then
      select_images true ""
    else
      # The argument is a `workflow_dispatch` input: compared as data, never expanded.
      jq -ce --arg image "$argument" 'map(select(.name == $image) | .slug = (.name | gsub("/"; "-")))
        | if length == 1 then . else empty end' teams/images.json ||
        refuse "'$argument' is neither 'all' nor in teams/images.json."
    fi
    ;;
  *)
    refuse "no build for the event '$event'."
    ;;
esac
