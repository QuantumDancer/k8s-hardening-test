#!/usr/bin/env bash
# The toolbox has no unit tests: each tool is run in the built image, under the team pod rules
# (read-only root filesystem, no capabilities) and as the user the image itself names (ADR 0015).
# Docker cannot load an OCI layout, so a throwaway registry serves it.
# Controls: OWASP-K8S-2025 K04
set -euo pipefail

layout=${1:?usage: test.sh <layout-dir>}
# renovate: datasource=docker depName=registry
registry=3@sha256:5632e29d4a6e320ed59c1a137df0eb5180f5902d27f737f7ff0e337b5c4efa04

digest=$("$(dirname "${BASH_SOURCE[0]}")/../../../../scripts/layout-digest.sh" "$layout")
server="toolbox-test-$$"
image=""
cleanup() {
  docker rm --force --volumes "$server" >/dev/null 2>&1 || true
  [[ -z "$image" ]] || docker rmi "$image" >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker run --detach --name "$server" --publish 127.0.0.1::5000 "registry:$registry" >/dev/null
address=$(docker port "$server" 5000/tcp)
curl -sS --retry 30 --retry-delay 1 --retry-connrefused -o /dev/null "http://$address/v2/"
oras cp --from-oci-layout --to-plain-http "$layout@$digest" "$address/toolbox:test" >&2
image="$address/toolbox@$digest"
docker pull --quiet "$image" >&2

# The registry's network namespace gives `curl` a server to call without leaving the host.
in_toolbox() {
  docker run --rm --network "container:$server" --read-only --cap-drop ALL \
    --security-opt no-new-privileges "$image" "$@"
}

passed=() failed=()
check() {
  local name=$1
  shift
  if "$@" >&2; then
    passed+=("toolbox.$name")
  else
    echo "toolbox: $name failed" >&2
    failed+=("toolbox.$name")
  fi
}

# The kubelet verifies `runAsNonRoot` against the image's user only when it is a number.
numeric_non_root_user() {
  [[ "$(docker image inspect --format '{{.Config.User}}' "$image")" =~ ^[1-9][0-9]*(:[1-9][0-9]*)?$ ]]
}
runs_as_non_root() {
  local uid
  uid=$(in_toolbox id -u) && [[ "$uid" != 0 ]]
}

check image_names_a_numeric_non_root_user numeric_non_root_user
check runs_as_non_root runs_as_non_root
check sh_runs in_toolbox sh -c 'echo ok'
check sleep_runs in_toolbox sleep 0
check cat_runs in_toolbox cat /etc/os-release
check grep_runs in_toolbox grep ^ID= /etc/os-release
check find_runs in_toolbox find /etc/os-release
check curl_calls_a_server in_toolbox curl -sS --fail --max-time 5 -o /dev/null http://127.0.0.1:5000/v2/

names() { jq -nc '$ARGS.positional' --args "$@"; }
jq -nc --argjson passed "$(names "${passed[@]}")" --argjson failed "$(names "${failed[@]}")" \
  '{passed: $passed, warned: [], failed: $failed}'
((${#failed[@]} == 0))
