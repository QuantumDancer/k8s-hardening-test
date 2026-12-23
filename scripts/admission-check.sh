#!/usr/bin/env bash
# Usage: admission-check.sh [--max-scan-age-hours <n>] [--signer <workflow-file>] [<image>@sha256:<digest>...]
#        admission-check.sh --list-policies
# Without images: the deployed ones and the toolbox. One line per image, in the order given:
#   <verdict> TAB <image> TAB <policies that did not pass, or -> TAB <detail>
# verdict is admitted, missing, expired or unreachable. Exits 0 if all are admitted, 1 if one is
# not, and 2, printing nothing, if an image could not be judged.
#
# Controls: CIS-EKSAM-1.1.0 5.1.4, OWASP-K8S-2025 K04
set -euo pipefail
shopt -s inherit_errexit

usage="usage: admission-check.sh [--max-scan-age-hours <n>] [--signer <workflow-file>] [<image>@sha256:<digest>...]"
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
# check:policies takes a policy listed here without offline fixtures.
policies=(
  platform/policies/require-team-image-provenance.yaml
  platform/policies/require-team-image-sbom.yaml
  platform/policies/require-team-image-vulnerability-scan.yaml
  platform/policies/require-team-image-test-result.yaml
)
export IMAGE_REPOSITORY=${IMAGE_REPOSITORY:-ghcr.io/quantumdancer/k8s-hardening-test}

die() {
  echo "admission-check: $1" >&2
  exit 2
}

age='' signer='' images=()
while (($#)); do
  case $1 in
    --list-policies) printf '%s\n' "${policies[@]}" && exit 0 ;;
    --max-scan-age-hours) age=${2:?$usage} && shift ;;
    --signer) signer=${2:?$usage} && shift ;;
    -*) die "$usage" ;;
    *) images+=("$1") ;;
  esac
  shift
done
[[ -z "$age" || "$age" =~ ^[0-9]+$ ]] || die "the age limit is a number of hours, not '$age'."
[[ -z "$signer" || "$signer" =~ ^[a-z0-9-]+\.yml$ ]] || die "the signer is a workflow file name, not '$signer'."

if ((${#images[@]} == 0)); then
  deployed=$("$root/scripts/select-rescan-images.sh" --deployed)
  mapfile -t images < <(jq -r --arg repository "$IMAGE_REPOSITORY" '.[] | "\($repository)/\(.name)@\(.digest)"' <<<"$deployed")
  ((${#images[@]} > 0)) || die "no deploy manifest names an image."
fi
for image in "${images[@]}"; do
  [[ "$image" =~ ^[^[:space:]\"]+@sha256:[0-9a-f]{64}$ ]] || die "not an image with a sha256 digest: $image"
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# The cluster pulls anonymously, so a login of the caller's must not make a private package pass.
mkdir "$work/docker" "$work/policies"
echo '{}' >"$work/docker/config.json"
export DOCKER_CONFIG="$work/docker"

rewrite() {
  local file=$1 expression=$2 expected=$3
  sed -i "$expression" "$file"
  grep -qF "$expected" "$file" || die "could not set '$expected' in ${file##*/}."
}
for policy in "${policies[@]}"; do
  copy="$work/policies/${policy##*/}"
  cp "$root/$policy" "$copy"
  [[ -z "$signer" ]] || rewrite "$copy" "s|/publish-image\.yml@refs/|/$signer@refs/|" "/$signer@refs/"
  if [[ -n "$age" && "$policy" == *vulnerability* ]]; then
    rewrite "$copy" "/name: maxScanAgeHours$/{n;s/\"[0-9]*\"/\"$age\"/}" "expression: \"$age\""
  fi
done

cat >"$work/values.yaml" <<'YAML'
apiVersion: cli.kyverno.io/v1alpha1
kind: Values
metadata: {name: values}
namespaceSelector:
  - name: admission-check
    labels: {k8s-hardening-test/namespace-type: team}
YAML

judge() {
  local n=$1 image=$2 status=0 line
  cat >"$work/$n.pod.yaml" <<YAML
apiVersion: v1
kind: Pod
metadata: {name: admission-check, namespace: admission-check}
spec:
  containers: [{name: image, image: "$image"}]
YAML
  # A TUF cache each: parallel runs would write over one another's.
  TUF_ROOT="$work/$n.tuf" timeout 120 kyverno apply "$work"/policies/*.yaml --resource "$work/$n.pod.yaml" \
    -f "$work/values.yaml" --policy-report --output-format json >"$work/$n.json" 2>"$work/$n.err" || status=$?
  if ((status == 124)); then
    printf 'unreachable\t%s\t-\tkyverno did not finish within 120 s\n' "$image" >"$work/$n.line"
    return 0
  fi
  # A run that loads no policy exits 0, so every policy must be among the results.
  line=$(jq -er --arg image "$image" --argjson policies "${#policies[@]}" '
    def one_line: gsub("\\s+"; " ") | .[:600];
    .results
    | if ([.[].policy] | unique | length) != $policies then error("not every policy gave a result") else . end
    | map(select(.result != "pass"))
    | (if . == [] then "admitted"
       # A registry or Sigstore that cannot be read fails a signature check like a missing one.
       elif any(.[]; .result == "error" or (.message
         | test("failed to build cosign verification opts|dial tcp|Get \"https://|i/o timeout|TLS handshake timeout|context deadline exceeded")))
       then "unreachable"
       elif all(.[]; .message | test("newest vulnerability result is older than "))
       then "expired"
       else "missing" end) as $verdict
    | [$verdict, $image,
       (if . == [] then "-" else ([.[].policy] | sort | join(",")) end),
       (if $verdict == "unreachable" then (.[0].message | one_line)
        else (map(.message | split("; verification details:")[0] | one_line) | unique | join(" | ")) end)]
    | join("\t")' "$work/$n.json" 2>>"$work/$n.err") || return 0
  printf '%s\n' "$line" >"$work/$n.line"
}

for n in "${!images[@]}"; do
  judge "$n" "${images[n]}" &
done
wait

for n in "${!images[@]}"; do
  if [[ ! -s "$work/$n.line" ]]; then
    cat "$work/$n.json" "$work/$n.err" >&2
    die "kyverno gave no verdict for ${images[n]}."
  fi
done
rejected=0
for n in "${!images[@]}"; do
  cat "$work/$n.line"
  grep -q '^admitted' "$work/$n.line" || rejected=1
done
exit "$rejected"
