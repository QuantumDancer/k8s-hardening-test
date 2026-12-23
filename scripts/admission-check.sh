#!/usr/bin/env bash
# Usage: admission-check.sh [--platform] [--max-scan-age-hours <n>] [--signer <workflow-file>] [<image>@sha256:<digest>...]
#        admission-check.sh --list-policies | --list-platform-images
# Without images: the deployed team images and the toolbox, or with --platform the upstream images
# the HelmReleases pin. Each image is judged by the policies whose pattern covers it; the age limit
# and the signer apply to the team policies. One line per image, in the order given:
#   <verdict> TAB <image> TAB <policies that did not pass, or -> TAB <detail>
# verdict is admitted, missing, expired, denied, absent (no such digest) or unreachable. Exits 0 if all are admitted, 1 if one is
# not, and 2, printing nothing, if an image could not be judged.
#
# Controls: CIS-EKSAM-1.1.0 5.1.4, OWASP-K8S-2025 K04
set -euo pipefail
shopt -s inherit_errexit

usage="usage: admission-check.sh [--platform] [--max-scan-age-hours <n>] [--signer <workflow-file>] [<image>@sha256:<digest>...]"
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
# check:policies takes a policy listed here without offline fixtures.
policies=(
  platform/policies/require-team-image-provenance.yaml
  platform/policies/require-team-image-sbom.yaml
  platform/policies/require-team-image-vulnerability-scan.yaml
  platform/policies/require-team-image-test-result.yaml
  platform/policies/require-istio-image-signature.yaml
  platform/policies/require-cert-manager-image-signature.yaml
  platform/policies/require-flux-operator-image-signature.yaml
)
releases=(
  platform/platform-services/istio/helmrelease.yaml
  platform/platform-services/cert-manager/helmrelease.yaml
  platform/ingress/flux-web/helmrelease.yaml
)
export IMAGE_REPOSITORY=${IMAGE_REPOSITORY:-ghcr.io/quantumdancer/k8s-hardening-test}

die() {
  echo "admission-check: $1" >&2
  exit 2
}

# A release pins an image as `image: <reference>`, or as `repository:` followed by `tag:`.
platform_images() {
  awk '
    $1 == "repository:" { repository = $2; next }
    $1 == "tag:" && repository != "" && $2 ~ /@sha256:/ { print repository ":" $2 }
    $1 == "image:" && $2 ~ /@sha256:/ { print $2 }
    { repository = "" }
  ' "${releases[@]/#/$root/}" | sort -u
}

age='' signer='' platform='' images=()
while (($#)); do
  case $1 in
    --list-policies) printf '%s\n' "${policies[@]}" && exit 0 ;;
    --list-platform-images) platform_images && exit 0 ;;
    --platform) platform=1 ;;
    --max-scan-age-hours) age=${2:?$usage} && shift ;;
    --signer) signer=${2:?$usage} && shift ;;
    -*) die "$usage" ;;
    *) images+=("$1") ;;
  esac
  shift
done
[[ -z "$age" || "$age" =~ ^[0-9]+$ ]] || die "the age limit is a number of hours, not '$age'."
[[ -z "$signer" || "$signer" =~ ^[a-z0-9-]+\.yml$ ]] || die "the signer is a workflow file name, not '$signer'."

if ((${#images[@]} == 0)) && [[ -n "$platform" ]]; then
  pinned=$(platform_images)
  mapfile -t images <<<"$pinned"
elif ((${#images[@]} == 0)); then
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
  [[ -z "$signer" || "$policy" != */require-team-image-* ]] || rewrite "$copy" "s|/publish-image\.yml@refs/|/$signer@refs/|" "/$signer@refs/"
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
  - name: platform-check
    labels: {}
YAML

# The policy files whose `matchImageReferences` cover the image.
covering() {
  local image=$1 policy glob
  for policy in "$work"/policies/*.yaml; do
    while read -r glob; do
      # The right side is the policy's pattern, so it stays unquoted.
      # shellcheck disable=SC2053
      if [[ $image == $glob ]]; then
        echo "$policy"
        break
      fi
    done < <(sed -n 's/^    - glob: "\(.*\)"$/\1/p' "$policy")
  done
}
for image in "${images[@]}"; do
  [[ -n "$(covering "$image")" ]] || die "no image policy covers $image."
done

judge() {
  local n=$1 image=$2 status=0 line namespace=platform-check files
  mapfile -t files < <(covering "$image")
  [[ ${files[0]} != */require-team-image-* ]] || namespace=admission-check
  cat >"$work/$n.pod.yaml" <<YAML
apiVersion: v1
kind: Pod
metadata: {name: admission-check, namespace: $namespace}
spec:
  containers: [{name: image, image: "$image"}]
YAML
  # A TUF cache each: parallel runs would write over one another's.
  TUF_ROOT="$work/$n.tuf" timeout 120 kyverno apply "${files[@]}" --resource "$work/$n.pod.yaml" \
    -f "$work/values.yaml" --policy-report --output-format json >"$work/$n.json" 2>"$work/$n.err" || status=$?
  if ((status == 124)); then
    printf 'unreachable\t%s\t-\tkyverno did not finish within 120 s\n' "$image" >"$work/$n.line"
    return 0
  fi
  # A run that loads no policy exits 0, so every policy must be among the results.
  line=$(jq -er --arg image "$image" --argjson policies "${#files[@]}" '
    def one_line: gsub("\\s+"; " ") | .[:600];
    .results
    | if ([.[].policy] | unique | length) != $policies then error("not every policy gave a result") else . end
    | map(select(.result != "pass"))
    | (if . == [] then "admitted"
       elif any(.[]; .message | test("DENIED|UNAUTHORIZED")) then "denied"
       elif any(.[]; .message | test("MANIFEST_UNKNOWN")) then "absent"
       # A registry or Sigstore that cannot be read fails a signature check like a missing one.
       elif any(.[]; .result == "error" or (.message
         | test("failed to build cosign verification opts|dial tcp|Get \"https://|i/o timeout|TLS handshake timeout|context deadline exceeded|TOOMANYREQUESTS")))
       then "unreachable"
       elif all(.[]; .message | test("newest vulnerability result is older than "))
       then "expired"
       else "missing" end) as $verdict
    | [$verdict, $image,
       (if . == [] then "-" else ([.[].policy] | sort | join(",")) end),
       (if $verdict | IN("denied", "absent", "unreachable") then (.[0].message | one_line)
        else (map(.message | split("; verification details:")[0] | one_line) | unique | join(" | ")) end)]
    | join("\t")' "$work/$n.json" 2>>"$work/$n.err") || return 0
  printf '%s\n' "$line" >"$work/$n.line"
}

# One failed connection must not fail a required check or refuse a start (CI, 2026-12-23). A long
# wait has been a retry already.
judge_with_retries() {
  local attempt started=$SECONDS
  for attempt in 1 2 3; do
    rm -f "$work/$1.line"
    judge "$@"
    grep -qs '^unreachable' "$work/$1.line" || return 0
    echo "admission-check: attempt $attempt for $2: $(jq -r '[.results[].message | select(test("rror|failed|dial"))][0] // empty' "$work/$1.json" 2>/dev/null | tr '\n' ' ')" >&2
    ((attempt < 3 && SECONDS - started < 45)) || return 0
    sleep "${ADMISSION_CHECK_RETRY_PAUSE:-5}"
  done
}

for n in "${!images[@]}"; do
  judge_with_retries "$n" "${images[n]}" &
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
