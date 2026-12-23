#!/usr/bin/env bash
# Usage: image-evidence.sh <pods.json>   (the output of `kubectl get pods --all-namespaces -o json`)
#
# Scans every image the pods run with Trivy and checks the upstream signature of each, at the
# running digest. Findings are recorded and never fail the run; a scan or a verification that did
# not happen does.
#
# Signers, each checked against the upstream's documentation and a real `cosign verify`
# (2026-12-23):
#   Istio         istio.io/latest/docs/ops/best-practices/image-signing-validation (key, no tlog)
#   cert-manager  cert-manager.io/docs/installation/code-signing (key, SHA-512, no tlog)
#   Flux          fluxcd.io/flux/security, signed by the reusable controller-release workflow of
#                 fluxcd/gha-workflows, so the calling repository is checked too
#   Flux Operator and its bootstrap Job: the release workflow of each repository
#   Kyverno       kyverno.io/docs/guides/security for the signature repository; the workflow is
#                 release-publish.yaml since 1.20 (the docs still say release.yaml)
#
# Controls: CIS-EKSAM-1.1.0 5.1.1, OWASP-K8S-2025 K04
set -euo pipefail

pods_file=${1:?usage: image-evidence.sh <pods.json>}
script_dir=$(dirname "${BASH_SOURCE[0]}")
# shellcheck source=scripts/evidence-lib.sh
source "$script_dir/evidence-lib.sh"

# Bounded for the workstation, and for Docker Hub, which limits anonymous pulls per address.
parallel=${K8SHT_IMAGE_PARALLEL:-4}
# The node pools are amd64 only (infra/modules/node-pools).
platform=linux/amd64
issuer=https://token.actions.githubusercontent.com

work=$(mktemp -d)
declare -A job_names=()
cleanup() {
  ((${#job_names[@]} == 0)) || kill "${!job_names[@]}" 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 143' TERM

# The running digest is in `imageID` (`repository@sha256:...`; `image` there is the config digest).
# The repository comes from the pod's spec, which is what a signer publishes under.
inventory=$(jq '
  def repository: split("@")[0] | sub(":[^:/]*$"; "")
    | split("/") | if length == 1 then ["docker.io", "library"] + .
      elif (.[0] | test("[.:]") or . == "localhost") then . else ["docker.io"] + . end
    | join("/");
  def digest: (capture("@(?<d>sha256:[0-9a-f]{64})$") // {d: null}).d;
  def tag: (split("@")[0] | capture(":(?<t>[^:/]+)$") // {t: null}).t;
  [.items[]
    | select(.metadata.namespace | startswith("k8sht-evidence-") | not)
    | .metadata.namespace as $namespace
    | ([.spec.containers, .spec.initContainers, .spec.ephemeralContainers | .[]?]
       | map({key: .name, value: .image}) | from_entries) as $spec
    | [.status.containerStatuses, .status.initContainerStatuses, .status.ephemeralContainerStatuses | .[]?]
    | .[] | select((.imageID // "") != "")
    | $spec[.name] as $image
    | {repository: ($image | repository), digest: ((.imageID | digest) // ($image | digest)),
       tag: ($image | tag), namespace: $namespace, usedBy: "\($namespace)/\(.name)", image: $image}]
  | (map(select(.digest == null)) | map("\(.image) in \(.usedBy)") | unique) as $unpinned
  | if $unpinned != [] then error("no running digest for \($unpinned | join(", "))") else . end
  | group_by([.repository, .digest])
  | map({repository: .[0].repository, digest: .[0].digest, image: "\(.[0].repository)@\(.[0].digest)",
         tags: ([.[].tag | values] | unique), usedBy: ([.[].usedBy] | unique),
         awsManaged: ((.[0].repository | test("^[0-9]+[.]dkr[.]ecr[.][a-z0-9-]+[.]amazonaws[.]com/"))
                      and all(.[]; .namespace == "kube-system"))})
  | to_entries | map(.value + {n: .key})' "$pods_file")
count=$(jq length <<<"$inventory")
if ((count == 0)); then
  echo "image-evidence.sh: the pod list holds no running image; nothing was written." >&2
  exit 1
fi

reap() {
  local pid status=0
  wait -n -p pid "${!job_names[@]}" || status=$?
  echo "$status" >"$work/${job_names[$pid]}.status"
  unset "job_names[$pid]"
}
# The command must be the job itself, not a function, so that a kill reaches it.
launch() {
  local name=$1
  shift
  while ((${#job_names[@]} >= parallel)); do reap; done
  "$@" >"$work/$name.out" 2>"$work/$name.err" &
  job_names[$!]=$name
}
succeeded() { [[ "$(<"$work/$1.status")" == 0 ]]; }

trivy image --download-db-only --no-progress --disable-telemetry --skip-version-check
trivy_version=$(trivy version --format json)

# `memory`: the filesystem cache is one file behind an exclusive lock, so parallel scans would
# queue on it or time out.
scan() {
  launch "scan-$1" trivy image --image-src remote --platform "$platform" --cache-backend memory \
    --skip-db-update --disable-telemetry --skip-version-check --no-progress --scanners vuln --format json "$2"
}

signer_for() {
  local repository=$1 image=$2 identity='' workflow_repository='' public_file=''
  signer=null verify=()
  case $repository in
    docker.io/istio/*) public_file=istio-key-v2.pub ;;
    quay.io/jetstack/cert-manager-*) public_file=cert-manager-pubkey-2021-09-20.pem ;;
    ghcr.io/fluxcd/*-controller)
      identity='^https://github[.]com/fluxcd/gha-workflows/[.]github/workflows/controller-release[.]yaml@refs/tags/v.+$'
      workflow_repository=fluxcd/${repository##*/}
      ;;
    ghcr.io/controlplaneio-fluxcd/flux-operator)
      identity='^https://github[.]com/controlplaneio-fluxcd/flux-operator/[.]github/workflows/release[.]yaml@refs/tags/v[0-9]+[.][0-9]+[.][0-9]+$'
      ;;
    ghcr.io/controlplaneio-fluxcd/flux-operator-bootstrap)
      identity='^https://github[.]com/controlplaneio-fluxcd/terraform-kubernetes-flux-operator-bootstrap/[.]github/workflows/release[.]yaml@refs/tags/v.+$'
      ;;
    reg.kyverno.io/kyverno/* | ghcr.io/kyverno/*)
      identity='^https://github[.]com/kyverno/kyverno/[.]github/workflows/release-publish[.]yaml@refs/tags/v.+$'
      workflow_repository=kyverno/kyverno
      verify=(env COSIGN_REPOSITORY=ghcr.io/kyverno/signatures)
      ;;
    *) return 0 ;;
  esac
  verify+=(cosign verify "$image")
  if [[ -n "$public_file" ]]; then
    verify+=(--key "$script_dir/signers/$public_file" --insecure-ignore-tlog)
    [[ "$public_file" != cert-manager-* ]] || verify+=(--signature-digest-algorithm sha512)
    signer=$(jq -n --arg file "scripts/signers/$public_file" '{key: $file, transparencyLog: "skipped"}')
  else
    verify+=(--certificate-identity-regexp "$identity" --certificate-oidc-issuer "$issuer")
    [[ -z "$workflow_repository" ]] || verify+=(--certificate-github-workflow-repository "$workflow_repository")
    signer=$(jq -n --arg identity "$identity" --arg issuer "$issuer" --arg repository "$workflow_repository" \
      '{identity: $identity, issuer: $issuer} + (if $repository == "" then {} else {workflowRepository: $repository} end)')
  fi
  if [[ "$repository" == *kyverno* ]]; then
    signer=$(jq '. + {signatureRepository: "ghcr.io/kyverno/signatures"}' <<<"$signer")
  fi
}

team_images=ghcr.io/quantumdancer/k8s-hardening-test/
signers=()
while read -r n repository image aws_managed; do
  scan "$n" "$image"
  signer_for "$repository" "$image"
  signers[n]=$signer
  if ((${#verify[@]} > 0)); then
    launch "verify-$n" "${verify[@]}"
  elif [[ "$repository" != "$team_images"* && "$aws_managed" != true ]]; then
    launch "tree-$n" cosign tree "$image"
  fi
done < <(jq -r '.[] | "\(.n) \(.repository) \(.image) \(.awsManaged)"' <<<"$inventory")
while ((${#job_names[@]} > 0)); do reap; done

failures=()
last_error() { grep -v '^[[:space:]]*$' "$work/$1.err" | tail -3 | tr '\n' ' '; }
results=()
signatures=()
for ((n = 0; n < count; n++)); do
  entry=$(jq -c ".[$n]" <<<"$inventory")
  repository=$(jq -r .repository <<<"$entry")
  image=$(jq -r .image <<<"$entry")
  digest=$(jq -r .digest <<<"$entry")

  not_scanned=''
  if ! succeeded "scan-$n" || ! jq -e '.Metadata' "$work/scan-$n.out" >/dev/null 2>&1; then
    # An AWS add-on registry that refuses the workstation is listed; anything else fails the run.
    # UNAUTHORIZED and DENIED are the OCI distribution spec's error codes.
    if [[ "$(jq -r .awsManaged <<<"$entry")" == true ]] && grep -qE 'UNAUTHORIZED|DENIED|401|403' "$work/scan-$n.err"; then
      not_scanned="AWS-managed image whose registry refused the pull: $(last_error "scan-$n")"
    else
      failures+=("the scan of $image did not run: $(last_error "scan-$n")")
    fi
  fi
  if [[ -n "$not_scanned" ]]; then
    results+=("$(jq -c --arg reason "$not_scanned" '. + {notScanned: $reason}' <<<"$entry")")
  elif succeeded "scan-$n"; then
    results+=("$(jq -c --slurpfile scan "$work/scan-$n.out" '
      def per_severity: . as $v | reduce ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN") as $s
        ({}; .[$s] = ([$v[] | select(.Severity == $s)] | length));
      ($scan[0].Results // []) as $targets
      | [$targets[] | .Type as $type | .Vulnerabilities[]? | . + {type: $type}] as $found
      | . + {report: {
          os: ($scan[0].Metadata.OS // null),
          scanned: ([$targets[] | {class: .Class, type: .Type}] | unique),
          counts: ($found | per_severity),
          fixable: ([$found[] | select((.FixedVersion // "") != "")] | per_severity),
          findings: ([$found[] | select(.Severity == "CRITICAL" or .Severity == "HIGH")
            | {id: .VulnerabilityID, severity: .Severity, package: .PkgName, type,
               installed: .InstalledVersion, fixed: (.FixedVersion // null)}] | unique
            | sort_by(.severity, .id, .package, .installed))}}' <<<"$entry")")
  fi

  record=$(jq -c '{image, tags, usedBy}' <<<"$entry")
  if [[ -e "$work/verify-$n.status" ]]; then
    if ! succeeded "verify-$n"; then
      failures+=("the signature of $image did not verify: $(last_error "verify-$n")")
    elif ! jq -e --arg digest "$digest" '.[0].critical.image["docker-manifest-digest"] == $digest' "$work/verify-$n.out" >/dev/null; then
      failures+=("cosign verified a different digest than $digest for $repository")
    else
      signatures+=("$(jq -c --argjson signer "${signers[n]}" '. + {status: "verified", signer: $signer}' <<<"$record")")
    fi
  elif [[ -e "$work/tree-$n.status" ]]; then
    if ! succeeded "tree-$n"; then
      failures+=("the signature lookup of $image did not run: $(last_error "tree-$n")")
    elif ! grep -q 'No Supply Chain Security Related Artifacts found' "$work/tree-$n.out"; then
      failures+=("$image has signatures or attestations in its registry, but image-evidence.sh names no signer for it")
    else
      signatures+=("$(jq -c '. + {status: "unsigned", reason: "cosign finds no signature or attestation in the registry"}' <<<"$record")")
    fi
  elif [[ "$repository" == "$team_images"* ]]; then
    signatures+=("$(jq -c '. + {status: "team image", reason: "built by this repo: it carries attestations, not an upstream signature, and admission checks them"}' <<<"$record")")
  else
    signatures+=("$(jq -c '. + {status: "not checked", reason: "AWS-managed image: no signer is configured for the AWS add-on registry"}' <<<"$record")")
  fi
done

if ((${#failures[@]} > 0)); then
  printf 'image-evidence.sh: %s\n' "${failures[@]}" >&2
  echo "image-evidence.sh: nothing was written for the images." >&2
  exit 1
fi

# File names are not redacted by evidence_write, and an ECR repository starts with an account ID.
files=$(printf '%s\n' "${results[@]}" | jq -s '
  def slug: gsub("(?<![0-9A-Za-z])[0-9]{12}(?![0-9A-Za-z])"; "account-id") | gsub("[^A-Za-z0-9._-]"; "_");
  (group_by(.repository) | map({key: .[0].repository, value: length}) | from_entries) as $digests
  | map(. + {file: (if .report == null then null
      else (.repository | slug) + (if $digests[.repository] > 1 then "_" + .digest[7:19] else "" end) + ".json" end)})
  | sort_by(.image)')
rm -f "$evidence_root"/trivy/*.json
while read -r file n; do
  jq --argjson n "$n" '.[] | select(.n == $n) | {image} + .report' <<<"$files" | evidence_write "trivy/$file"
done < <(jq -r '.[] | select(.file) | "\(.file) \(.n)"' <<<"$files")
jq --arg platform "$platform" --argjson trivy "$trivy_version" --argjson inventory "$inventory" '
  {
    platform: $platform,
    database: ($trivy.VulnerabilityDB | {version: .Version, updatedAt: .UpdatedAt}),
    kubeSystem: (if any($inventory[].usedBy[]; startswith("kube-system/")) then "its images are listed below"
      else "no pod runs in kube-system: EKS Auto Mode runs its components outside of pods" end),
    images: map({image, tags, usedBy, file, counts: .report.counts, fixable: .report.fixable, notScanned}
      | with_entries(select(.value != null)))
  }' <<<"$files" | evidence_write trivy/images.json
printf '%s\n' "${signatures[@]}" | jq -s 'sort_by(.image)' | evidence_write cosign/platform-images.json
echo "image-evidence.sh: recorded $count images."
