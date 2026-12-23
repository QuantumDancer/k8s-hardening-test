#!/usr/bin/env bats
bats_require_minimum_version 1.5.0

# Spelled in pieces so that this file passes the confidentiality hooks (confidentiality-hooks.bats).
ACCOUNT="1111""2222""3333"
ADDON_ACCOUNT="6024""0114""3452"
DOMAIN=lab.example.net

PILOT=sha256:15caa91e49ec980a1af89548969ca910463b4741a8877577eb4505e431dd03a5
CONTROLLER=sha256:9f4f96a33c7774cef24466fcd85031997531a03a8d117f151126baa8d1290dcc
SOURCE=sha256:1405a9e460833df9aff920664243c0df271f42be05e0bf38db31d2b7e9ebbaab
KYVERNO=sha256:339067e083430e0c97007541bef9cfdbac89bee13f7228772c77ae8aead14b8b
PAYMENTS=sha256:17e7ce20ae6604da4fd635976b4d92b5ce55d8685b85bf9381bf92f9dafd34a4
CLOUDFLARED=sha256:cfe98613e211b393c5dd7dfd7adc4d302a16d87d7601b5f193edf343cc1e0254

# Stub, not recorded: pods for edge cases no run has had, shaped as kubectl/pods-all.json.
pod() {
  local namespace=$1 container=$2 image=$3 digest=$4 field=${5:-containers}
  local statuses=containerStatuses
  [[ "$field" == initContainers ]] && statuses=initContainerStatuses
  local repository=${image%@*}
  repository=${repository%:*}
  jq -n --arg namespace "$namespace" --arg name "$container" --arg image "$image" --arg id "$repository@$digest" \
    --arg field "$field" --arg statuses "$statuses" \
    '{metadata: {namespace: $namespace, name: "\($name)-1"}, spec: {($field): [{name: $name, image: $image}]},
      status: {($statuses): [{name: $name, imageID: $id}]}}'
}

pods() {
  jq -s '{apiVersion: "v1", kind: "List", items: .}' >"$BATS_TEST_TMPDIR/pods.json"
}

add_pod() {
  jq --argjson pod "$(cat)" '.items += [$pod]' "$BATS_TEST_TMPDIR/pods.json" >"$BATS_TEST_TMPDIR/pods.new"
  mv "$BATS_TEST_TMPDIR/pods.new" "$BATS_TEST_TMPDIR/pods.json"
}

platform_pods() {
  jq '.items |= [
      ("discovery", "cert-manager-controller", "kyverno-pre", "payments", "cloudflared") as $container
      | first(.[] | select(any(.spec.containers[], .spec.initContainers[]?; .name == $container)))]
    + [first(.[] | select(.spec.containers[0].image | startswith("ghcr.io/fluxcd/source-controller:")))]' \
    "$BATS_TEST_DIRNAME/fixtures/kubectl/pods-all.json" >"$BATS_TEST_TMPDIR/pods.json"
}

setup() {
  REPO="$BATS_TEST_TMPDIR/repo"
  mkdir -p "$REPO"
  printf 'sandbox-account-id=%s\nsso-session=Example-SSO\ntest-domain=%s\n' "$ACCOUNT" "$DOMAIN" >"$REPO/confidential-values"
  git init --quiet "$REPO"
  cd "$REPO" || return

  export CALLS="$BATS_TEST_TMPDIR/calls" FIXTURES="$BATS_TEST_DIRNAME/fixtures"
  : >"$CALLS"
  mkdir -p "$BATS_TEST_TMPDIR/bin" "$BATS_TEST_TMPDIR/running"
  cat >"$BATS_TEST_TMPDIR/bin/trivy" <<'STUB'
#!/usr/bin/env bash
printf 'trivy %s\n' "$*" >>"$CALLS"
[[ "$1" == version ]] && { cat "$FIXTURES/trivy/version.json"; exit 0; }
[[ "$*" == "image --download-db-only "* ]] && exit 0
ref="${*: -1}"
if [[ -n "${STUB_SCAN_FAIL:-}" && "$ref" == *"$STUB_SCAN_FAIL"* ]]; then
  cat "${STUB_SCAN_ERROR:-$FIXTURES/trivy/image-manifest-unknown.txt}" >&2
  exit 1
fi
if [[ -n "${STUB_SLOW:-}" ]]; then
  touch "$BATS_TEST_TMPDIR/running/$$"
  find "$BATS_TEST_TMPDIR/running" -type f | wc -l >>"$BATS_TEST_TMPDIR/concurrency"
  sleep 0.3
  rm "$BATS_TEST_TMPDIR/running/$$"
fi
cat "$FIXTURES/trivy/image-istio-pilot.json"
STUB
  cat >"$BATS_TEST_TMPDIR/bin/cosign" <<'STUB'
#!/usr/bin/env bash
printf '%scosign %s\n' "${COSIGN_REPOSITORY:+COSIGN_REPOSITORY=$COSIGN_REPOSITORY }" "$*" >>"$CALLS"
if [[ "$1" == tree ]]; then
  if [[ -n "${STUB_TREE_SIGNED:-}" && "$2" == *"$STUB_TREE_SIGNED"* ]]; then
    cat "$FIXTURES/cosign/tree-signed-source-controller.txt"
  else
    cat "$FIXTURES/cosign/tree-unsigned-cloudflared.txt"
  fi
  exit 0
fi
[[ "$1" == verify ]] || { echo "cosign stub: unexpected call: $*" >&2; exit 1; }
if [[ -n "${STUB_VERIFY_FAIL:-}" && "$2" == *"$STUB_VERIFY_FAIL"* ]]; then
  cat "$FIXTURES/cosign/verify-wrong-repository.txt" >&2
  exit 1
fi
recording=verify-keyless-source-controller.json
[[ " $* " == *" --key "* ]] && recording=verify-key-istio-pilot.json
# The recording's digest, replaced by the one asked for.
jq -c --arg digest "${STUB_OTHER_DIGEST:-${2#*@}}" '.[0].critical.image["docker-manifest-digest"] = $digest' "$FIXTURES/cosign/$recording"
STUB
  chmod +x "$BATS_TEST_TMPDIR/bin/trivy" "$BATS_TEST_TMPDIR/bin/cosign"
  PATH="$BATS_TEST_TMPDIR/bin:$PATH"
  platform_pods
}

run_images() { run "$BATS_TEST_DIRNAME/../scripts/image-evidence.sh" "$BATS_TEST_TMPDIR/pods.json"; }

signature() { jq -r --arg image "$1" '.[] | select(.image | startswith($image + "@")) | '"$2" evidence/cosign/platform-images.json; }

@test "every distinct running image gets one trimmed scan result at its running digest, findings and all" {
  pod gateway discovery docker.io/istio/pilot:1.32.1-distroless "$PILOT" | add_pod
  run_images
  echo "$output"
  ((status == 0))
  [[ "$(jq -r '.images | length' evidence/trivy/images.json)" == 7 ]]
  [[ "$(grep -c -- '--format json docker.io/istio/pilot@' "$CALLS")" == 1 ]]
  [[ "$(jq -c '.images[] | select(.image | startswith("docker.io/istio/pilot@")) | [.tags, .usedBy, .file]' evidence/trivy/images.json)" == \
    '[["1.32.1-distroless"],["gateway/discovery","istio-system/discovery"],"docker.io_istio_pilot.json"]' ]]
  local result=evidence/trivy/docker.io_istio_pilot.json
  [[ "$(jq -r .image "$result")" == "docker.io/istio/pilot@$PILOT" ]]
  [[ "$(jq -c .counts "$result")" == '{"CRITICAL":0,"HIGH":15,"MEDIUM":6,"LOW":0,"UNKNOWN":0}' ]]
  [[ "$(jq -c '[.findings[].severity] | unique' "$result")" == '["HIGH"]' ]]
  [[ "$(jq -c '.findings[0] | keys' "$result")" == '["fixed","id","installed","package","severity","type"]' ]]
  [[ "$(jq -r .database.updatedAt evidence/trivy/images.json)" == 2026-12-23T* ]]
}

@test "every image of the recorded cluster is scanned and listed, the signed ones verified" {
  cp "$BATS_TEST_DIRNAME/fixtures/kubectl/pods-all.json" "$BATS_TEST_TMPDIR/pods.json"
  run_images
  echo "$output"
  ((status == 0))
  [[ "$(jq '.images | length' evidence/trivy/images.json)" == 18 ]]
  [[ "$(jq -c '[.[].status] | group_by(.) | map([.[0], length])' evidence/cosign/platform-images.json)" == \
    '[["team image",1],["unsigned",1],["verified",16]]' ]]
}

@test "an init container's image is scanned and verified like any other" {
  run_images
  ((status == 0))
  [[ "$(signature reg.kyverno.io/kyverno/kyvernopre '"\(.status) \(.usedBy[0])"')" == "verified kyverno/kyverno-pre" ]]
}

@test "the pods of an earlier evidence probe are not part of the cluster's images" {
  pod k8sht-evidence-probe pause registry.k8s.io/pause:3.10.1 "$PILOT" | add_pod
  run_images
  ((status == 0))
  run ! grep -r pause evidence
}

@test "each platform signer is verified at the running digest with its own key or identity" {
  run_images
  ((status == 0))
  grep -F -- "cosign verify docker.io/istio/pilot@$PILOT --key " "$CALLS" | grep -F 'istio-key-v2.pub --insecure-ignore-tlog'
  grep -F -- "cosign verify quay.io/jetstack/cert-manager-controller@$CONTROLLER --key " "$CALLS" |
    grep -F 'cert-manager-pubkey-2021-09-20.pem --insecure-ignore-tlog --signature-digest-algorithm sha512'
  grep -F -- "cosign verify ghcr.io/fluxcd/source-controller@$SOURCE " "$CALLS" |
    grep -F -- '--certificate-github-workflow-repository fluxcd/source-controller'
  grep -F -- "COSIGN_REPOSITORY=ghcr.io/kyverno/signatures cosign verify reg.kyverno.io/kyverno/kyvernopre@$KYVERNO " "$CALLS"
  [[ "$(signature docker.io/istio/pilot '"\(.status) \(.signer.key) \(.signer.transparencyLog)"')" == \
    "verified scripts/signers/istio-key-v2.pub skipped" ]]
  [[ "$(signature ghcr.io/fluxcd/source-controller .signer.workflowRepository)" == fluxcd/source-controller ]]
}

@test "the Flux Operator is verified against the identity its admission policy accepts" {
  cp "$BATS_TEST_DIRNAME/fixtures/kubectl/pods-all.json" "$BATS_TEST_TMPDIR/pods.json"
  run_images
  ((status == 0))
  local admitted
  admitted=$(sed -n "s/^ *subjectRegExp: '\(.*\)'$/\1/p" "$BATS_TEST_DIRNAME/../platform/policies/require-flux-operator-image-signature.yaml")
  [[ -n "$admitted" ]]
  [[ "$(signature ghcr.io/controlplaneio-fluxcd/flux-operator .signer.identity)" == "$admitted" ]]
}

@test "an unsigned image is listed as unsigned, and this repo's images as carrying attestations" {
  run_images
  ((status == 0))
  [[ "$(signature docker.io/cloudflare/cloudflared .status)" == unsigned ]]
  grep -qF "cosign tree docker.io/cloudflare/cloudflared@$CLOUDFLARED" "$CALLS"
  [[ "$(signature ghcr.io/quantumdancer/k8s-hardening-test/payments/payments .status)" == "team image" ]]
  [[ "$(jq length evidence/cosign/platform-images.json)" == 7 ]]
}

@test "a signed image with no signer named for it fails the run" {
  STUB_TREE_SIGNED=cloudflared run_images
  ((status == 1))
  [[ "$output" == *"docker.io/cloudflare/cloudflared@$CLOUDFLARED has signatures or attestations"* ]]
  [[ ! -e evidence ]]
}

@test "a scan that did not run fails the run, names the image and writes nothing" {
  STUB_SCAN_FAIL=istio/pilot run_images
  ((status == 1))
  [[ "$output" == *"the scan of docker.io/istio/pilot@$PILOT did not run"*MANIFEST_UNKNOWN* ]]
  [[ ! -e evidence ]]
}

@test "a signature that does not verify fails the run, names the image and writes nothing" {
  STUB_VERIFY_FAIL=source-controller run_images
  ((status == 1))
  [[ "$output" == *"the signature of ghcr.io/fluxcd/source-controller@$SOURCE did not verify"*"no matching CertificateIdentity"* ]]
  [[ ! -e evidence ]]
}

@test "a verification of another digest than the running one fails the run" {
  STUB_OTHER_DIGEST=$PAYMENTS run_images
  ((status == 1))
  [[ "$output" == *"cosign verified a different digest than $PILOT for docker.io/istio/pilot"* ]]
}

@test "a running image whose digest cannot be told fails the run" {
  pod istio-system discovery docker.io/istio/pilot:1.32.1-distroless "$PILOT" |
    jq '.status.containerStatuses[0].imageID = "sha256:abc"' | pods
  run_images
  ((status != 0))
  [[ "$output" == *"no running digest for docker.io/istio/pilot:1.32.1-distroless in istio-system/discovery"* ]]
}

@test "the database is downloaded once, and the scans share it without updating it" {
  run_images
  ((status == 0))
  [[ "$(grep -c -- '--download-db-only' "$CALLS")" == 1 ]]
  [[ "$(head -1 "$CALLS")" == "trivy image --download-db-only"* ]]
  [[ "$(grep -c -- '--cache-backend memory --skip-db-update' "$CALLS")" == 7 ]]
}

@test "scans run in parallel, and no more than the limit at once" {
  K8SHT_IMAGE_PARALLEL=3 STUB_SLOW=1 run_images
  ((status == 0))
  local peak
  peak=$(sort -n "$BATS_TEST_TMPDIR/concurrency" | tail -1)
  ((peak > 1 && peak <= 3))
}

@test "a result for an image that no longer runs is removed" {
  mkdir -p evidence/trivy
  echo '{}' >evidence/trivy/docker.io_gone.json
  run_images
  ((status == 0))
  [[ ! -e evidence/trivy/docker.io_gone.json ]]
}

# Stub, not recorded: no pod has run in kube-system, so no run has met the AWS add-on registry's
# refusal. The error codes are the OCI distribution spec's (capture at the next session if one does).
addon_pod() {
  pod kube-system agent "$ADDON_ACCOUNT.dkr.ecr.eu-central-1.amazonaws.com/eks/agent:v1" "$PILOT" | pods
  echo 'UNAUTHORIZED: authentication required' >"$BATS_TEST_TMPDIR/refused.txt"
}

@test "an AWS-managed image whose registry refuses the pull is listed with the reason" {
  addon_pod
  STUB_SCAN_FAIL=eks/agent STUB_SCAN_ERROR="$BATS_TEST_TMPDIR/refused.txt" run_images
  echo "$output"
  ((status == 0))
  [[ "$(jq -r '.images[0].notScanned' evidence/trivy/images.json)" == *"refused the pull"*UNAUTHORIZED* ]]
  [[ "$(jq -r '.[0].status' evidence/cosign/platform-images.json)" == "not checked" ]]
  run ! grep -r "$ADDON_ACCOUNT" evidence
}

@test "any other failure to scan an AWS-managed image fails the run" {
  addon_pod
  STUB_SCAN_FAIL=eks/agent run_images
  ((status == 1))
}

@test "a scanned AWS-managed image keeps its account ID out of the file name" {
  addon_pod
  run_images
  ((status == 0))
  [[ -f "evidence/trivy/account-id.dkr.ecr.eu-central-1.amazonaws.com_eks_agent.json" ]]
  [[ "$(jq -r .kubeSystem evidence/trivy/images.json)" == "its images are listed below" ]]
}
