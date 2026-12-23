#!/usr/bin/env bats
bats_require_minimum_version 1.5.0

CHECK="$BATS_TEST_DIRNAME/../scripts/admission-check.sh"

setup() {
  export RECORDINGS="$BATS_TEST_DIRNAME/fixtures/kyverno" CALLS="$BATS_TEST_TMPDIR/calls"
  : >"$CALLS"
  export ADMISSION_CHECK_RETRY_PAUSE=0
  export IMAGE_REPOSITORY=ghcr.io/quantumdancer/k8s-hardening-test
  APP="$IMAGE_REPOSITORY/payments/payments@sha256:$(printf 'a%.0s' {1..64})"
  OTHER="$IMAGE_REPOSITORY/storefront/toolbox@sha256:$(printf 'b%.0s' {1..64})"

  mkdir -p "$BATS_TEST_TMPDIR/bin"
  cat >"$BATS_TEST_TMPDIR/bin/kyverno" <<'STUB'
#!/usr/bin/env bash
policies=()
while (($#)); do
  case $1 in
    --resource) resource=$2 && shift ;;
    *.yaml) [[ $1 == */policies/require-* ]] && policies+=("$1") ;;
  esac
  shift
done
image=$(grep -o 'sha256:[0-9a-f]*' "$resource")
cat "${policies[@]}" >"$CALLS.policies-${image:7:1}"
echo "${#policies[@]} DOCKER_CONFIG=$(cat "${DOCKER_CONFIG:?}"/* 2>/dev/null)" >>"$CALLS"
name=STUB_${image:7:1}
recording=${!name:-admitted}
echo "$image" >>"$CALLS.attempts"
[[ $recording == *-then-admitted ]] && { [[ $(grep -c "$image" "$CALLS.attempts") == 1 ]] && recording=${recording%-then-admitted} || recording=admitted; }
[[ ${policies[0]} == */require-team-image-* ]] || recording=upstream-${!name:-admitted}
# Stub, not recorded: a run that loads no policy is an error state no run has kept; hand-written.
[[ $recording == none ]] && { echo "Applying 0 policy rule(s) to 1 resource(s)..." ; exit 0; }
cat "$RECORDINGS/image-$recording.json"
STUB
  chmod +x "$BATS_TEST_TMPDIR/bin/kyverno"
  PATH="$BATS_TEST_TMPDIR/bin:$PATH"
}

check() { run --separate-stderr "$CHECK" "$@"; }

verdicts() { cut -f1-3 <<<"$output"; }

@test "admits a team image that all four policies pass, judged without the caller's registry login" {
  check "$APP"

  ((status == 0))
  [ "$output" = "admitted	$APP	-	" ]
  [ "$(cat "$CALLS")" = "4 DOCKER_CONFIG={}" ]
}

@test "prints one line per image, in the order given, and fails if any is rejected" {
  STUB_b=unattested check "$APP" "$OTHER"

  ((status == 1))
  [ "$(cut -f1,2 <<<"$output")" = "admitted	$APP
missing	$OTHER" ]
  [ "$(sed -n 2p <<<"$output" | cut -f3)" = require-team-image-provenance,require-team-image-sbom,require-team-image-test-result,require-team-image-vulnerability-scan ]
}

@test "reports an expired scan as expired, with the policy's message" {
  STUB_a=expired check "$APP"

  ((status == 1))
  [ "$(verdicts)" = "expired	$APP	require-team-image-vulnerability-scan" ]
  [[ $(cut -f4 <<<"$output") == "OWASP-K8S-2025 K04: "*"older than 0 hours"*"gh workflow run image.yml --ref main"* ]]
}

@test "reports attestations of another signer as missing" {
  STUB_a=other-signer check "$APP"

  [ "$(cut -f1 <<<"$output")" = missing ]
}

@test "reports an image the registry does not have, and one it denies, each with a verdict of its own" {
  STUB_a=no-manifest STUB_b=denied check "$APP" "$OTHER"

  ((status == 1))
  [ "$(cut -f1 <<<"$output")" = "absent
denied" ]
  [[ $output == *MANIFEST_UNKNOWN* && $output == *DENIED* ]]
  [ "$(wc -l <"$CALLS.attempts")" = 2 ]
}

@test "reports a registry or Sigstore that cannot be read as unreachable" {
  STUB_a=registry-down STUB_b=no-tuf check "$APP" "$OTHER"

  ((status == 1))
  [ "$(cut -f1 <<<"$output")" = "unreachable
unreachable" ]
  [[ $output == *"connection refused"* && $output == *"TUF"* ]]
}

@test "retries an image that an outage hid, logs the whole error, and takes the later answer" {
  STUB_a=no-tuf-then-admitted check "$APP"

  ((status == 0))
  [ "$(verdicts)" = "admitted	$APP	-" ]
  [[ $stderr == *"attempt 1 for $APP"*TUF* ]]
}

@test "gives up on an outage after three attempts, and never retries a registry's or a policy's no" {
  STUB_a=no-tuf STUB_b=unattested check "$APP" "$OTHER"

  ((status == 1))
  [ "$(grep -c "${APP#*@}" "$CALLS.attempts")" = 3 ]
  [ "$(grep -c "${OTHER#*@}" "$CALLS.attempts")" = 1 ]
}

@test "fails, judging nothing, when kyverno evaluated no policy" {
  STUB_a=none check "$APP"

  ((status == 2))
  [ -z "$output" ]
}

@test "the age limit and the signer replace the policies' own, and nothing else changes" {
  check --max-scan-age-hours 144 --signer publish.yml "$APP"

  local applied="$CALLS.policies-a"
  grep -q 'expression: "144"' "$applied"
  grep -q '/publish.yml@refs/heads/main$' "$applied"
  run ! grep -q 'publish-image.yml@' "$applied"
  [ "$(diff <(cat "$BATS_TEST_DIRNAME"/../platform/policies/require-team-image-*.yaml) "$applied" | grep -c '^>')" = 5 ]
}

@test "refuses an age limit that is not a number of hours, and an image without a digest" {
  check --max-scan-age-hours 1d "$APP"
  ((status == 2))
  check "$IMAGE_REPOSITORY/payments/payments:main"
  ((status == 2))
  [ ! -s "$CALLS" ]
}

@test "without images, judges the deployed digests and the toolbox" {
  check

  ((status == 0))
  local root="$BATS_TEST_DIRNAME/.."
  local expected
  expected=$(sed 's/:main@/@/' <(grep -rhoE "$IMAGE_REPOSITORY/[^ ]+@sha256:[0-9a-f]{64}" "$root"/teams/*/deploy "$root/teams/toolbox-image") | sort -u)
  [ "$(cut -f2 <<<"$output" | sort)" = "$expected" ]
}

@test "judges an upstream image with its signer's policy alone, in a namespace that policy selects" {
  local ztunnel
  ztunnel="docker.io/istio/ztunnel:1.32.1-distroless@sha256:$(printf 'c%.0s' {1..64})"

  check --signer publish.yml --max-scan-age-hours 0 "$ztunnel"

  ((status == 0))
  [ "$output" = "admitted	$ztunnel	-	" ]
  [ "$(cat "$CALLS")" = "1 DOCKER_CONFIG={}" ]
  grep -q '^  name: require-istio-image-signature$' "$CALLS.policies-c"
}

@test "reports an upstream image signed by another key as missing" {
  local ztunnel
  ztunnel="docker.io/istio/ztunnel@sha256:$(printf 'c%.0s' {1..64})"

  STUB_c=other-key check "$ztunnel"

  ((status == 1))
  [ "$(verdicts)" = "missing	$ztunnel	require-istio-image-signature" ]
}

@test "refuses an image no policy covers" {
  check "docker.io/curlimages/curl@sha256:$(printf 'c%.0s' {1..64})"

  ((status == 2))
  [[ $stderr == *"no image policy covers"* && -z $output ]]
  [ ! -s "$CALLS" ]
}

@test "with --platform and no images, judges every pinned upstream image" {
  check --platform

  ((status == 0))
  diff <(cut -f2 <<<"$output") <("$CHECK" --list-platform-images)
}

@test "check:policies takes a policy the networked check covers, and fails one with neither that nor fixtures" {
  local repo="$BATS_TEST_TMPDIR/repo" root="$BATS_TEST_DIRNAME/.."
  mkdir -p "$repo/mise-tasks/check" "$repo/scripts" "$repo/platform/policies" "$repo/test/policies"
  cp "$root/mise-tasks/check/policies" "$repo/mise-tasks/check/"
  cp "$CHECK" "$repo/scripts/"
  cp "$root"/platform/policies/require-*image-*.yaml "$repo/platform/policies/"
  printf '#!/usr/bin/env bash\n' >"$BATS_TEST_TMPDIR/bin/kyverno"

  run "$repo/mise-tasks/check/policies"
  ((status == 0))

  cp "$repo/platform/policies/require-team-image-sbom.yaml" "$repo/platform/policies/require-signed-images.yaml"
  run "$repo/mise-tasks/check/policies"
  ((status != 0))
  [[ $output == *"require-signed-images.yaml has no fixtures"* ]]
}

@test "judges the Flux Operator however its image is written, and not the bootstrap Job's" {
  local operator=ghcr.io/controlplaneio-fluxcd/flux-operator digest
  digest="sha256:$(printf 'c%.0s' {1..64})"

  check "$operator@$digest" "$operator:v0.64.1@$digest"
  ((status == 0))

  check "$operator-bootstrap:v0.11.0@$digest"
  ((status == 2))
  [[ $stderr == *"no image policy covers"* ]]
}
