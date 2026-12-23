#!/usr/bin/env bats
bats_require_minimum_version 1.5.0

RESCAN="$BATS_TEST_DIRNAME/../scripts/image-rescan.sh"

setup() {
  export IMAGE_REPOSITORY=registry.example/owner/repo
  export CALLS="$BATS_TEST_TMPDIR/calls"
  : >"$CALLS"
  DIGEST=sha256:$(printf 'a%.0s' {1..64})
  export COPIED=$DIGEST SCAN_EXIT=0 COPY_EXIT=0

  # Stub, not recorded: CI alone reaches GHCR. The layout index has the shape `oras cp
  # --to-oci-layout` (1.4.0) wrote from a local registry.
  mkdir -p "$BATS_TEST_TMPDIR/bin"
  cat >"$BATS_TEST_TMPDIR/bin/oras" <<'STUB'
#!/usr/bin/env bash
echo "oras $*" >>"$CALLS"
((COPY_EXIT == 0)) || exit "$COPY_EXIT"
mkdir -p "${!#}"
jq -n --arg d "$COPIED" '{manifests: [{mediaType: "application/vnd.oci.image.manifest.v1+json", digest: $d}]}' \
  >"${!#}/index.json"
STUB
  # Stub, not recorded: the script reads nothing Trivy writes, only its exit status, and a real
  # scan needs the vulnerability database, whose findings change daily.
  cat >"$BATS_TEST_TMPDIR/bin/trivy" <<'STUB'
#!/usr/bin/env bash
echo "trivy $*" >>"$CALLS"
while (($#)); do [[ $1 == --output ]] && echo '{}' >"$2"; [[ $1 == --exit-code ]] && exit "$SCAN_EXIT"; shift; done
STUB
  chmod +x "$BATS_TEST_TMPDIR/bin/oras" "$BATS_TEST_TMPDIR/bin/trivy"
  PATH="$BATS_TEST_TMPDIR/bin:$PATH"
  OUT="$BATS_TEST_TMPDIR/out"
}

rescan() { run "$RESCAN" billing/billing "${1-$DIGEST}" "$OUT"; }

@test "scans the published digest and names it in the result" {
  rescan

  ((status == 0))
  [ "$(cat "$OUT/digest")" = "$DIGEST" ]
  [ -s "$OUT/vuln.json" ]
  grep -q "^oras cp --to-oci-layout registry.example/owner/repo/billing/billing@$DIGEST " "$CALLS"
}

@test "fails when the image has a fixable HIGH or CRITICAL finding" {
  SCAN_EXIT=1 rescan

  ((status != 0))
}

@test "fails, scanning nothing, when the image cannot be pulled" {
  COPY_EXIT=1 rescan

  ((status != 0))
  run ! grep -q '^trivy' "$CALLS"
}

@test "fails for an image the selection could not name by digest, saying why" {
  run "$RESCAN" billing/billing unresolved "$OUT" "its main tag did not resolve"

  ((status != 0))
  [[ $output == *"its main tag did not resolve"* ]]
  [ ! -s "$CALLS" ]
}
