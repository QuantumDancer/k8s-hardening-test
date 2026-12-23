#!/usr/bin/env bats
bats_require_minimum_version 1.5.0

ROOT="$BATS_TEST_DIRNAME/.."
PUSH="$ROOT/scripts/image-push.sh"

setup() {
  export GITHUB_REF=refs/heads/main GITHUB_SHA=feed REPOSITORY_VISIBILITY=public
  export IMAGE_REPOSITORY=registry.example/owner/repo
  export CALLS="$BATS_TEST_TMPDIR/calls"
  : >"$CALLS"
  DIGEST=sha256:$(printf 'a%.0s' {1..64})
  OTHER=sha256:$(printf 'b%.0s' {1..64})
  export REGISTRY_DIGEST=$DIGEST

  DIR="$BATS_TEST_TMPDIR/artifacts"
  mkdir -p "$DIR/layout" "$DIR/scan" "$DIR/test"
  echo '{"result":"PASSED"}' >"$DIR/test/test-result.json"
  jq -n --arg d "$DIGEST" '{manifests: [{mediaType: "application/vnd.oci.image.manifest.v1+json", digest: $d}]}' \
    >"$DIR/layout/index.json"
  echo "$DIGEST" >"$DIR/scan/digest"

  # Stub, not recorded: only the CI run on `main` reaches GHCR. `oras resolve` prints the
  # manifest digest alone, as oras 1.4.0 did against a local registry.
  mkdir -p "$BATS_TEST_TMPDIR/bin"
  cat >"$BATS_TEST_TMPDIR/bin/oras" <<'STUB'
#!/usr/bin/env bash
echo "oras $*" >>"$CALLS"
if [[ $1 == resolve ]]; then echo "$REGISTRY_DIGEST"; else echo "Copied"; fi
STUB
  chmod +x "$BATS_TEST_TMPDIR/bin/oras"
  PATH="$BATS_TEST_TMPDIR/bin:$PATH"
}

push() { run --separate-stderr "$PUSH" "${1-payments/payments}" "$DIR" "${@:2}"; }

refused() {
  ((status != 0))
  [ -z "$output" ]
  ! grep -q '^oras cp' "$CALLS"
}

@test "pushes the scanned layout under the image's name and reports name and digest" {
  push

  ((status == 0))
  [ "$output" = "name=registry.example/owner/repo/payments/payments
digest=$DIGEST" ]
  grep -qxF "oras cp --from-oci-layout $DIR/layout@$DIGEST registry.example/owner/repo/payments/payments:sha-feed" "$CALLS"
}

@test "fails when the registry's digest differs from the scanned one" {
  REGISTRY_DIGEST=$OTHER push

  ((status != 0))
  [ -z "$output" ]
}

@test "pushes nothing when the layout does not hold the scanned digest" {
  echo "$OTHER" >"$DIR/scan/digest"
  push

  refused
}

@test "refuses every ref but main" {
  for ref in refs/heads/feature refs/tags/main refs/pull/1/merge; do
    GITHUB_REF=$ref push
    refused
  done
}

# The signing instance actions/attest picks depends on it; admission trusts the public one only.
@test "refuses when the event does not say the repository is public" {
  REPOSITORY_VISIBILITY='' push

  refused
}

@test "refuses an image that teams/images.json does not list" {
  for name in payments/other ../payments/payments 'payments/payments:main' ''; do
    push "$name"
    refused
  done
}

@test "refuses a scanned digest that is not one SHA-256 digest" {
  for digest in "$DIGEST"$'\n'"name=evil" "${DIGEST}0" "sha256:\$(id)" latest; do
    printf '%s\n' "$digest" >"$DIR/scan/digest"
    push
    refused
  done
}

@test "refuses artifacts that hold a symlink" {
  ln -s /etc/hostname "$DIR/scan/vuln.json"
  push

  refused
}

@test "for a rescan, takes an existing digest and pushes nothing" {
  rm -r "$DIR/layout"
  push payments/payments "$DIGEST"

  ((status == 0))
  [ "$output" = "name=registry.example/owner/repo/payments/payments
digest=$DIGEST" ]
  [ "$(cat "$CALLS")" = "oras resolve registry.example/owner/repo/payments/payments@$DIGEST" ]
}

@test "for a rescan, refuses a result that was scanned for another digest" {
  push payments/payments "$OTHER"

  refused
}

@test "pushes nothing when the latest scan or test attempt left no result" {
  rm "$DIR/scan/digest"
  push
  refused

  echo "$DIGEST" >"$DIR/scan/digest"
  rm "$DIR/test/test-result.json"
  push
  refused
}

@test "pushes nothing when the tests failed" {
  echo '{"result":"FAILED"}' >"$DIR/test/test-result.json"
  push

  refused
}
