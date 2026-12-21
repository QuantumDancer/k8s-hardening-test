#!/usr/bin/env bats
# Packs a team's deploy directory the way publish.yml does, into an OCI image layout instead of
# GHCR, so the same script runs offline.

PUSH="$BATS_TEST_DIRNAME/../scripts/push-team-artifact.sh"
EPOCH=1766318400

setup() {
  mkdir -p "$BATS_TEST_TMPDIR/deploy/sub"
  printf 'kind: ServiceAccount\n' >"$BATS_TEST_TMPDIR/deploy/serviceaccount.yaml"
  printf 'data: 1\n' >"$BATS_TEST_TMPDIR/deploy/sub/config.yaml"
}

push() {
  local layout=$1
  "$PUSH" "$BATS_TEST_TMPDIR/deploy" "$layout:sha-abc" \
    "main@sha256:$(printf 'a%.0s' {1..64})" https://github.com/example/repo "$EPOCH" --oci-layout
}

layer_digest() {
  local layout=$1 manifest
  manifest=$(jq -r '.manifests[0].digest | sub("sha256:"; "")' "$layout/index.json")
  jq -r '.layers[0].digest | sub("sha256:"; "")' "$layout/blobs/sha256/$manifest"
}

manifest_of() {
  local layout=$1
  jq -r '.manifests[0].digest | sub("sha256:"; "")' "$layout/index.json" |
    xargs -I{} cat "$layout/blobs/sha256/{}"
}

@test "packing the same directory twice gives the same artifact digest" {
  run push "$BATS_TEST_TMPDIR/one"
  [ "$status" -eq 0 ]
  first=$output
  # A later mtime on a file must not change the bytes.
  touch -d '2030-01-01' "$BATS_TEST_TMPDIR/deploy/serviceaccount.yaml"
  run push "$BATS_TEST_TMPDIR/two"
  [ "$status" -eq 0 ]
  [[ "$first" =~ ^sha256:[0-9a-f]{64}$ ]]
  [ "$output" = "$first" ]
}

@test "a changed file gives another digest" {
  run push "$BATS_TEST_TMPDIR/one"
  first=$output
  printf 'data: 2\n' >"$BATS_TEST_TMPDIR/deploy/sub/config.yaml"
  run push "$BATS_TEST_TMPDIR/two"
  [ "$output" != "$first" ]
}

@test "the layer is standard tar+gzip and its root is the directory's content" {
  push "$BATS_TEST_TMPDIR/layout" >/dev/null
  [ "$(manifest_of "$BATS_TEST_TMPDIR/layout" | jq -r '.layers[0].mediaType')" = application/vnd.oci.image.layer.v1.tar+gzip ]
  run tar -tzf "$BATS_TEST_TMPDIR/layout/blobs/sha256/$(layer_digest "$BATS_TEST_TMPDIR/layout")"
  [ "$status" -eq 0 ]
  [[ "$output" == *"./serviceaccount.yaml"* ]]
  [[ "$output" == *"./sub/config.yaml"* ]]
  [[ "$output" != *"deploy/"* ]]
}

@test "the manifest records the commit time, the revision and the source" {
  push "$BATS_TEST_TMPDIR/layout" >/dev/null
  annotations=$(manifest_of "$BATS_TEST_TMPDIR/layout" | jq -c '.annotations')
  [ "$(jq -r '."org.opencontainers.image.created"' <<<"$annotations")" = "$(date -u -d "@$EPOCH" +%Y-%m-%dT%H:%M:%SZ)" ]
  [ "$(jq -r '."org.opencontainers.image.revision"' <<<"$annotations")" = "main@sha256:$(printf 'a%.0s' {1..64})" ]
  [ "$(jq -r '."org.opencontainers.image.source"' <<<"$annotations")" = https://github.com/example/repo ]
}

@test "a missing directory is refused" {
  run "$PUSH" "$BATS_TEST_TMPDIR/nope" "$BATS_TEST_TMPDIR/l:t" rev src "$EPOCH" --oci-layout
  [ "$status" -ne 0 ]
}
