#!/usr/bin/env bats
bats_require_minimum_version 1.5.0

VERDICT="$BATS_TEST_DIRNAME/../scripts/image-verdict.sh"

verdict() {
  NEEDS=$(jq -nc --arg images "$2" --arg c "$1" --arg b "$3" --arg t "$4" --arg s "$5" --arg p "${6:-skipped}" \
    '{changes: {result: $c, outputs: {images: $images}},
      build: {result: $b}, test: {result: $t}, scan: {result: $s}, publish: {result: $p}}') \
    PUBLISHES=${PUBLISHES:-false} run "$VERDICT"
}

@test "passes when every job succeeded" {
  verdict success '[{"name":"a/a"}]' success success success
  ((status == 0))
}

@test "passes when no image changed and the image jobs were skipped" {
  verdict success '[]' skipped skipped skipped
  ((status == 0))
  PUBLISHES=true verdict success '[]' skipped skipped skipped
  ((status == 0))
}

@test "fails when a test or a scan failed" {
  verdict success '[{"name":"a/a"}]' success failure success
  ((status != 0))
  verdict success '[{"name":"a/a"}]' success success failure
  ((status != 0))
}

@test "fails when the jobs of a changed image were skipped or cancelled" {
  verdict success '[{"name":"a/a"}]' failure skipped skipped
  ((status != 0))
  verdict success '[{"name":"a/a"}]' skipped skipped skipped
  ((status != 0))
  verdict success '[{"name":"a/a"}]' success cancelled success
  ((status != 0))
}

@test "fails when the changed images could not be told" {
  verdict failure '' skipped skipped skipped
  ((status != 0))
}

@test "on a run that publishes, passes only when the changed images were published" {
  PUBLISHES=true verdict success '[{"name":"a/a"}]' success success success success
  ((status == 0))
  for result in failure cancelled skipped; do
    PUBLISHES=true verdict success '[{"name":"a/a"}]' success success success "$result"
    ((status != 0))
  done
}
