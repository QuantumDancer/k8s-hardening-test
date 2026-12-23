#!/usr/bin/env bats
bats_require_minimum_version 1.5.0

VERDICT="$BATS_TEST_DIRNAME/../scripts/image-verdict.sh"

verdict() {
  NEEDS=$(jq -nc --arg ad "${ADMISSION:-skipped}" --arg wanted "${WANTED:-false}" --arg images "$2" --arg c "$1" --arg b "$3" --arg t "$4" --arg s "$5" --arg p "${6:-skipped}" \
    --arg rl "${SELECT:-skipped}" --arg rs "${RESCAN:-skipped}" --arg rp "${SIGN:-skipped}" \
    '{changes: {result: $c, outputs: {images: $images, admission: $wanted}}, admission: {result: $ad},
      build: {result: $b}, test: {result: $t}, scan: {result: $s}, publish: {result: $p},
      "rescan-select": {result: $rl}, "rescan-scan": {result: $rs}, "rescan-sign": {result: $rp}}') \
    EVENT=${EVENT:-pull_request} MODE=${MODE-} run "$VERDICT"
}

@test "passes when every job succeeded" {
  verdict success '[{"name":"a/a"}]' success success success
  ((status == 0))
}

@test "passes when no image changed and the image jobs were skipped" {
  verdict success '[]' skipped skipped skipped
  ((status == 0))
  EVENT=push verdict success '[]' skipped skipped skipped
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
  EVENT=push verdict success '[{"name":"a/a"}]' success success success success
  ((status == 0))
  for result in failure cancelled skipped; do
    EVENT=push verdict success '[{"name":"a/a"}]' success success success "$result"
    ((status != 0))
  done
}

rescan_verdict() {
  ADMISSION=${ADMISSION:-success} SELECT=$1 RESCAN=$2 SIGN=$3 EVENT=${4:-schedule} MODE=${5-} verdict skipped '' skipped skipped skipped
}

@test "a rescan passes only when every image was selected, scanned and signed" {
  rescan_verdict success success success
  ((status == 0))
  rescan_verdict success failure failure
  ((status != 0))
  rescan_verdict success success failure
  ((status != 0))
  rescan_verdict failure skipped skipped
  ((status != 0))
}

@test "a rescan that did not run, as on a dispatch of another branch, fails" {
  rescan_verdict skipped skipped skipped
  ((status != 0))
}

@test "a dispatch in rescan mode is judged as a rescan" {
  rescan_verdict success success success workflow_dispatch rescan
  ((status == 0))
  rescan_verdict success success failure workflow_dispatch rescan
  ((status != 0))
}

rebuild_verdict() {
  EVENT=workflow_dispatch MODE=rebuild verdict "$@"
}

@test "a rebuild passes only when its images were built, tested, scanned and published" {
  rebuild_verdict success '[{"name":"a/a"}]' success success success success
  ((status == 0))
  rebuild_verdict success '[{"name":"a/a"}]' success success success skipped
  ((status != 0))
  rebuild_verdict success '[{"name":"a/a"}]' success failure success success
  ((status != 0))
}

@test "a rebuild that selected nothing, as on a dispatch of another branch, fails" {
  rebuild_verdict failure '' skipped skipped skipped
  ((status != 0))
  rebuild_verdict success '[]' skipped skipped skipped
  ((status != 0))
}

@test "fails for a dispatch mode or an event it does not know" {
  for mode in '' publish 'rescan rebuild'; do
    rescan_verdict success success success workflow_dispatch "$mode"
    ((status != 0))
  done
  EVENT=release verdict success '[]' skipped skipped skipped
  ((status != 0))
}

@test "fails when a pull request or push ran a rescan job" {
  SELECT=success RESCAN=success SIGN=success verdict success '[]' skipped skipped skipped
  ((status != 0))
}

@test "a change the admission check judges passes only when that check succeeded" {
  WANTED=true ADMISSION=success verdict success '[]' skipped skipped skipped
  ((status == 0))
  for result in failure cancelled skipped; do
    WANTED=true ADMISSION=$result verdict success '[]' skipped skipped skipped
    ((status != 0))
  done
  ADMISSION=failure verdict success '[]' skipped skipped skipped
  ((status != 0))
}

@test "a rescan passes only when the admission check that follows it succeeded" {
  ADMISSION=failure rescan_verdict success success success
  ((status != 0))
}
