#!/usr/bin/env bats
bats_require_minimum_version 1.5.0

LATEST="$BATS_TEST_DIRNAME/../scripts/image-latest-attempt.sh"

# The directory `download-artifact` leaves behind for `<name>~*` with `merge-multiple`.
uploaded() {
  mkdir -p "$(dirname "$BATS_TEST_TMPDIR/$1")"
  echo "$1" >"$BATS_TEST_TMPDIR/$1"
}

@test "keeps what the latest attempt uploaded, as if it had been downloaded alone" {
  uploaded scan/2/digest
  uploaded scan/10/digest
  uploaded test/1/test-result.json
  run "$LATEST" "$BATS_TEST_TMPDIR/scan" "$BATS_TEST_TMPDIR/test"

  ((status == 0))
  [ "$(cat "$BATS_TEST_TMPDIR/scan/digest")" = scan/10/digest ]
  [ "$(ls "$BATS_TEST_TMPDIR/scan")" = digest ]
  [ "$(ls "$BATS_TEST_TMPDIR/test")" = test-result.json ]
}

@test "an earlier attempt's result is not used when the latest one left only its claim" {
  uploaded scan/1/digest
  uploaded scan/2/claimed
  run "$LATEST" "$BATS_TEST_TMPDIR/scan"

  ((status == 0))
  [ ! -e "$BATS_TEST_TMPDIR/scan/digest" ]
}

@test "fails when no attempt uploaded anything" {
  run "$LATEST" "$BATS_TEST_TMPDIR/scan"

  ((status != 0))
}

@test "follows no symlink that stands in for an attempt" {
  uploaded scan/1/digest
  uploaded elsewhere/secret
  ln -s "$BATS_TEST_TMPDIR/elsewhere" "$BATS_TEST_TMPDIR/scan/2"
  run "$LATEST" "$BATS_TEST_TMPDIR/scan"

  [ -e "$BATS_TEST_TMPDIR/elsewhere/secret" ]
  [ ! -e "$BATS_TEST_TMPDIR/scan/secret" ]
}
