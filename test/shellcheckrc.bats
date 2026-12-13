#!/usr/bin/env bats

setup() {
  cd "$BATS_TEST_DIRNAME/.." || return 1
}

@test "bare shellcheck on a script that sources the session library is clean" {
  run shellcheck scripts/start.sh
  [ "$status" -eq 0 ]
  [[ "$output" != *SC1091* ]]
}
