#!/usr/bin/env bats
# The repo-level .shellcheckrc makes a bare `shellcheck <script>`, as agents and the owner run it,
# agree with `mise run check:shell`: sourced files are followed, so the session library's
# variables are known and no SC1091 or SC2154 is reported for them.

setup() {
  cd "$BATS_TEST_DIRNAME/.." || return 1
}

@test "bare shellcheck on a script that sources the session library is clean" {
  run shellcheck scripts/start.sh
  [ "$status" -eq 0 ]
  [[ "$output" != *SC1091* ]]
}
