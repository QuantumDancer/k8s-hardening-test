#!/usr/bin/env bats
bats_require_minimum_version 1.5.0

INTEGRATE="$BATS_TEST_DIRNAME/../scripts/integrate.sh"

setup() {
  export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
  export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.test GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.test
  git init -q --bare "$BATS_TEST_TMPDIR/remote.git"
  git init -q -b integration "$BATS_TEST_TMPDIR/work"
  cd "$BATS_TEST_TMPDIR/work" || return
  git remote add origin "$BATS_TEST_TMPDIR/remote.git"
  echo base >file
  git add file
  git commit -qm base
  git push -q origin integration
  git switch -q -c ticket
  echo ticket >ticket-file
  git add ticket-file
  git commit -qm ticket
  git switch -q integration
  export INTEGRATE_CHECK="true"
}

@test "fast-forwards, checks and pushes, with a one-line result" {
  run --separate-stderr "$INTEGRATE" ticket integration
  [ "$status" -eq 0 ]
  [[ "$output" == *"integrated ticket into integration"* ]]
  [ "$(git rev-parse integration)" = "$(git rev-parse ticket)" ]
  [ "$(git --git-dir="$BATS_TEST_TMPDIR/remote.git" rev-parse integration)" = "$(git rev-parse ticket)" ]
}

@test "refuses on another branch than the integration branch, changing nothing" {
  git switch -q ticket
  before=$(git rev-parse ticket)
  run "$INTEGRATE" ticket integration
  [ "$status" -ne 0 ]
  [[ "$output" == *"integration"* ]]
  [ "$(git rev-parse ticket)" = "$before" ]
  [ "$(git --git-dir="$BATS_TEST_TMPDIR/remote.git" rev-parse integration)" != "$before" ]
}

@test "refuses a dirty tree, changing nothing" {
  echo dirty >>file
  before=$(git rev-parse integration)
  run "$INTEGRATE" ticket integration
  [ "$status" -ne 0 ]
  [[ "$output" == *"clean"* ]]
  [ "$(git rev-parse integration)" = "$before" ]
}

@test "refuses a non-fast-forward and names the fix, changing nothing" {
  echo moved >moved-file
  git add moved-file
  git commit -qm moved
  before=$(git rev-parse integration)
  run "$INTEGRATE" ticket integration
  [ "$status" -ne 0 ]
  [[ "$output" == *"git merge integration"* ]]
  [ "$(git rev-parse integration)" = "$before" ]
  [ "$(git --git-dir="$BATS_TEST_TMPDIR/remote.git" rev-parse integration)" != "$before" ]
}

@test "a failing check does not push and prints the failing lines" {
  export INTEGRATE_CHECK='echo "ok line one"; echo "not ok 3 the broken test"; echo "ok line two"; exit 1'
  run "$INTEGRATE" ticket integration
  [ "$status" -ne 0 ]
  [[ "$output" == *"not ok 3 the broken test"* ]]
  [[ "$output" != *"ok line one"* ]]
  [ "$(git --git-dir="$BATS_TEST_TMPDIR/remote.git" rev-parse integration)" != "$(git rev-parse ticket)" ]
}

@test "a passing test whose name says fail or error is not printed as a failing line" {
  INTEGRATE_CHECK='echo "ok 1 a failing check does not push"; echo "ok 2 error handling"; echo "[check:test] not ok 3 the broken test"; exit 1' \
    run "$INTEGRATE" ticket integration
  [ "$status" -ne 0 ]
  [[ "$output" == *"not ok 3 the broken test"* ]]
  [[ "$output" != *"ok 1 a failing"* ]]
  [[ "$output" != *"ok 2 error handling"* ]]
}

@test "the default check covers what the ticket changed: check-changed from the old tip" {
  before=$(git rev-parse integration)
  unset INTEGRATE_CHECK
  mkdir -p "$BATS_TEST_TMPDIR/bin"
  # shellcheck disable=SC2016 # the stub expands them
  printf '#!/usr/bin/env bash\necho "$*" >"$BATS_TEST_TMPDIR/mise-calls"\n' >"$BATS_TEST_TMPDIR/bin/mise"
  chmod +x "$BATS_TEST_TMPDIR/bin/mise"
  PATH="$BATS_TEST_TMPDIR/bin:$PATH" run "$INTEGRATE" ticket integration
  [ "$status" -eq 0 ]
  [ "$(cat "$BATS_TEST_TMPDIR/mise-calls")" = "run check-changed $before" ]
}
