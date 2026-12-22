#!/usr/bin/env bats
bats_require_minimum_version 1.5.0

AFFECTED="$BATS_TEST_DIRNAME/../scripts/affected-tests.sh"

# shellcheck disable=SC2016 # the written files hold the variables, unexpanded
setup() {
  export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
  git init -q "$BATS_TEST_TMPDIR/repo"
  cd "$BATS_TEST_TMPDIR/repo" || return
  mkdir -p scripts test/fixtures/kubectl test/policies/no-root platform/orders platform/billing infra/modules/{queue,store}
  echo 'echo lib' >scripts/orders-lib.sh
  echo 'source "$script_dir/orders-lib.sh"' >scripts/ship.sh
  echo 'echo report' >scripts/report.sh
  touch platform/orders/quota.yaml platform/billing/quota.yaml infra/modules/{queue,store}/main.tf
  touch test/fixtures/kubectl/get-orders.json test/policies/no-root/pod.yaml README.md
  echo 'run "$BATS_TEST_DIRNAME/../scripts/ship.sh"; fixture get-orders' >test/ship.bats
  echo 'run "$BATS_TEST_DIRNAME/../scripts/report.sh"' >test/report.bats
  echo 'run kubectl kustomize platform/orders' >test/orders.bats
  echo 'grep -q name infra/modules/queue/main.tf' >test/queue.bats
  commit
}

commit() { git add -A && git -c user.name=t -c user.email=t@example.test commit -qm change; }

affected_by() {
  echo changed >>"$1"
  run --separate-stderr "$AFFECTED"
  ((status == 0))
}

@test "a changed script selects the tests that name it" {
  affected_by scripts/report.sh
  [[ "$output" == test/report.bats ]]
}

@test "a changed library selects the tests of the scripts that use it" {
  affected_by scripts/orders-lib.sh
  [[ "$output" == test/ship.bats ]]
}

@test "a changed script selects the tests whose shared harness runs it" {
  # shellcheck disable=SC2016 # the written files hold the variables, unexpanded
  echo 'run "$BATS_TEST_DIRNAME/../scripts/report.sh"' >test/report-harness.sh
  # shellcheck disable=SC2016 # as above
  echo 'source "$BATS_TEST_DIRNAME/report-harness.sh"' >test/report.bats
  commit
  affected_by scripts/report.sh
  [[ "$output" == test/report.bats ]]
}

@test "a changed manifest selects the tests that render its directory, not its neighbour's" {
  affected_by platform/orders/quota.yaml
  [[ "$output" == test/orders.bats ]]
  git checkout -q .
  affected_by platform/billing/quota.yaml
  [[ -z "$output" ]]
}

@test "a test that loops over every directory is selected by a change in any of them" {
  echo 'for layer in platform/*/; do render; done' >test/layers.bats
  commit
  affected_by platform/billing/quota.yaml
  [[ "$output" == test/layers.bats ]]
}

@test "a changed module does not select the test of a sibling module" {
  affected_by infra/modules/store/main.tf
  [[ -z "$output" ]]
}

@test "changed, untracked and fixture files each select their tests" {
  echo '# new' >test/new.bats
  affected_by test/fixtures/kubectl/get-orders.json
  [[ "$output" == $'test/new.bats\ntest/ship.bats' ]]
}

@test "a deleted test is not selected, and policy fixtures are left to check:policies" {
  rm test/report.bats
  affected_by test/policies/no-root/pod.yaml
  [[ -z "$output" ]]
}

@test "a base selects what was committed since it" {
  echo changed >>scripts/report.sh
  commit
  run "$AFFECTED" HEAD^
  ((status == 0))
  [[ "$output" == test/report.bats ]]
}

@test "nothing changed is an error, not a pass that tested nothing" {
  run "$AFFECTED"
  ((status == 2))
  [[ "$output" == *"nothing changed since HEAD"* ]]
}

@test "an unknown base is an error" {
  run "$AFFECTED" no-such-commit
  ((status != 0))
}
