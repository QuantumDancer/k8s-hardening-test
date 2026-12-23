#!/usr/bin/env bats
bats_require_minimum_version 1.5.0

IMAGE_TEST="$BATS_TEST_DIRNAME/../scripts/image-test.sh"
SOURCE="$BATS_TEST_DIRNAME/../teams/payments/src"
PKG=github.com/QuantumDancer/k8s-hardening-test/teams/payments/src

setup() {
  # Replays `go test -count=1 -json ./...` in teams/payments/src (test/fixtures/go/), 2026-12-23.
  mkdir -p "$BATS_TEST_TMPDIR/bin"
  cat >"$BATS_TEST_TMPDIR/bin/go" <<'STUB'
#!/usr/bin/env bash
cat "$GO_RECORDING"
exit "$GO_STATUS"
STUB
  chmod +x "$BATS_TEST_TMPDIR/bin/go"
  PATH="$BATS_TEST_TMPDIR/bin:$PATH"
  unset GITHUB_SERVER_URL GITHUB_REPOSITORY GITHUB_RUN_ID
}

run_tests() {
  GO_RECORDING="$BATS_TEST_DIRNAME/fixtures/go/$1" GO_STATUS=$2 \
    run "$IMAGE_TEST" "${3:-$SOURCE}" "$BATS_TEST_TMPDIR/layout" "$BATS_TEST_TMPDIR/predicate.json"
}

predicate() { jq -c "$1" "$BATS_TEST_TMPDIR/predicate.json"; }

@test "a passing run is attested as PASSED, naming every test and the script that ran them" {
  run_tests test-json-passed.json 0

  ((status == 0))
  [ "$(predicate .result)" = '"PASSED"' ]
  [ "$(predicate '.passedTests | sort')" = "[\"$PKG.TestAFailedIdentityCallIsLoggedAndTheServiceStaysHealthy\",\"$PKG.TestHealthAnswersOnlyReads\",\"$PKG.TestStartupLogsTheCallerIdentity\"]" ]
  [ "$(predicate '[.warnedTests, .failedTests]')" = '[[],[]]' ]
  [ "$(predicate '.configuration[0].digest.sha256')" = "\"$(sha256sum "$SOURCE/test.sh" | cut -d' ' -f1)\"" ]
  [ "$(predicate 'has("url")')" = false ]
}

@test "a failing run is attested as FAILED and fails the job" {
  run_tests test-json-failed.json 1

  ((status != 0))
  [ "$(predicate .result)" = '"FAILED"' ]
  [ "$(predicate '.failedTests | length')" = 3 ]
  [ "$(predicate '.passedTests | length')" = 0 ]
}

@test "tests that do not compile are a failed run, named by package" {
  run_tests test-json-build-failed.json 1

  ((status != 0))
  [ "$(predicate .result)" = '"FAILED"' ]
  [ "$(predicate .failedTests)" = "[\"$PKG\"]" ]
}

@test "a run in CI links to itself" {
  GITHUB_SERVER_URL=https://github.example GITHUB_REPOSITORY=example/repo GITHUB_RUN_ID=7 \
    run_tests test-json-passed.json 0

  [ "$(predicate .url)" = '"https://github.example/example/repo/actions/runs/7"' ]
}

other_image() {
  mkdir -p "$BATS_TEST_TMPDIR/other"
  printf '#!/usr/bin/env bash\nprintf "%%s\\n" %q\nexit %s\n' "$1" "$2" >"$BATS_TEST_TMPDIR/other/test.sh"
  chmod +x "$BATS_TEST_TMPDIR/other/test.sh"
}

@test "a run that reports no test is not a pass" {
  other_image '{"passed":[],"warned":[],"failed":[]}' 0
  run_tests test-json-passed.json 0 "$BATS_TEST_TMPDIR/other"

  ((status != 0))
  [ "$(predicate .result)" = '"FAILED"' ]
}

@test "a test script that dies without results is a failed run" {
  other_image '' 3
  run_tests test-json-passed.json 0 "$BATS_TEST_TMPDIR/other"

  ((status != 0))
  [ "$(predicate .result)" = '"FAILED"' ]
}
