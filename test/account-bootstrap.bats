#!/usr/bin/env bats
# The `account-bootstrap` task, run as `mise run account-bootstrap` runs it. `terragrunt` is a stub
# on PATH that records its arguments and working directory, so no unit is planned or applied.
# Tests assert what the task asks Terragrunt for: which command, without prompts, over which units.
# The units' dependency order is Terragrunt's job and is proven by the closing gate, not here.

bats_require_minimum_version 1.5.0

SCRIPT="$BATS_TEST_DIRNAME/../mise-tasks/account-bootstrap"

setup() {
  mkdir -p "$BATS_TEST_TMPDIR/bin"
  export TERRAGRUNT_CALLS="$BATS_TEST_TMPDIR/calls"
  : >"$TERRAGRUNT_CALLS"
  cat >"$BATS_TEST_TMPDIR/bin/terragrunt" <<'STUB'
#!/usr/bin/env bash
printf '%s|%s\n' "$PWD" "$*" >>"$TERRAGRUNT_CALLS"
exit "${STUB_EXIT:-0}"
STUB
  chmod +x "$BATS_TEST_TMPDIR/bin/terragrunt"
  PATH="$BATS_TEST_TMPDIR/bin:$PATH"
}

# The one recorded call, as "<working dir>|<arguments>".
call() { cat "$TERRAGRUNT_CALLS"; }

@test "applies every unit of the run, non-interactively, in one Terragrunt run" {
  run "$SCRIPT"
  ((status == 0))
  [[ "$(wc -l <"$TERRAGRUNT_CALLS")" -eq 1 ]]
  [[ "$(call)" == *"run --all"* ]]
  [[ "$(call)" == *"--non-interactive"* ]]
  [[ "$(call)" == *"-- apply" ]]
}

@test "runs from infra/ and selects only the standing units under the _global folders" {
  run "$SCRIPT"
  [[ "$(call)" == "$(realpath "$BATS_TEST_DIRNAME/../infra")|"* ]]
  [[ "$(call)" == *"--filter ./*/_global/*"* ]]
}

@test "re-plans with plan, passing its flags through" {
  run "$SCRIPT" plan -detailed-exitcode
  ((status == 0))
  [[ "$(call)" == *"-- plan -detailed-exitcode" ]]
}

@test "refuses destroy, so a session never destroys the identities by accident" {
  run "$SCRIPT" destroy
  ((status != 0))
  [[ "$output" == *"apply"* && "$output" == *"plan"* ]]
  [[ ! -s "$TERRAGRUNT_CALLS" ]]
}

@test "refuses any other command, and flags on apply" {
  run "$SCRIPT" import
  ((status != 0))
  run "$SCRIPT" apply -destroy
  ((status != 0))
  [[ ! -s "$TERRAGRUNT_CALLS" ]]
}

@test "fails when Terragrunt fails" {
  STUB_EXIT=3 run "$SCRIPT"
  ((status == 3))
}
