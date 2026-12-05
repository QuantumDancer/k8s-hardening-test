#!/usr/bin/env bats
# The GitHub settings script, run as the owner runs it, with `gh` replaced by a stub on PATH. The
# stub answers the one read the script makes (the repo's rulesets) from a fixture and records every
# call, so the real repo is never touched. Tests assert the exit code, the message, and which
# writes reached the stub: they never model what GitHub does with a write.

# For `run !`, which fails the test wherever it stands, unlike a bare `!`.
bats_require_minimum_version 1.5.0

SCRIPT="$BATS_TEST_DIRNAME/../scripts/apply-github-settings.sh"
REPO="example-owner/example-repo"

setup() {
  mkdir -p "$BATS_TEST_TMPDIR/bin" "$BATS_TEST_TMPDIR/bodies"
  export GH_CALLS="$BATS_TEST_TMPDIR/calls" GH_BODIES="$BATS_TEST_TMPDIR/bodies"
  export GH_RULESETS='[]'
  : >"$GH_CALLS"

  # Each call is logged as one line of its arguments. A body passed with --input is saved under
  # its method and endpoint, so a test can read what was sent. The read of the rulesets returns
  # $GH_RULESETS, or fails when GH_FAIL_READ is set, as it does without login or admin rights.
  cat >"$BATS_TEST_TMPDIR/bin/gh" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >>"$GH_CALLS"
method=GET endpoint="" input=""
while (($#)); do
  case $1 in
    --method | -X) method=$2; shift 2 ;;
    --input) input=$2; shift 2 ;;
    api) shift ;;
    -*) shift ;;
    *) endpoint=$1; shift ;;
  esac
done
endpoint=${endpoint%%\?*}
if [[ -n "$input" ]]; then
  body="$GH_BODIES/$method-${endpoint//\//_}.json"
  if [[ "$input" == - ]]; then cat >"$body"; else cp "$input" "$body"; fi
fi
if [[ "$method" == GET && "$endpoint" == */rulesets ]]; then
  if [[ -n "${GH_FAIL_READ:-}" ]]; then
    echo "gh: Must have admin rights to Repository. (HTTP 403)" >&2
    exit 1
  fi
  printf '%s\n' "$GH_RULESETS"
fi
STUB
  chmod +x "$BATS_TEST_TMPDIR/bin/gh"
  PATH="$BATS_TEST_TMPDIR/bin:$PATH"
}

# Prints the body sent with method $1 to endpoint $2, failing when there was none.
body() {
  cat "$GH_BODIES/$1-${2//\//_}.json"
}

@test "a repo without the ruleset gets it created from the committed definition" {
  run "$SCRIPT" "$REPO"

  echo "$output"
  ((status == 0))
  diff <(jq -S . "$BATS_TEST_DIRNAME/../.github/rulesets/main.json") \
    <(body POST "repos/$REPO/rulesets" | jq -S .)
  run ! grep -q -- '--method PUT repos/[^ ]*/rulesets/' "$GH_CALLS"
}

@test "a repo with the ruleset gets it updated in place, so a second run creates no duplicate" {
  GH_RULESETS='[{"id": 41, "name": "tags", "enforcement": "active"},
    {"id": 42, "name": "main", "enforcement": "disabled"}]' run "$SCRIPT" "$REPO"

  echo "$output"
  ((status == 0))
  diff <(jq -S . "$BATS_TEST_DIRNAME/../.github/rulesets/main.json") \
    <(body PUT "repos/$REPO/rulesets/42" | jq -S .)
  run ! grep -q -- '--method POST' "$GH_CALLS"
}

@test "the repo is set to squash merges only, with secret scanning, push protection and Dependabot alerts on" {
  run "$SCRIPT" "$REPO"

  echo "$output"
  ((status == 0))
  body PATCH "repos/$REPO" | jq -e '
    .allow_squash_merge == true and .allow_merge_commit == false and .allow_rebase_merge == false
    and .squash_merge_commit_title == "PR_TITLE"
    and .security_and_analysis.secret_scanning.status == "enabled"
    and .security_and_analysis.secret_scanning_push_protection.status == "enabled"'
  grep -qx -- "api --method PUT repos/$REPO/vulnerability-alerts" "$GH_CALLS"
}

# A failed read looks like an empty list to a careless pipe, which would then create a second
# ruleset next to the existing one.
@test "a failed read of the rulesets stops the script before any write" {
  GH_FAIL_READ=1 run "$SCRIPT" "$REPO"

  echo "$output"
  ((status != 0))
  [[ "$output" == *"admin rights"* ]]
  run ! grep -q -- '--method' "$GH_CALLS"
}

@test "two rulesets of the same name stop the script before any write, naming both" {
  GH_RULESETS='[{"id": 42, "name": "main"}, {"id": 43, "name": "main"}]' run "$SCRIPT" "$REPO"

  echo "$output"
  ((status != 0))
  [[ "$output" == *"2 rulesets named \"main\""* && "$output" == *42* && "$output" == *43* ]]
  run ! grep -q -- '--method' "$GH_CALLS"
}
