#!/usr/bin/env bats
# The recordings under test/fixtures/ (how to add one: test/fixtures/README.md). A recording is a
# tool's real response, redacted, so it must hold placeholders only. These tests hold every file
# there to the rules of committed evidence, whatever the tests that replay it do.
# With no recording yet (before the first live run that is captured), they pass over nothing.

bats_require_minimum_version 1.5.0

FIXTURES="$BATS_TEST_DIRNAME/fixtures"

recordings() { find "$FIXTURES" -type f -name '*.json' | sort; }

@test "the fixtures directory and its how-to exist" {
  [[ -f "$FIXTURES/README.md" ]]
}

@test "every recording is valid JSON" {
  local file
  while IFS= read -r file; do
    jq -e . "$file" >/dev/null || { echo "not JSON: $file" >&2; return 1; }
  done < <(recordings)
}

@test "no recording holds a 12-digit run, which could be an account ID" {
  local file
  while IFS= read -r file; do
    ! grep -nP '(?<![0-9])[0-9]{12}(?![0-9])' "$file" || { echo "12-digit run in $file" >&2; return 1; }
  done < <(recordings)
}

@test "every recording passes the evidence check's placeholder rule" {
  # check:evidence reads <root>/evidence, so the fixtures stand in for it in a scratch root.
  local root="$BATS_TEST_TMPDIR/root"
  mkdir -p "$root"
  cp -r "$FIXTURES" "$root/evidence"
  run "$BATS_TEST_DIRNAME/../scripts/evidence-check.sh" "$root"
  ((status == 0))
}

@test "no recording holds a confidential value" {
  # The scan the Git hooks run, with the values file they read: untracked, so in the main worktree
  # only. A clone without it (CI) has nothing to scan against, and the hooks' own check is the
  # guard there.
  local values
  values="$(dirname "$(git rev-parse --path-format=absolute --git-common-dir)")/confidential-values"
  [[ -s "$values" ]] || skip "no confidential-values in the main worktree"
  local file
  while IFS= read -r -d '' file; do
    "$BATS_TEST_DIRNAME/../scripts/confidentiality-scan.sh" "$values" "a fixture" <"$file" || return 1
  done < <(find "$FIXTURES" -type f -print0)
}
