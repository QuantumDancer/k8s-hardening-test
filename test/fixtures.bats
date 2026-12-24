#!/usr/bin/env bats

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

@test "no recording holds a 12-digit run outside a sha256 digest, which could be an account ID" {
  local file
  while IFS= read -r file; do
    ! sed -E 's/sha256:[0-9a-f]{64}/sha256:/g' "$file" | grep -nP '(?<![0-9])[0-9]{12}(?![0-9])' ||
      { echo "12-digit run in $file" >&2; return 1; }
  done < <(recordings)
}

@test "every recording passes the evidence check's placeholder rule" {
  local root="$BATS_TEST_TMPDIR/root"
  mkdir -p "$root"
  cp -R "$FIXTURES" "$root/evidence"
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

@test "every recording has a row in the README that names it in full, and every row a recording" {
  diff <(cd "$FIXTURES" && find . -mindepth 2 -type f -printf '%P\n' | sort) \
    <(awk -F'|' '/^## Recordings$/ { on = 1 }
      on && /^\| \140/ { n = split($2, name, "\140"); for (i = 2; i <= n; i += 2) print name[i] }' "$FIXTURES/README.md" | sort)
}
