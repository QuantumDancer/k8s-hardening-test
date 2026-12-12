#!/usr/bin/env bats

CHECK="$BATS_TEST_DIRNAME/../scripts/comment-ratchet.sh"

setup() {
  export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
  ROOT="$BATS_TEST_TMPDIR/tree"
  mkdir -p "$ROOT/scripts"
  git init --quiet --initial-branch=main "$ROOT"
  printf '#!/usr/bin/env bash\n# why one\n# why two\n# shellcheck disable=SC2034\n# Controls: X\necho hi\n' >"$ROOT/scripts/a.sh"
  printf 'echo plain\n' >"$ROOT/scripts/b.sh"
  printf '# a heading\n' >"$ROOT/README.md"
  git -C "$ROOT" add .
  run "$CHECK" --update "$ROOT"
  [ "$status" -eq 0 ]
  git -C "$ROOT" add .comment-baseline
}

@test "seeding counts prose comments only, ignoring pragmas, shebangs and Markdown" {
  run cat "$ROOT/.comment-baseline"
  [ "$output" = "2 scripts/a.sh" ]
}

@test "an unchanged tree passes" {
  run "$CHECK" "$ROOT"
  [ "$status" -eq 0 ]
}

@test "a new comment in a file without a baseline fails" {
  printf '# new\necho plain\n' >"$ROOT/scripts/b.sh"
  run "$CHECK" "$ROOT"
  [ "$status" -eq 1 ]
  [[ "$output" == *"scripts/b.sh: 1 prose comment lines, baseline 0"* ]]
}

@test "a deleted comment fails until the baseline is lowered" {
  printf '#!/usr/bin/env bash\n# why one\necho hi\n' >"$ROOT/scripts/a.sh"
  run "$CHECK" "$ROOT"
  [ "$status" -eq 1 ]
  [[ "$output" == *"run \`mise run comments:update\`"* ]]
  run "$CHECK" --update "$ROOT"
  [ "$status" -eq 0 ]
  run "$CHECK" "$ROOT"
  [ "$status" -eq 0 ]
}

@test "update never raises a count" {
  printf '# one\n# two\n# three\n# four\n' >"$ROOT/scripts/a.sh"
  run "$CHECK" --update "$ROOT"
  [ "$status" -eq 1 ]
  run cat "$ROOT/.comment-baseline"
  [ "$output" = "2 scripts/a.sh" ]
}
