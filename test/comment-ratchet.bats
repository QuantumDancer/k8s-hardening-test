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

@test "a new comment in a file Git does not track yet fails, unless it is ignored" {
  printf '# new\necho plain\n' >"$ROOT/scripts/untracked.sh"
  run "$CHECK" "$ROOT"
  [ "$status" -eq 1 ]
  [[ "$output" == *"scripts/untracked.sh: 1 prose comment lines, baseline 0"* ]]
  echo untracked.sh >"$ROOT/.git/info/exclude"
  run "$CHECK" "$ROOT"
  [ "$status" -eq 0 ]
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

@test "a deferred-work marker without an issue fails, whatever the baseline" {
  for word in "TO""DO" "FIX""ME" "X""XX"; do
    printf '#!/usr/bin/env bash\n# why one\n# %s: later\necho hi\n' "$word" >"$ROOT/scripts/a.sh"
    run "$CHECK" "$ROOT"
    [ "$status" -eq 1 ]
    [[ "$output" == *"scripts/a.sh:3: deferred-work marker without an issue"* ]]
  done
}

@test "a trailing marker without an issue fails too" {
  printf 'echo plain // %s tidy up\n' "TO""DO" >"$ROOT/scripts/b.sh"
  run "$CHECK" "$ROOT"
  [ "$status" -eq 1 ]
  [[ "$output" == *"scripts/b.sh:1: deferred-work marker"* ]]
}

@test "a marker that cites an issue passes and does not count against the baseline" {
  printf '#!/usr/bin/env bash\n# why one\n# why two\n# %s(#92): prune old tags\necho hi\n' "TO""DO" >"$ROOT/scripts/a.sh"
  run "$CHECK" "$ROOT"
  [ "$status" -eq 0 ]
}

@test "the marker word inside a name or outside a comment passes" {
  printf 'staged=%s\necho %s\n' '"tmp.XXXXXX"' "TO""DO" >"$ROOT/scripts/b.sh"
  run "$CHECK" "$ROOT"
  [ "$status" -eq 0 ]
}

@test "a marker in an HCL block comment fails" {
  printf 'locals {\n  x = 1 /* %s: tidy */\n}\n' "TO""DO" >"$ROOT/scripts/main.tf"
  git -C "$ROOT" add scripts/main.tf
  run "$CHECK" "$ROOT"
  [ "$status" -eq 1 ]
  [[ "$output" == *"scripts/main.tf:2: deferred-work marker"* ]]
}

@test "a marker after a comment character inside a word or URL passes" {
  printf 'url="https://example.test/%s"\nanchor="#%s-list"\n' "TO""DO" "TO""DO" >"$ROOT/scripts/b.sh"
  run "$CHECK" "$ROOT"
  [ "$status" -eq 0 ]
}

@test "comment-like lines inside a heredoc body do not count" {
  # shellcheck disable=SC2016
  printf 'cat >stub <<"STUB"\n#!/usr/bin/env bash\n# stub prose\nSTUB\ncat <<-EOT\n\t# more\n\tEOT\nx=%s\n# real\n' '$(cat <<<"$y")' >"$ROOT/scripts/b.sh"
  run "$CHECK" "$ROOT"
  [ "$status" -eq 1 ]
  [[ "$output" == *"scripts/b.sh: 1 prose comment lines, baseline 0"* ]]
}

@test "prose that mentions a directive or an issue marker still counts" {
  printf '# a bare shellcheck run misses this\n# trivy: see the ignore below\n# why, and Controls: none\n# see %s(#92) for the rest\n' "TO""DO" >"$ROOT/scripts/b.sh"
  run "$CHECK" "$ROOT"
  [ "$status" -eq 1 ]
  [[ "$output" == *"scripts/b.sh: 4 prose comment lines, baseline 0"* ]]
}

@test "a heredoc operator inside quotes or never terminated does not hide comments" {
  printf "awk '/patch <<-EOT/ { n++ }' f\n# one\necho x <<EOF\n# two\n" >"$ROOT/scripts/b.sh"
  run "$CHECK" "$ROOT"
  [ "$status" -eq 1 ]
  [[ "$output" == *"scripts/b.sh: 2 prose comment lines, baseline 0"* ]]
}

@test "a renamed file keeps its baseline, before and after it is committed" {
  git -C "$ROOT" -c user.name=t -c user.email=t@example.test commit --quiet -m init
  git -C "$ROOT" mv scripts/a.sh scripts/renamed.sh
  run "$CHECK" "$ROOT"
  [ "$status" -eq 1 ]
  [[ "$output" == *"scripts/renamed.sh: renamed from scripts/a.sh"* ]]
  [[ "$output" != *"baseline 0"* ]]
  git -C "$ROOT" -c user.name=t -c user.email=t@example.test commit --quiet -m rename
  run "$CHECK" --update "$ROOT"
  [ "$status" -eq 0 ]
  run cat "$ROOT/.comment-baseline"
  [ "$output" = "2 scripts/renamed.sh" ]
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
