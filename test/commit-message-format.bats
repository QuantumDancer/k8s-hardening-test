#!/usr/bin/env bats
# The commit-msg hook's format rules, driven by a real `git commit` in a throwaway repository, as
# in confidentiality-hooks.bats. Only the format is under test here, so the values file holds one
# fake value that no message below contains.

setup() {
  local hooks_dir
  hooks_dir="$(cd "$BATS_TEST_DIRNAME/../.githooks" && pwd)"
  export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1

  git init --quiet --initial-branch=main "$BATS_TEST_TMPDIR/repo"
  cd "$BATS_TEST_TMPDIR/repo" || return
  git config user.name "Test Author"
  git config user.email "author@example.test"
  git config core.hooksPath "$hooks_dir"
  echo "test-domain=example.test" >confidential-values
}

# Commits nothing with the message in the file $1, so each test reads as the message it checks.
commit_with_message() {
  run git commit --quiet --allow-empty --file "$1"
  echo "$output"
}

# Body prose longer than the 72-character limit.
LONG_PROSE="The pre-commit hook scans each staged file on its own, so a block names the file."

@test "a well-formed message passes: subject, blank line, wrapped body, trailer" {
  cat >msg <<'EOF'
feat(check): cross-check control citations

Scan every tracked file for control tokens and fail on a token the
matrix does not list.

    a code line indented by four spaces may run past seventy-two characters
See https://www.conventionalcommits.org/en/v1.0.0/#specification-and-the-rest-of-the-url

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
EOF
  commit_with_message msg
  ((status == 0))
}

@test "a breaking-change marker and a subject-only message pass" {
  echo "refactor(hooks)!: read the values file from the main worktree" >msg
  commit_with_message msg
  ((status == 0))
}

@test "a subject without a Conventional Commits type blocks" {
  echo "Add the cross-check" >msg
  commit_with_message msg
  ((status != 0))
  [[ "$output" == *"Conventional Commits"* ]]
}

@test "a subject over 72 characters blocks" {
  echo "docs(matrix): mark the CI supply-chain aspect of K04 as done in its notes column" >msg
  commit_with_message msg
  ((status != 0))
  [[ "$output" == *"subject is 80 characters long"* ]]
}

@test "a body line right below the subject blocks" {
  printf 'fix(check): catch spaced names\nThe pattern now allows spaces.\n' >msg
  commit_with_message msg
  ((status != 0))
  [[ "$output" == *"line 2 must be blank"* ]]
}

@test "an unwrapped body paragraph blocks, naming the line but not repeating it" {
  printf 'docs: explain the scan\n\n%s\n' "$LONG_PROSE" >msg
  commit_with_message msg
  ((status != 0))
  [[ "$output" == *"line 3 is ${#LONG_PROSE} characters long"* ]]
  [[ "$output" != *"$LONG_PROSE"* ]]
}

@test "Git's merge and autosquash subjects pass unchanged" {
  echo "Merge branch 'inc0/skeleton-ci' into inc0/46-cross-check" >msg
  commit_with_message msg
  ((status == 0))

  echo "fixup! feat(check): cross-check control citations" >msg
  commit_with_message msg
  ((status == 0))
}

@test "comment lines from the editor template are not checked" {
  # The editor writes the subject above Git's template, whose comment lines run past 72.
  GIT_EDITOR="sed -i '1i docs: add notes'" run git commit --quiet --allow-empty --verbose
  echo "$output"
  ((status == 0))
}
