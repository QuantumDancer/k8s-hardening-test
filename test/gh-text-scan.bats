#!/usr/bin/env bats
# The Claude Code hook .claude/hooks/scan-gh-text.sh, driven as Claude Code drives it: the
# PreToolUse JSON on stdin, from a throwaway repository holding a fixture values file. Exit 2
# blocks the tool call; exit 0 lets it through.

FAKE_DOMAIN="example.test"

setup() {
  HOOK="$BATS_TEST_DIRNAME/../.claude/hooks/scan-gh-text.sh"
  export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
  git init --quiet "$BATS_TEST_TMPDIR/repo"
  cd "$BATS_TEST_TMPDIR/repo" || return
  echo "test-domain=$FAKE_DOMAIN" >confidential-values
  mkdir tmp
}

# Runs the hook on a Bash tool call with the command $1, from the test repository.
run_hook_on() {
  local input
  input=$(jq -n --arg command "$1" --arg cwd "$PWD" '{tool_name: "Bash", cwd: $cwd, tool_input: {command: $command}}')
  run "$HOOK" <<<"$input"
  echo "$output"
}

@test "a body file with a value blocks, naming the file but not the value" {
  echo "Grafana answers on grafana.$FAKE_DOMAIN." >tmp/comment.md

  run_hook_on "gh issue comment 45 --body-file tmp/comment.md"

  ((status == 2))
  [[ "$output" == *"tmp/comment.md"* && "$output" == *"<test-domain>"* ]]
  [[ "$output" != *"$FAKE_DOMAIN"* ]]
}

@test "a clean body file passes, in any of the flag's spellings" {
  echo "Grafana answers on grafana.<test-domain>." >tmp/comment.md

  run_hook_on "gh pr create --title 'docs: add notes' --body-file=tmp/comment.md"
  ((status == 0))
  run_hook_on "gh issue comment 45 -F \"tmp/comment.md\""
  ((status == 0))
}

@test "an inline title or body with a value blocks" {
  run_hook_on "gh issue create --title 'Expose grafana.$FAKE_DOMAIN' --body x"

  ((status == 2))
  [[ "$output" == *"gh command line"* ]]
}

@test "gh later in a chain is scanned too" {
  echo "grafana.$FAKE_DOMAIN" >tmp/comment.md

  run_hook_on "cd . && gh issue comment 45 --body-file tmp/comment.md"

  ((status == 2))
}

@test "a gh api field flag that names no file passes" {
  run_hook_on "gh api repos/o/r/issues -F per_page=100"

  ((status == 0))
}

@test "a command without gh passes, whatever it contains" {
  run_hook_on "grep -r $FAKE_DOMAIN tmp"

  ((status == 0))
}

@test "view --comments without --json is rewritten to the --json form, other fields kept" {
  local input
  input=$(jq -n --arg cwd "$PWD" '{tool_name: "Bash", cwd: $cwd,
    tool_input: {command: "gh issue view 30 --comments", description: "Read issue 30"}}')
  run "$HOOK" <<<"$input"
  ((status == 0))
  [[ "$(jq -r .hookSpecificOutput.updatedInput.command <<<"$output")" == "gh issue view 30 --json number,title,body,labels,comments" ]]
  [[ "$(jq -r .hookSpecificOutput.updatedInput.description <<<"$output")" == "Read issue 30" ]]
  [[ "$(jq -r '.hookSpecificOutput.permissionDecision // "none"' <<<"$output")" == none ]]

  run_hook_on "gh pr view 56 --comments --repo owner/repo"
  ((status == 0))
  [[ "$(jq -r .hookSpecificOutput.updatedInput.command <<<"$output")" == "gh pr view 56 --json number,title,body,labels,comments --repo owner/repo" ]]
}

@test "view --comments is rewritten with -R or --repo between gh and the subcommand" {
  run_hook_on "gh -R owner/repo issue view 30 --comments"
  ((status == 0))
  [[ "$(jq -r .hookSpecificOutput.updatedInput.command <<<"$output")" == *"issue view 30 --json number,title"* ]]
  run_hook_on "gh --repo owner/repo pr view 56 --comments"
  ((status == 0))
  [[ "$(jq -r .hookSpecificOutput.updatedInput.command <<<"$output")" == *"pr view 56 --json number,title"* ]]
  run_hook_on "gh --repo=owner/repo issue view 30 --comments"
  ((status == 0))
  [[ "$(jq -r .hookSpecificOutput.updatedInput.command <<<"$output")" == *"issue view 30 --json number,title"* ]]
  run_hook_on "gh -R owner/repo issue view 30 --comments --json comments"
  ((status == 0))
  [[ -z "$output" ]]
}

@test "view --comments in another spelling still blocks, naming the --json form" {
  run_hook_on "gh issue view 30 --comments=true"
  ((status == 2))
  [[ "$output" == *"--json number,title,body,labels,comments"* ]]
}

@test "view --comments beside anything but plain words is never rewritten" {
  # A rewrite there could change text another call publishes. Such a command is blocked, or, when
  # its `--comments` is no bare token (`--comments;`), let through unchanged as before the rewrite.
  local command
  for command in \
    "gh issue view 30 --comments; gh issue comment 30 --body 'see --comments'" \
    "gh issue view 30 --comments | head" \
    "gh issue view 30 --comments && echo --comments" \
    $'gh issue view 30 --comments\ngh issue comment 30 --body done --comments' \
    "gh -R 'owner/repo;x' issue view 30 --comments" \
    "gh -R owner/repo;echo issue view 30 --comments" \
    "jq -n '\"gh issue view 30 --comments\"'"; do
    run_hook_on "$command"
    [[ "$output" != *updatedInput* ]]
  done
  run_hook_on "gh issue view 30 --comments | head"
  ((status == 2))
}

@test "a view chained with a publishing call is blocked, and its body still scanned" {
  echo "Grafana answers on grafana.$FAKE_DOMAIN." >tmp/comment.md
  run_hook_on "gh issue view 30 --comments --json title; gh issue comment 30 --body-file tmp/comment.md"
  ((status == 2))
  [[ "$output" == *"tmp/comment.md"* ]]
}

@test "view with --json, or without --comments, passes" {
  run_hook_on "gh issue view 30 --json comments"
  ((status == 0))
  run_hook_on "gh issue view 30 --comments --json comments"
  ((status == 0))
  run_hook_on "gh issue view 30"
  ((status == 0))
}

@test "--comments outside gh view passes" {
  run_hook_on "grep -r -- --comments docs"
  ((status == 0))
  run_hook_on "gh issue list --search comments"
  ((status == 0))
}

@test "a missing values file blocks every gh command" {
  rm confidential-values

  run_hook_on "gh issue view 45"

  ((status == 2))
  [[ "$output" == *"confidential-values is missing"* ]]
}
