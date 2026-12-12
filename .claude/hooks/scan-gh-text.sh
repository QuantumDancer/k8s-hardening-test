#!/usr/bin/env bash
# Claude Code PreToolUse hook on Bash: blocks a `gh` command whose text would publish a
# confidential value to GitHub, and steers `gh ... view --comments` to the `--json` form. The Git hooks only see commits; issue and PR titles, bodies and
# comments reach the public repo through `gh` alone. Scans the command line itself (inline
# `--title`, `--body`) and every file it names with `--body-file` or `-F`, since agents write
# bodies to tmp/ first. Exit 2 blocks the call and hands stderr to the agent; anything else lets
# the normal permission flow decide, with the command rewritten if stdout carries `updatedInput`.
set -uo pipefail

input=$(cat)
command=$(jq -r '.tool_input.command // ""' <<<"$input")
cwd=$(jq -r '.cwd // "."' <<<"$input")

# Only commands that run `gh`, anywhere in a pipeline or chain.
[[ "$command" =~ (^|[^[:alnum:]_./-])gh[[:space:]] ]] || exit 0

block() {
  echo "scan-gh-text: $1" >&2
  exit 2
}

# Off a TTY, `gh issue view --comments` and `gh pr view --comments` print only the comments, not the
# title or body, and print nothing at all on a thread without comments, while exiting 0. Agents
# kept running it, reading the empty output as "no such issue", and retrying. The `--json` form in
# docs/agents/issue-tracker.md returns everything in one call. A pattern check on the whole command
# line is enough: it can misfire on a chain that mentions `--json` for another `gh` call, which
# only lets the bad form through, never blocks a good one. `-R`/`--repo` may sit between `gh` and
# the subcommand (`gh -R owner/repo issue view 30 --comments`), so the pattern skips them.
#
# The hook rewrites a bare `--comments` to the `--json` form instead of refusing it: the upstream
# skills keep writing `--comments`, and a refusal cost a retry in every session of increment 4.
# Only a command that is nothing but one `gh ... view` is rewritten: plain words, no quote, chain,
# pipe, redirect or substitution, so the token replaced can only be that call's flag, never text
# another call would publish. Anything else (a chain, `--comments=true`) is refused as before, which
# costs a retry but never changes what runs. The rewrite goes back through `updatedInput` at the
# end, after the scans.
json_form='--json number,title,body,labels,comments'
rewritten=''
gh_repo_flag='([[:space:]]+(-R|--repo)([[:space:]]+|=)[^[:space:]]+)*'
if [[ "$command" =~ (^|[^[:alnum:]_./-])gh${gh_repo_flag}[[:space:]]+(issue|pr)[[:space:]]+view[[:space:]] &&
  "$command" =~ (^|[[:space:]])--comments([[:space:]=]|$) &&
  "$command" != *--json* ]]; then
  # A plain word: no whitespace (a newline would start another command), quote, chain, pipe,
  # redirect, substitution or escape.
  word="[^[:space:];&|<>()\$\`'\"\\]+"
  standalone_view="^[ ]*gh([ ]+(-R|--repo)([ ]+|=)$word)*[ ]+(issue|pr)[ ]+view([ ]+$word)+[ ]*$"
  bare_comments='[ ]--comments([ ]|$)'
  if [[ "$command" =~ $standalone_view && "$command" =~ $bare_comments ]]; then
    rewritten=$(sed -E "s/ --comments( |$)/ $json_form\1/" <<<"$command")
  fi
  [[ -n "$rewritten" ]] ||
    block "off a TTY, \`gh issue view --comments\` and \`gh pr view --comments\` print only the comments, and nothing on a thread without any. Use \`gh issue view <number> $json_form\` (\`gh pr view\` takes the same flag), as docs/agents/issue-tracker.md says"
fi

# The values file sits in the main worktree, found the way the Git hooks find it, so this works
# from an agent worktree too. Fails closed, as the Git hooks do: no values, no publishing.
cd "$cwd" || block "cannot enter $cwd to find the values file"
common_dir=$(git rev-parse --path-format=absolute --git-common-dir) ||
  block "not in a Git repository, so the values file cannot be found"
values_file="$(dirname "$common_dir")/confidential-values"
scanner="$(dirname "${BASH_SOURCE[0]}")/../../scripts/confidentiality-scan.sh"

status=0
printf '%s\n' "$command" | "$scanner" "$values_file" "the gh command line" || status=1

# `-F` also means "field" in `gh api`, so a name that is no file is skipped rather than refused.
# Quotes around the name are dropped; `-` is stdin, whose heredoc is already in the command line.
while IFS= read -r body_file; do
  body_file=${body_file//[\"\']/}
  [[ "$body_file" != - && -f "$body_file" ]] || continue
  "$scanner" "$values_file" "body file $body_file" <"$body_file" || status=1
done < <(grep -oE -- '(--body-file|-F)[ =]+[^ ;|&)]+' <<<"$command" | sed -E 's/^(--body-file|-F)[ =]+//')

((status == 0)) || block "replace each value with its placeholder before publishing"

# No permission decision goes with the rewrite, so the normal permission flow still judges the call.
if [[ -n "$rewritten" ]]; then
  jq -n --argjson input "$input" --arg command "$rewritten" --arg json_form "$json_form" '{
    hookSpecificOutput: {
      hookEventName: "PreToolUse",
      updatedInput: ($input.tool_input + {command: $command}),
      additionalContext: "scan-gh-text rewrote `--comments` to `\($json_form)`: off a TTY, `--comments` prints only the comments (docs/agents/issue-tracker.md)."
    }
  }'
fi
