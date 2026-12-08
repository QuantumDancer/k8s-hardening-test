#!/usr/bin/env bash
# Usage: integrate.sh <ticket-branch> <integration-branch>   (`mise run integrate <ticket> <integration>`)
#
# Brings a ticket branch onto the integration branch the way /implement-spec expects, so an
# orchestrator integrates in one call instead of spawning a merge subagent: fast-forward only,
# check, push. Run it from the checkout that has the integration branch checked out.
#
# The integration branch is an argument, not a guess: the repository has no fixed name for it
# (each increment uses its own), and naming it makes the "wrong branch" refusal exact.
#
# Every refusal happens before anything changes. After the merge, a failing check leaves the
# integration branch ahead locally and unpushed; the output says so.
#
# INTEGRATE_CHECK replaces `mise run check`, so the bats tests need not run the whole suite.
set -euo pipefail

ticket=${1:?usage: integrate.sh <ticket-branch> <integration-branch>}
integration=${2:?usage: integrate.sh <ticket-branch> <integration-branch>}
check=${INTEGRATE_CHECK:-mise run check}

current=$(git branch --show-current)
if [[ $current != "$integration" ]]; then
  echo "integrate: on '$current', but the integration branch '$integration' must be checked out." >&2
  exit 1
fi

if [[ -n $(git status --porcelain) ]]; then
  echo "integrate: the working tree is not clean; commit or discard changes first." >&2
  exit 1
fi

# A fast-forward is the only merge: it keeps the ticket's commits as they were checked. When it is
# impossible, the ticket is behind, and fixing that is the implementer's job (and conflicts are
# theirs to resolve), so refuse with the command instead of merging for them.
if ! git merge-base --is-ancestor "$integration" "$ticket"; then
  echo "integrate: '$ticket' is not a fast-forward of '$integration'. On '$ticket', run" >&2
  echo "  git merge $integration" >&2
  echo "then its checks, and integrate again." >&2
  exit 1
fi
git merge --ff-only --quiet "$ticket"

# The full output goes to a log; the caller sees one line, plus the failing lines when it fails.
log=$(mktemp)
if bash -c "$check" >"$log" 2>&1; then
  git push --quiet origin "$integration"
  echo "integrate: integrated $ticket into $integration, check passed, pushed ($(git rev-parse --short HEAD))."
  rm -f "$log"
  exit 0
fi

echo "integrate: check FAILED after merging $ticket into $integration; nothing pushed ('$integration' is ahead locally)." >&2
# Failing lines are bats' `not ok` lines (mise prefixes them with `[task] `), mise's own `ERROR`
# lines and a ✗ mark. The words "error" and "fail" alone are not enough: passing tests carry them in
# their names. A check whose output matches none still shows its tail.
if ! grep -E '(^|\] )not ok|mise ERROR|✗' "$log" >&2; then
  tail -n 20 "$log" >&2
fi
echo "full output: $log" >&2
exit 1
