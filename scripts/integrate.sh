#!/usr/bin/env bash
set -euo pipefail

ticket=${1:?usage: integrate.sh <ticket-branch> <integration-branch>}
integration=${2:?usage: integrate.sh <ticket-branch> <integration-branch>}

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
check=${INTEGRATE_CHECK:-mise run check-changed $(git rev-parse HEAD)}
git merge --ff-only --quiet "$ticket"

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
