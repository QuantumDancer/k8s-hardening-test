# Working in an agent worktree

A subagent spawned with `isolation: worktree` runs in `.claude/worktrees/agent-<id>/`, a linked Git
worktree. It branches from the spawning session's current HEAD (`worktree.baseRef: "head"` in
`.claude/settings.json`), so an orchestrator switches to the integration branch before spawning, and
the worktree starts on its tip.

## Plain commands

Claude Code refuses any Bash command it cannot prove stays inside the worktree. In increment 0 that
cost about 25 retries across eight subagents. Refused were heredocs, `for` loops, `cd`, `env`
prefixes, Git with `-C`, `-c` or `GIT_CONFIG_*`, and any chain that contains Git. Plain commands
pass:

- **Commands:** one simple command per Bash call, run from the worktree root. A pipe into a filter
  passes (`mise run check-changed 2>&1 | tail -15`); Git always runs alone (`git log -1`, not
  `mise run check-changed; git log -1`).
- **Files:** read with Read, create with Write and change with Edit, not `cat`, `sed -i` or
  `python3 - <<EOF`.
- **Commits:** write the message to `tmp/<name>.txt` with Write, then run
  `git commit -F tmp/<name>.txt` as its own call. The commit-msg hook checks the message format.
- **Git experiments:** anything that needs a throwaway repository or its own Git config goes in a
  bats test under `test/`, run with `mise exec -- bats test/<file>.bats`.

## Live phases

A subagent that touches the cluster follows `docs/agents/live-phases.md`: one agent per live
phase, one live slot, a handover file in `tmp/`.

## Hooks

The Git hooks and the Claude Code `gh` scan read `confidential-values` from the main worktree, so a
worktree needs no copy of it. A blocked commit or `gh` call names the placeholder to write instead.

## Integrating a ticket branch

An orchestrator integrates a finished ticket branch with one command, not a merge subagent. From the
checkout that has the integration branch checked out:

    mise run integrate <ticket-branch> <integration-branch>

It refuses unless that branch is checked out and the tree is clean, fast-forwards (when it cannot,
it names the fix: the implementer merges the integration tip into the ticket branch first), runs
`mise run check-changed` over what the ticket changed, and pushes only after a pass. It prints one
line, plus the failing lines when the check fails. An implementer runs the same check, not the full
suite: CI runs that on each push, and the orchestrator once at the end of the increment.
