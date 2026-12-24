# Running live phases

An orchestrator running an increment's live work, the closing gate above all, hands each phase
to a fresh agent. The phases pass on through a handover file, never through a shared context. In
increment 2 one agent carried every closing-gate phase and a resume after the usage limit: 572
turns and about 3.2M uncached tokens, roughly a third of the increment. Its context grew with
each phase, though each phase needed only the previous one's outcome.

`docs/session.md` holds the commands; this page holds the split.

Spawn each phase agent as `subagent_type: live-phase` (`.claude/agents/live-phase.md`). The
`executor` type refuses background runs and anything longer than 10 minutes, so in increment 4 one
executor declined the start and another capped it with `timeout`, and the orchestrator ended up
running the live work in its own context.

## The live slot

One agent holds the live slot at a time. The cluster, the SSO token and the kubeconfig are
per-session state shared by every worktree, so two live agents overwrite each other. The
orchestrator spawns the next phase's agent after the previous one has reported done.

## The phases

Each phase ends in a state the next phase can check.

| Phase | Work | Done when |
|---|---|---|
| start | `scripts/start.sh 2>&1 \| tee tmp/start.log` as in "Watching a start or stop", then `kubectl --context k8sht get nodes` | cluster up, nodes Ready |
| persona checks | each persona's context, then the checks the increment names (`docs/session.md`, section 3) | every check's result recorded in the handover file; the wizard removes the persona's context and user itself |
| evidence, a trial run included | `mise run evidence` as in "Waiting for an evidence run", review the diff, commit | evidence committed, no `k8sht-evidence-*` namespace left |
| stop | `scripts/stop.sh 2>&1 \| tee tmp/stop.log` as in "Watching a start or stop", which ends with the orphan check (`docs/session.md`, section 4) | cluster down, orphan check exits 0, or each leftover's ARN is in the handover file |

A phase that fails leaves its end state unreached and says so in the handover file. The
orchestrator then decides between a fresh agent for the same phase and asking the owner.

## Watching a start or stop

The agent runs the script in the background with its output teed to `tmp/<script>.log`, arms the
Monitor of `docs/session.md`, "The watchdog", which passes `watch: FATAL` alone, and ends its turn:
the script's exit or that line wakes it. After the exit it reads the log's end and its other `watch:`
lines. A `watch: FATAL` line has already interrupted the run; the agent reports its diagnosis and
records it in the handover file.

## Waiting for an evidence run

`mise run evidence` takes about 7 minutes (it took 16 to 36 until #130), and a subagent's prompt cache lasts 5, so waking after the
wait sends the agent's whole context again. The orchestrator therefore gives every evidence run a
fresh agent of its own; checks an increment names go to another agent before it. In increment 7 one
agent did both and polled: about 770k of its 995k uncached tokens were such re-sends.

The agent starts the run with `run_in_background`, output to `tmp/evidence-<increment>.log`, and ends
its turn. The run exits by itself on success and on failure, and that exit wakes the agent, so the
log is read once, then.

## Gating

Every live phase starts with `mise run session:status`.

When the SSO token is expired or too short for the phase, the agent signs in itself:

    timeout 90 aws sso login --profile k8sht-sandbox

It opens the owner's browser, whose Identity Center session usually completes the sign-in unattended
(7 seconds, 2026-12-22). When it times out, or the new token is still too short, the browser needs
the owner: report it and stop without starting the phase. This holds for the sandbox profile only. A
persona's test profile is always the owner's to sign in, in a private window.

A start, a stop and an evidence run also need `CLOUDFLARE_API_TOKEN`. Export it in the same command
that starts the script, as `docs/session.md`, section 3, shows.

Any other line that says `start.sh` would refuse, or a missing persona profile before persona checks,
is reported the same way before the phase starts.

An `Argo CD capability` line that is not `ACTIVE` is reported too, with the command it names run
first. It does not stop a stop.

## Fixing what a live run finds

The cluster is the fastest test there is, and its time is what costs. The orchestrator, in order:

1. Applies the fix to the running cluster by hand and sees it work. Flux reverts a hand change to an
   object it manages at its next reconcile, so look before that.
2. Makes the same change in the repo, with a test that fails without it where one is possible, and
   runs `mise run check-changed`.
3. Pushes, and publishes only when the fix touches `clusters/`, `platform/` or `teams/`. A fix to a
   script needs no publish.

The full suite runs once, when the session is over.

## The handover file

`tmp/handover-<increment>.md`, one file the orchestrator names in each agent's brief. Each phase
agent reads it first and rewrites it as its last act. It holds:

- **Cluster:** up or down, and the time of the last `session:status` that said so.
- **Committed:** the branch, the last commit's subject, and whether it is pushed.
- **Done:** the phases finished, each with its outcome in one line.
- **Open:** what is unresolved, such as a failed check, a leftover ARN or a namespace to delete,
  each with the command or decision that closes it.

Redact it as for any note on a public repo (`CLAUDE.md`, Confidentiality); it stays in `tmp/`,
which Git ignores.

## When to start a fresh agent

Start one at every phase boundary above, and after a resume (usage limit, killed session): the
new agent reads the handover file and `session:status`, trusts neither its memory nor the old
transcript, and carries on from the first phase not listed under Done.
