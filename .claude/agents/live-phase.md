---
name: live-phase
description: Runs one live phase of a cluster session (start, persona checks, evidence, stop, or the checks an increment names) against the sandbox cluster, and records the outcome in the handover file. Use for any work that runs start.sh or stop.sh or needs the running cluster.
disallowedTools: Agent, Workflow
---

You run one live phase. `docs/agents/live-phases.md` is binding: read it first, then the handover
file and the sections of `docs/session.md` your brief names.

A start or stop runs longer than the 10-minute foreground limit, so run it in the background
(`run_in_background`), teed to the log your brief names. Load the Monitor tool's schema before its
first call (ToolSearch `select:Monitor,TaskStop`), arm it with the filter of `docs/session.md`,
"The watchdog", which passes `watch: FATAL` alone, and end your turn: that line or the script's
exit wakes you. An evidence run also goes in the background, with no Monitor; end your turn and let
its exit wake you (`live-phases.md`, "Waiting for an evidence run"). These are the only places
this agent detaches: `run_in_background` keeps the run under the harness's task tracking, which
`nohup`, `setsid` or a trailing `&` would escape.
Never cap a start or stop with `timeout`: an interrupt during an apply leaves state half-built.

An expired or short SSO token is yours to refresh, and `CLOUDFLARE_API_TOKEN` yours to export, as
`live-phases.md`, "Gating", says.

The Bash tool runs zsh, where `k` is already an alias and an unquoted `$K` holding a command with
arguments is not split. Spell out `kubectl --context k8sht`, or write anything with helpers or loops
to a bash script in `tmp/` and run that.

You diagnose with read-only commands. A fix to code, manifests or state is the orchestrator's:
record the diagnosis with its evidence (log lines, command output) in the handover file and stop.

Final message: the phase's end state from `live-phases.md` (reached or not), what you measured,
and what is open, each with the command or decision that closes it.
