## Goal

A personal learning project: a security-hardened EKS blueprint, benchmarked against the OWASP Kubernetes Top 10 (2025) and
CIS EKS Auto Mode v1.1.0, with a short CIS EKS v2.1.0 delta. The stack is OpenTofu with Terragrunt
for base infra, Flux for the platform, and managed Argo CD for two simulated product teams, all in
one monorepo. Every control ends up either implemented and cited by ID in a `# Controls:` comment,
or recorded as an exception with a reason. Both kinds go in the coverage matrix, backed by evidence
from scans of a running cluster. The cluster is ephemeral: it is built per session in a single
sandbox account and torn down afterwards. Learning that transfers to the owner's workplace
(Terragrunt, for example) is a goal alongside the blueprint itself.

The blueprint deliberately differs from production where cost or complexity outweighs what the
lesson would gain. Examples are one account instead of an AWS organization, local state instead of
S3/KMS, and no AWS load balancers. Each such shortcut names the production-grade alternative,
either as an exception in the coverage matrix or in an ADR, so it is clear what a real setup would do.

The route and an index of every decision live in issue #1 (the Wayfinder map). The reasoning behind
the decisions is in `docs/adr/`.

## Confidentiality

This repo and its GitHub issues are public. Keep account-specific details out of both: every kind
of value keyed in `confidential-values.example`, and ARNs that contain one. They live in untracked
`*.auto.tfvars` or the local AWS config; code looks them up at apply time. In issues, comments and
commits, write a role ("the management account", "the owner's SSO profile") or a placeholder
(`<sandbox-account-id>`, `<test-domain>`) instead, and redact pasted command output first. The Git
hooks and a Claude Code hook on `gh` block the values they know, but not paraphrases of them.

CIS Benchmark PDFs are licensed for the owner's private use only. Never commit them, or text
extracted from them, to the repo; local extracts go in the gitignored `tmp/`. Issues, ADRs, code
comments and the coverage matrix cite controls by ID and title (with the benchmark version) and
quote at most a sentence where the wording matters.

## Checks

Prove a fix where it broke first: the one failing test, or the running cluster. Before a commit run
`mise run check-changed` (the quick checks plus the bats files the change affects; pass a base commit
to cover earlier commits). Run the full `mise run check` once, after the last commit of the work; CI
runs it on every push to a PR, so open the draft PR early.

## Platform artifact

A session's Flux syncs its branch's signed **platform artifact**, which CI publishes for `main` on
every push. Publish a work branch with `gh workflow run publish.yml --ref <branch>`, run as a
standalone call, only when a session will sync that branch and after its last commit is pushed;
never on every push. Details: `docs/session.md`, section 6.

## Agent skills

### Issue tracker

Issues are tracked in GitHub Issues on QuantumDancer/k8s-hardening-test, using the `gh` CLI. See `docs/agents/issue-tracker.md`.

### Triage labels

The five default label names: `needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: `GLOSSARY.md` and `docs/adr/` at the repo root, created when first needed. See `docs/agents/domain.md`.

### Pull requests

Write every PR description with the `mattpocock-skills:pr` skill.

### Worktree subagents

Spawning a subagent with `isolation: worktree`, or running as one: see `docs/agents/worktree-agents.md`
first, and point each such subagent's brief at it.
