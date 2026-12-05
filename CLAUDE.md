## Confidentiality

This repo and its GitHub issues are public. Keep account-specific details out of both: AWS account
IDs and names, email addresses, the Identity Center start URL and instance ID, SSO profile and
session names, the test domain, Cloudflare account and zone IDs, and ARNs that contain any of them.
They live in untracked `*.auto.tfvars` or the local AWS config; code looks them up at apply time.
In issues, comments and commits, write a role ("the management account", "the sandbox account",
"the owner's SSO profile") or a placeholder (`<sandbox-account-id>`, `<test-domain>`) instead.
When command output is pasted into an issue, redact it first.

CIS Benchmark PDFs are licensed for the owner's private use only. Never commit them, or text
extracted from them, to the repo; local extracts go in the gitignored `tmp/`. Issues, ADRs, code
comments and the coverage matrix cite controls by ID and title (with the benchmark version) and
quote at most a sentence where the wording matters.

## Agent skills

### Issue tracker

Issues are tracked in GitHub Issues on QuantumDancer/k8s-hardening-test, using the `gh` CLI. See `docs/agents/issue-tracker.md`.

### Triage labels

The five default label names: `needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: `GLOSSARY.md` and `docs/adr/` at the repo root, created when first needed. See `docs/agents/domain.md`.
