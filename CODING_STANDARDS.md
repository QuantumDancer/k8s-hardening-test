# Coding standards

Judgement rules for review. The mechanical ones are checks, not rules: `mise run check` runs them
(shellcheck, zizmor, gitleaks, the control cross-check, the evidence check, the comment ratchet, the bats tests), and
the Git hooks enforce confidential values and the commit message format. Flag a violation of a
mechanical rule as a missing check, not as a style finding.

## Every file that implements a control cites it

A file that implements a control carries a `# Controls:` comment naming it (or the
`k8s-hardening-test/controls` annotation, for a Kyverno policy), even when another file already
cites the same control. A control is usually implemented across several files: a workflow, its
tool config, the script that applies a setting. Each one must say why it exists, so that deleting
it reads as weakening the control. The cross-check verifies that a cited control exists in the
matrix; only review can tell that a file implements a control without citing it.

## Vendor-specific formats are checked against primary docs

A pattern, schema or example of a vendor format (an AWS ID, ARN or URL shape, an API field, a
config key) is checked against the vendor's documentation or source, never written from memory.
Name the source in a comment or the commit body. A wrong pattern in a guardrail fails quietly: a
scanner that misses a real start URL looks the same as one that catches it. A source comment is a
legitimate reason to raise a file's comment baseline (ADR 0017); say so in the commit.

## A comment earns its place

`check:comments` holds each file's prose comments to `.comment-baseline` (ADR 0017). A comment
belongs only if, without it, a capable reader would probably undo the decision or hit the same
problem again: a failure seen live, surprising tool behaviour, an external constraint,
security-relevant reasoning, or one of the citations the rules above require. Rationale for
standard settings, history that `git blame` carries, banners and descriptions of what the code does
are findings. Deferred work is an issue first, and the code carries at most `TODO(#NNN): ...`.
Raising a baseline is a hand edit; review judges the new comment against this test.

## A stub replays a recording once a live run has produced one

When a test stubs a tool or an API (`aws`, `kubectl`, `kubescape`, `kube-bench`), ask whether a
live run has already returned a real response for that call. If so, the stub serves a redacted
recording of it from `test/fixtures/` and names the call and date it came from; a hand-written
answer, even a careful one from the docs, is a finding. If not, a hand-written stub is fine,
marked `Stub, not recorded:` with the reason, so the next live run knows what to capture. The same
goes for a response no run has produced yet (an error, an edge state), and for one a live run
produced but nobody kept: that stub stays hand-written and says "capture at the next session".
In increment 2 the
orphan check and `mise run evidence` passed their stubs, and the first live runs found 21 false
leftovers and three evidence bugs: the stubs had guessed the output shape. How to add a
recording: `test/fixtures/README.md`.

## A change to what a persona may do updates its check

A persona's access is defined in the `access` layer (`platform/access/`), a team's RoleBindings
(`platform/tenants/component/persona-access.yaml`), an AppProject role (`argocd-project.yaml`
beside it), the Argo CD capability's role mapping (`infra/modules/argocd`), the access entry that
maps its IAM role to a Kubernetes group (`infra/modules/cluster`) and its permission set
(`infra/modules/identity`). A change there that alters what a persona may do updates, in the same
change, that persona's expectations in `scripts/persona-check.sh` and its description in
`docs/session.md`, section 3. Otherwise the mismatch surfaces in a live session and the check moves
to the next one (#150). This is a review rule because whether a grant changes an expectation is a
judgement.

## A change that departs from an ADR updates the ADR

When code does something an ADR in `docs/adr/` decided against, or decides something the ADR left
open in a way that matters later, the same change amends the ADR or supersedes it with a new one.
Code that quietly diverges from its ADR leaves the record of why things are as they are wrong.
