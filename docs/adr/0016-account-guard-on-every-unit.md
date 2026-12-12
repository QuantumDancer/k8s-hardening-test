# Every unit checks its profile's account against an exact, confidential expected ID

The account's AWS profile is the only thing that decides where a Terragrunt unit applies. One
wrong value in the local AWS config once pointed the sandbox profile at the management account,
and the alerts and provisioner units were applied there. So `infra/root.hcl` generates an
`account_guard.tf` into every unit: a `data "aws_caller_identity"` postcondition that compares the
profile's real account with the exact ID its account folder expects.

The expected ID is the one the owner already keeps in the untracked `confidential-values` file
(see `confidential-values.example`), under the key that the folder's `account.hcl` names. It is
read at plan time by `scripts/confidential-value.sh`, which finds the file through the shared Git
directory, so a linked worktree sees it too. The guard fails closed: a missing file, key or value
fails the plan with a message that names the key, and an unchecked account is never planned.

An exact match also covers the management account, which no unit of this repo belongs in (that is
the organization repo's job), so no `DescribeOrganization` call is needed.

## Consequences

- `confidential-values` carries account ID keys because of this guard; the identity unit repeats
  the guard for its second provider.
- The ID is kept out of Terragrunt's own output with `run_cmd --terragrunt-quiet`, but it is
  written into the generated `account_guard.tf` inside the untracked `.terragrunt-cache`, and
  OpenTofu's postcondition diagnostic prints both IDs it compared when the check fails (seen
  live). Output from a failed guard must be redacted before it is pasted anywhere public.

## Considered Options

- **A "not the management account" check**: would still let a profile pointed at another member
  account (shared-services, say) plan and apply in the wrong place.
- **Committing the expected IDs in `account.hcl`**: simplest, but the repo is public and account
  IDs are confidential values (`CLAUDE.md`, Confidentiality).
