# Terragrunt with OpenTofu today

Research for issue #5. Researched 2026-12-05 against Terragrunt `v1.2.4` and OpenTofu `v1.13.11`.

**Question:** What does Terragrunt look like today when it drives **OpenTofu** in a repo of ordered
components (network, cluster, platform bootstrap) that gets applied and destroyed every session?

## Short answer

Terragrunt went 1.0 in March 2026 and is now on `v1.2.x`. It is MIT-licensed, actively maintained by
Gruntwork, and treats OpenTofu as the default binary. For our case it replaces three hand-rolled
parts of the sibling project with built-in features:

- The numbered directories plus `for` loop in `start.sh` become `dependency` blocks plus
  `terragrunt run --all -- apply`.
- The reverse loop in `stop.sh` becomes `terragrunt run --all -- destroy`, which walks the same DAG
  in reverse.
- The `terraform_remote_state` data sources and the provider and backend blocks copied into every
  component collapse into one `root.hcl`.

Local state still works, and so does OpenTofu native state encryption: Terragrunt has first-class
`remote_state.encryption` support. The SSO credential-lifetime guard in `stop.sh` has no Terragrunt
equivalent and should stay as a thin wrapper script.

Recommendation: use **implicit stacks** (a directory tree of units) plus a `root.hcl`. Skip
`terragrunt.stack.hcl` for now. Explicit stacks pay off when a pattern is repeated across
environments, and this repo has one environment.

## Version, licensing, maintenance

- **Latest release:** `v1.2.4`, 2026-12-03. Releases come every one to three weeks: `v1.1.0`
  2026-07-01, `v1.2.0` 2026-10-21, and so on. Source: `gh release list -R gruntwork-io/terragrunt`.
- **1.0** shipped 2026-03-30. From the release notes: "Terragrunt will no longer have any breaking
  changes in minor releases" ([v1.0.0 release](https://github.com/gruntwork-io/terragrunt/releases/tag/v1.0.0)).
  The [1.0 guarantees](https://docs.terragrunt.com/process/1-0-guarantees/) page says CLI commands
  and flags will not be removed or renamed during 1.x, and that valid 1.0 HCL stays valid. It also
  lists what is *not* guaranteed: experiments, log wording, and human-facing `list`/catalog output.
  It states no support policy for OpenTofu or Terraform versions.
- **License:** MIT (GitHub repo metadata). Repo is not archived. Last push 2026-12-04, about 10k stars.
- **Licensing hygiene:** 1.0 removed the bundled `tflint` because tflint moved to BUSL. If a hook
  calls tflint, tflint must now be installed separately (v1.0.0 release notes).
- **Binary:** Terragrunt defaults to `tofu` and falls back to `terraform` only when `tofu` is
  missing (Terragrunt docs, `--tf-path`). No configuration is needed beyond having `tofu` on `PATH`,
  which mise already provides.

## CLI shape

- Since the CLI redesign, the multi-unit command is `terragrunt run --all -- <tofu command>`.
  The old `run-all` and `*-all` forms are gone.
- With `--all`, `apply` and `destroy` get `-auto-approve` silently.
- `--non-interactive` answers yes to every prompt except "include external dependency", which
  defaults to no. Use `--queue-include-external` or `--queue-exclude-external` to make that explicit
  ([`--all` flag docs](https://docs.terragrunt.com/reference/cli/commands/run#all),
  [`--non-interactive`](https://docs.terragrunt.com/reference/cli/commands/run#non-interactive)).
- Error handling:
  - `--fail-fast` stops the whole queue on the first failure.
  - `--queue-ignore-errors` carries on past failures. The docs warn that this "can lead to
    inconsistent state" with apply or destroy
    ([run queue docs](https://docs.terragrunt.com/features/stacks/run-queue/)).
  - Per-unit `errors { retry … }` blocks retry matched stderr patterns with a set number of attempts
    and a sleep between them ([errors block](https://docs.terragrunt.com/reference/hcl/blocks/errors)).
    This is a natural fit for the slow load-balancer ENI cleanup the sibling project hit during
    teardown.
- Discovery and filtering: `terragrunt find` and `list`, and `--filter` graph expressions such as
  `'...^foo'` for "all dependents of foo" (v1.0.0 release notes).

## Stacks: implicit vs `terragrunt.stack.hcl`

Two forms exist ([unit vs stack FAQ](https://docs.terragrunt.com/features/stacks/)):

- **Implicit stack:** a directory tree of units, each holding a `terragrunt.hcl`. Nothing declares
  the stack; it is whatever `run --all` discovers below the current directory.
- **Explicit stack:** a `terragrunt.stack.hcl` with `unit` and `stack` blocks that *generate* units
  into `.terragrunt-stack/` from catalog sources, parameterized by `values`. It has its own commands:
  `stack generate`, `stack run <cmd>`, and `stack output`. `run --all` also generates explicit stacks
  before running, unless you pass `--no-stack-generate`. One directory cannot hold both a
  `terragrunt.hcl` and a `terragrunt.stack.hcl`.

The Terragrunt docs give this rule: use implicit stacks for "a small number of units", where "each
unit is unique and not repeated across environments", or when "just getting started". Use explicit
stacks for multiple environments and reusable catalogs
([Choosing between implicit and explicit](https://docs.terragrunt.com/features/stacks/)).

This repo has three or four unique units in one environment, so implicit stacks fit. They are also
what most existing Terragrunt estates look like, which matters for the workplace-transfer goal.
Moving to explicit stacks later is cheap. `no_dot_terragrunt_stack = true` on a `unit` block
generates it in place, so a unit can move into a stack file "without moving their directories or
their state" ([unit block](https://docs.terragrunt.com/reference/hcl/blocks/unit)).

Watch out for local state with explicit stacks. `.terragrunt-stack/` is regenerated, so local state
must live outside it. The docs' own example puts it under
`${get_parent_terragrunt_dir()}/.terragrunt-local-state/${path_relative_to_include()}/tofu.tfstate`
([explicit stacks, local state](https://docs.terragrunt.com/features/stacks/explicit/)).

## `dependency` blocks and mock outputs

```hcl
# infra/cluster/terragrunt.hcl
dependency "network" {
  config_path = "../network"

  mock_outputs_allowed_terraform_commands = ["validate", "plan"]
  mock_outputs = {
    vpc_id             = "vpc-mock"
    private_subnet_ids = ["subnet-mock-a", "subnet-mock-b"]
  }
}

inputs = {
  vpc_id     = dependency.network.outputs.vpc_id
  subnet_ids = dependency.network.outputs.private_subnet_ids
}
```

- A `dependency` block does two jobs. It is an ordering edge in the run DAG, and it reads the other
  unit's outputs into `inputs`. It replaces both the numeric prefixes and the
  `terraform_remote_state` data sources in the sibling project.
- `mock_outputs` stand in when the dependency has no state yet, for example `plan` on a fresh
  checkout. If `mock_outputs_allowed_terraform_commands` is unset, *every* command may use mocks.
  Restrict it to `["validate", "plan"]` so `apply` never runs against fake values
  ([dependency block](https://docs.terragrunt.com/reference/hcl/blocks/dependency)).
- `mock_outputs_merge_strategy_with_state` (`no_merge`, `shallow`, `deep_map_only`) fills outputs
  that the dependency's state lacks. `skip_outputs = true` keeps the ordering edge but never reads
  outputs (same page).
- **Output reads (v1.2.0 change):** dependency outputs are now read *directly from state* by
  default. This only works for S3, GCS, and azurerm backends. Every other backend, **including
  `local`**, falls back to `tofu output`, which initializes the dependency first
  ([dependency-fetch-output-from-state](https://docs.terragrunt.com/reference/experiments/completed/#dependency-fetch-output-from-state)).

## Destroy ordering

`run --all -- destroy` builds the same queue as apply: dependencies first, alphabetical within a
level. For destroy it dequeues from the *back*, so dependents are destroyed before their
dependencies. The CLI prints "starting with dependents and then their dependencies" (source:
`internal/queue/queue.go` and `internal/runner/runner.go` in the Terragrunt repo). Apply order and
destroy order therefore come from one declared graph, not from directory naming.

Unverified gotcha: a `destroy` needs real outputs from its dependencies. Provider configuration is a
common case, such as a helm or kubernetes provider pointed at the cluster endpoint. In a clean
reverse run the dependencies are still alive, so this works. But if a dependency is already gone,
for example after a half-finished teardown, the dependent's destroy cannot read its outputs and
`destroy` is not in the mock allow-list. I found no doc that covers this case explicitly. Prototype
it before relying on it. A narrow fix is to add `"destroy"` to the allow-list on the platform unit
only.

## Remote state generation and DRY provider/backend config

One `root.hcl` at the top of `infra/`, included by every unit:

```hcl
# infra/root.hcl
remote_state {
  backend = "local"
  generate = {
    path      = "backend.tf"
    if_exists = "overwrite_terragrunt"
  }
  config = {
    path = "${get_parent_terragrunt_dir()}/.terragrunt-local-state/${path_relative_to_include()}/tofu.tfstate"
  }
}

generate "provider" {
  path      = "provider.tf"
  if_exists = "overwrite_terragrunt"
  contents  = <<EOF
provider "aws" {
  region  = "${local.aws_region}"
  profile = "${local.aws_profile}"
  default_tags { tags = { ManagedBy = "OpenTofu", Project = "k8s-hardening-test" } }
}
EOF
}
```

```hcl
# infra/network/terragrunt.hcl
include "root" {
  path = find_in_parent_folders("root.hcl")
}
```

- `remote_state` plus `generate` writes a `backend.tf` into each unit.
  `path_relative_to_include()` gives each unit its own state key or path
  ([keep backend config DRY](https://docs.terragrunt.com/features/units/state-backend/)).
- Since 1.0, **every** run happens inside `.terragrunt-cache`, even without a `terraform.source`
  (v1.0.0 release notes). Any relative path is therefore resolved from the cache directory, not the
  unit. The local state `path` must be absolute, built from `get_parent_terragrunt_dir()` or
  `get_terragrunt_dir()`. Otherwise state lands in a cache directory that gets deleted
  ([get_terragrunt_dir](https://docs.terragrunt.com/reference/hcl/functions/get_terragrunt_dir)).
- `generate "provider"` removes the copied provider blocks. Account-specific values such as
  `aws_profile` and region can be read once in `root.hcl`, using `locals` with `get_env()` or
  `read_terragrunt_config()` on an untracked file. Today the sibling reads them from
  `10-network/terraform.auto.tfvars` and re-exports them as outputs, and that indirection goes away.
- An S3 backend is a one-line change (`backend = "s3"`), and `terragrunt backend bootstrap` creates
  the bucket. That would be a long-lived resource and conflicts with the "nothing between sessions"
  preference. The sibling's ADR-0001 reasoning for local state still holds.

## OpenTofu native state encryption

Terragrunt supports it directly. `remote_state.encryption` takes a `key_provider` (any OpenTofu
key provider: `pbkdf2`, `aws_kms`, `gcp_kms`, `openbao`) plus that provider's settings. Terragrunt
generates a `terraform { encryption { … } }` block that uses `aes_gcm` for **both state and plan**
([remote_state.encryption](https://docs.terragrunt.com/reference/hcl/blocks/remote_state#encrypting-state)):

```hcl
remote_state {
  backend = "local"
  config  = { path = "…" }
  encryption = {
    key_provider = "pbkdf2"
    passphrase   = get_env("TG_STATE_PASSPHRASE")
  }
}
```

- **Interaction with dependency outputs:** the v1.2 direct state reader "does not evaluate
  OpenTofu's encryption configuration". When it sees an encrypted envelope it retries with
  `tofu output`, which decrypts normally, so only the speedup is lost. With the `local` backend
  Terragrunt uses `tofu output` from the start, so encryption does not affect this setup. The one
  exception is `render`, which needs `--no-dependency-fetch-output-from-state` to resolve real
  outputs from encrypted state
  ([flag docs](https://docs.terragrunt.com/reference/cli/commands/run#no-dependency-fetch-output-from-state)).
- **OpenTofu-side features** that still apply under Terragrunt:
  - `TF_ENCRYPTION` supplies the whole encryption block from the environment and overrides config
    files ([env vars](https://opentofu.org/docs/cli/config/environment-variables/#tf_encryption)).
  - `enforced = true` refuses to write unencrypted state or plans.
  - A `fallback` block handles key rollover.
  - `terraform_remote_state` sources can carry their own encryption config. This repo would not need
    it, because dependency blocks replace remote-state data sources
    ([OpenTofu state encryption](https://opentofu.org/docs/language/state/encryption/)).
- **Key provider choice for an ephemeral setup** (this is my reasoning, not from a source):
  - `aws_kms` needs a KMS key that outlives every session, because state from the previous session
    must be decryptable at the start of the next one if teardown failed. That means one long-lived
    resource at about $1/month.
  - `pbkdf2` with a passphrase from a local secret store (an env var set by mise from an untracked
    file, or a password manager) needs nothing in AWS. The trade-off is that the threat model then
    rests on that passphrase.

  This decision belongs in a grilling ticket.

## Effect on the sibling `start.sh` / `stop.sh` pattern

| Sibling today (`../grafana-cloud-test`) | With Terragrunt |
| --- | --- |
| `infra/10-network`, `20-cluster`, … where lexical order *is* apply order | `infra/network`, `infra/cluster`, …; order comes from `dependency` blocks |
| `start.sh`: loop of `tofu init` and `apply -auto-approve` per dir | `terragrunt run --all --non-interactive -- apply` (init is automatic) |
| `stop.sh`: build a reversed array, loop `destroy` | `terragrunt run --all --non-interactive -- destroy` (DAG reversed) |
| `terraform_remote_state` against `../10-network/terraform.tfstate` | `dependency "network"` plus `inputs`, with mocks for `plan` |
| `terraform.tf` backend and `providers.tf` copied into each component | `root.hcl` `remote_state` plus `generate "provider"` |
| Profile parsed out of `10-network/terraform.auto.tfvars` by `sed` | Read once in `root.hcl` `locals`; the guard script reads the same source |
| SSO token remaining-lifetime pre-flight in `stop.sh` | **No equivalent in Terragrunt; keep it.** |

- The scripts shrink to two parts: the credential pre-flight, which matters more now (see below),
  plus one `terragrunt run --all` line each.
- A `before_hook` would run once *per unit*, not once per run, so it is the wrong place for a
  whole-teardown lifetime check.
- `run --all` runs independent units **in parallel**. That is faster, but a mid-teardown SSO expiry
  could now strand several units at once, not just one.
- Keep `--fail-fast` off for destroy, because it would stop independent branches that could still
  finish. Use `errors.retry` for known-flaky teardown steps instead of `--queue-ignore-errors`.
- **mise:** add `terragrunt` next to `opentofu` in `mise.toml`. I did not confirm the exact mise
  registry name. `terragrunt` resolves through aqua in current mise, but check this when
  implementing.
- **`.gitignore`:** add `.terragrunt-cache/` and the local state directory.

## Open points for the grilling session

1. Which key provider to use for state encryption (`pbkdf2` or `aws_kms`), and where the secret
   lives between sessions.
2. Destroy behaviour when a dependency is already gone: prototype it, and decide whether `"destroy"`
   belongs in any mock allow-list.
3. Whether the Flux bootstrap unit (platform) should read cluster outputs through `dependency`, or
   fetch them via data sources at apply time. With direct reads, a destroy depends only on AWS, not
   on outputs from other units.
4. Whether to pin Terragrunt to `1.2.x` in mise. The 1.0 guarantees make floating minor versions
   fairly safe, but experiments graduate every minor release and change defaults (for example the
   direct state reads in 1.2).
