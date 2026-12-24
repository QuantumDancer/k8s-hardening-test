# CI runs static checks through mise, with Kyverno as the manifest gate

GitHub Actions runs the static and supply-chain controls and never touches AWS. Every tool CI
runs (tofu, tflint, Trivy, Kyverno CLI, kubeconform, zizmor, gitleaks) is installed by mise,
pinned with checksums in `mise.lock`, and the checks are one mise `check` task that the
**workstation** runs too, so agents get CI's verdict before pushing. The only actions used are
`jdx/mise-action` and the first-party `actions/*`, each pinned to a commit SHA. A vendor setup
action pinned by SHA can still download an unpinned binary when it runs, and vendor action tags
have been hijacked (tj-actions/changed-files in 2025); mise pins the binary itself and
puts one tool installer in place of seven vendors. One action is excepted because what it does
cannot be done from a mise-installed binary: `ossf/scorecard-action`, whose published results rest
on an OIDC-attested run. It is SHA-pinned and runs in a workflow of its own with no other tool.
Renovate holds every update (actions, mise tools, providers, Helm charts) for 7 days, the window in
which such compromises have so far been detected.

Trivy is the only security scanner. On `infra/modules/` it blocks a merge on HIGH and CRITICAL
findings. Trivy cannot read Terragrunt units, so findings that depend on unit inputs are missed;
a plan scan would close that but needs AWS. Trivy does not scan rendered manifests: the check there
is `kyverno apply` of our own policies, which cite controls, against both teams' and the platform's
manifests with the policy exemptions included. A generic scanner would mostly repeat those policies
or flag rules we chose not to enforce.

Only a dedicated publish job holds `packages: write`, `id-token: write`, `attestations: write` and
`artifact-metadata: write` (GHCR push and keyless signing of the image attestations, ADR 0012). It
runs after the scan and test jobs pass and never runs a scanner, so a compromised tool cannot sign
an image. A scheduled run, twice a week (ADR 0012), rescans the newest team images and re-attests
the passing ones.
Every other job starts from `permissions: {}`.

As amended in increment 3 (#92), a second publish job delivers the **platform**: the publish
workflow pushes `clusters/` and `platform/` as the signed **platform artifact** to GHCR, and the
cluster's Flux verifies its cosign signature before applying anything. That job holds
`packages: write` and `id-token: write` (GHCR push and keyless signing), and is the only one in its
workflow that can sign. It
needs a check job that runs `mise run check`, and it installs only `flux`, `cosign` and `jq` from
`mise.lock`, without the mise cache, so no binary restored from another run's cache signs. `main`
publishes on every push; a work branch publishes only when someone dispatches the workflow for it,
because a session runs that branch. Production would publish from `main` or release tags only,
with Flux's verify subject pinned to that ref. Here the subject is pinned to the synced branch,
which already rejects an artifact that another branch's run pushed under this branch's tag.

As amended after increment 7 (#127), that workflow has a second job holding `packages: write`: the
`prune` job, which runs after the publish job and deletes old versions from the platform and team
artifact packages. An artifact goes only once a newer signed artifact of the same branch, read from
its revision annotation, has been published for 14 days, longer than any session; its own age does
not count, because a session may sync it until the tag moves. A branch's newest artifact therefore
stays, as does one whose branch cannot be read. A digest with a tag other than `sha-<commit>` stays
with its signature, so every branch tag keeps what it points at. The job holds no `id-token: write`,
so it cannot sign, and installs only `jq` and `oras` from `mise.lock`, without the mise cache; `gh`
is the runner's own. It deletes on `main` only. A dry run lists the deletions from the workstation
(`scripts/prune-artifacts.sh`) or from a dispatch with `prune-dry-run`, which skips the publish job,
so it signs nothing and moves no tag, and only lists, on `main` too. A separate job rather than a
step of the publish job keeps deletion away from the signing identity. The team image packages are
not pruned.

## Considered Options

- **Vendor actions per tool** (`aquasecurity/trivy-action`, `kyverno/action-install-cli`, ...):
  one more party to trust per tool, and the pin covers the action, not the binary it fetches.
- **Checkov, kube-linter, Kubescape static scan**: overlap Trivy on IaC and Trivy plus Kyverno on
  manifests. Kubescape's value is in-cluster, which is evidence tooling, not CI.
- **Signed OCI artifact as the Flux sync source**: the production-grade setup (CI pushes
  `clusters/` and `platform/` to GHCR, Flux verifies the signature). First rejected because
  every work-branch session would wait for a CI push, or the workstation would need a GHCR write
  token, leaving OWASP K04 platform delivery partial behind the `main` ruleset (pull request,
  required checks, signed commits). Chosen as amended in increment 3 (#92): the repository uses
  SHA-256 object IDs, and Flux's source-controller cannot read a SHA-256 Git repository, so no
  Git sync is possible at all. The wait is now one dispatch per session that runs a work branch,
  and no write token leaves CI.
- **Dependabot**: native, but does not track Flux `HelmRelease`s, Terragrunt sources or `mise.toml`.
- **StepSecurity harden-runner**: another third party with runner-level access, for egress audit
  this repo does not need.

As amended in increment 7's grilling (#36), team images are signed by a reusable workflow of their
own, `publish-image.yml`, separate from `publish.yml`, which signs the platform and team artifacts
(ADR 0012 has the reason). Its publish job holds `packages: write`, `id-token: write` and
`attestations: write`; `artifact-metadata: write` is dropped, because it has no effect on a
repository a user owns. A pull request that touches a team's source builds, tests and scans the
image without publishing it, and one that touches the pipeline does so for every image (ADR 0012). This is a required check, reported by a summary job that always runs,
so that a pull request without image changes does not wait for a skipped job. The build job creates
its BuildKit builder with `docker buildx create` from an image pinned by digest, which keeps
`docker/setup-buildx-action` off the list of allowed actions. The publish job runs
once per image, even when another image's job failed, and refuses an image whose own test or scan
left no passing result in the latest run attempt (ADR 0012).

As amended after increment 7 (#128), there is no code scanning: no workflow uploads SARIF, and
`github/codeql-action` is not used. Scorecard is informational, read from its published results and
the README badge; the action requires a results file, which the run discards. Trivy's findings
appear in the log of the job that ran it. Production would upload SARIF to code scanning, to track
and triage findings in one place.
