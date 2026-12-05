# CI runs static checks through mise, with Kyverno as the manifest gate

GitHub Actions runs the static and supply-chain controls and never touches AWS. Every tool CI
runs (tofu, tflint, Trivy, Kyverno CLI, kubeconform, zizmor, gitleaks) is installed by mise,
pinned with checksums in `mise.lock`, and the checks are one mise `check` task that the
**workstation** runs too, so agents get CI's verdict before pushing. The only actions used are
`jdx/mise-action` and the first-party `actions/*`, each pinned to a commit SHA. A vendor setup
action pinned by SHA can still download an unpinned binary when it runs, and vendor action tags
have been hijacked (tj-actions/changed-files in 2025); mise pins the binary itself and
puts one tool installer in place of seven vendors. Two actions are excepted because what they do
cannot be done from a mise-installed binary: `ossf/scorecard-action`, whose published results rest
on an OIDC-attested run, and `github/codeql-action/upload-sarif` for code scanning. Each is
SHA-pinned and runs in a workflow of its own with no other tool. Renovate holds every update (actions, mise
tools, providers, Helm charts) for 7 days, the window in which such compromises have so far been
detected.

Trivy is the only security scanner. On `infra/modules/` it blocks a merge on HIGH and CRITICAL
findings. Trivy cannot read Terragrunt units, so findings that depend on unit inputs are missed;
a plan scan would close that but needs AWS. On rendered manifests Trivy only reports to code
scanning: the blocking check there is `kyverno apply` of our own policies, which cite controls,
against both teams' and the platform's manifests with the policy exemptions included. A generic
scanner would mostly repeat those policies or flag rules we chose not to enforce.

Only a dedicated publish job holds `packages: write`, `id-token: write`, `attestations: write` and
`artifact-metadata: write` (GHCR push and keyless signing of the image attestations, ADR 0012). It
runs after the scan and test jobs pass and never runs a scanner, so a compromised tool cannot sign
an image. A weekly scheduled run rescans the newest team images and re-attests the passing ones.
Every other job starts from `permissions: {}`.

## Considered Options

- **Vendor actions per tool** (`aquasecurity/trivy-action`, `kyverno/action-install-cli`, ...):
  one more party to trust per tool, and the pin covers the action, not the binary it fetches.
- **Checkov, kube-linter, Kubescape static scan**: overlap Trivy on IaC and Trivy plus Kyverno on
  manifests. Kubescape's value is in-cluster, which is evidence tooling, not CI.
- **Signed OCI artifact as the Flux sync source**: the production-grade setup (CI pushes
  `clusters/sandbox/` and `platform/` to GHCR, Flux verifies the signature). Rejected here because
  every work-branch session would wait for a CI push, or the workstation would need a GHCR write
  token. OWASP K04 platform delivery stays partial, mitigated by the `main` ruleset (pull request,
  required checks, signed commits).
- **Dependabot**: native, but does not track Flux `HelmRelease`s, Terragrunt sources or `mise.toml`.
- **StepSecurity harden-runner**: another third party with runner-level access, for egress audit
  this repo does not need.
