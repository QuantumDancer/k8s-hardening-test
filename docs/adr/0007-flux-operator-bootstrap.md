# Flux Operator bootstraps each cluster from the public repo, without writing to it

Every session's cluster is new, so Flux is bootstrapped on every `start.sh`. A Terragrunt unit
(`infra/sandbox/<region>/flux/`) installs Flux Operator through the upstream
`flux-operator-bootstrap` module, applied as the **provisioner**, the only identity with cluster
rights before Flux has created any RBAC (ADR 0002). The resulting `FluxInstance` syncs
`clusters/sandbox/` from the repo over HTTPS without credentials, which the public repo allows, and
from then on Flux manages the operator itself. Bootstrap never commits to Git, so no Git
credential exists anywhere: not in OpenTofu state, not in the cluster and not on the
**workstation** where agents run. The sync ref defaults to `main` and the unit can point a session
at a work branch.

The repo is public, so account-specific values (the test domain, the cluster name, the Cloudflare
tunnel ID) cannot be in the manifests. The `flux` unit writes them into a `cluster-vars`
ConfigMap in `flux-system`, and the platform's Flux `Kustomization`s substitute them through
`postBuild.substituteFrom`. Team manifests are synced by Argo CD, which has no such substitution,
so team `HTTPRoute`s omit `hostnames` and inherit the hostname of their team's Gateway listener
(ADR 0006), which the platform substitutes.

Flux applies the platform in layers. `access` (human RBAC) depends on nothing, so people can reach
the cluster even when Kyverno is broken; RBAC objects are not pods and give Kyverno nothing to
judge. Then come `kyverno`, `policies` (ADR 0005), `platform-services`, and last `tenants`.
`start.sh` waits until `access` is Ready and reports `tenants` without waiting on it.
Flux is at least 2.8, and every chart comes through an `OCIRepository` that verifies the
upstream signature where one exists (ADR 0012).

`stop.sh` deletes the cluster without uninstalling Flux first; the `flux` unit is removed from
state instead of destroyed. Nothing in the cluster creates AWS resources (there are no load
balancers, and Pod Identity is owned by OpenTofu), so pruning first would only risk hanging on
finalizers. The post-destroy orphan check (ADR 0001) still runs.

## Considered Options

- **`flux bootstrap` CLI or the Flux provider's `flux_bootstrap_git`**: both commit to the repo on
  bootstrap and need a write token, so every session would push to a public repo, and the token
  would be within reach of agents.
- **An EKS add-on or managed capability**: AWS offers none for Flux (the EKS capabilities are
  Argo CD, ACK and kro).
- **An OCI artifact as the sync source**: lets the source be signed and verified, but every change
  then needs a registry push. Left to CI supply-chain controls; GHCR would serve as the registry.
- **Hostnames in team `HTTPRoute`s**: would put the test domain in a public repo or need a
  substitution step Argo CD does not have.
