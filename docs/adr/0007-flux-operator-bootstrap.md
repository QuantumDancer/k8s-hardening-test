# Flux Operator bootstraps each cluster and syncs a signed platform artifact, without writing to the repo

Every session's cluster is new, so Flux is bootstrapped on every `start.sh`. A Terragrunt unit
(`infra/sandbox/<region>/flux/`) installs Flux Operator through the upstream
`flux-operator-bootstrap` module, applied as the **provisioner**, the only identity with cluster
rights before Flux has created any RBAC (ADR 0002). The resulting `FluxInstance` syncs
`clusters/sandbox/` from the signed **platform artifact** that CI published for the session's
branch to the public GHCR package, anonymously (as amended in increment 3, #92, below; the first
design synced the repo over Git over HTTPS), and from then on Flux manages the operator itself.
Bootstrap never commits to Git, so no Git credential exists anywhere: not in OpenTofu state, not
in the cluster and not on the **workstation** where agents run. The sync ref defaults to `main`
and the unit can point a session at a work branch.

The repo is public, so account-specific values (the test domain, the cluster name, the Cloudflare
tunnel ID) cannot be in the manifests. The `flux` unit's bootstrap writes them into a
`flux-runtime-info` ConfigMap in `flux-system` (the bootstrap module's `runtime_info`, applied
before the `FluxInstance`, so every layer finds it on its first reconcile; #99), and the platform's Flux `Kustomization`s substitute them through
`postBuild.substituteFrom`. Team manifests are synced by Argo CD, which has no such substitution,
so team `HTTPRoute`s omit `hostnames` and inherit the hostname of their team's Gateway listener
(ADR 0006), which the platform substitutes.

Flux applies the platform in layers. `access` (human RBAC) depends on nothing, so people can reach
the cluster even when Kyverno is broken; RBAC objects are not pods and give Kyverno nothing to
judge. Then come `kyverno`, `policies` (ADR 0005), `platform-services`, and last `tenants` (as
amended below, `mesh` comes between the last two since increment 4, #113, and `cert-manager-crds`
before `kyverno` since #193).
`start.sh` waits until `access` is Ready and reports `tenants` without waiting on it.
Flux is at least 2.8, and every chart comes through an `OCIRepository` that verifies the
upstream signature where one exists (ADR 0012).

`stop.sh` deletes the cluster without uninstalling Flux first; the `flux` unit is removed from
state instead of destroyed. Nothing in the cluster creates AWS resources (there are no load
balancers, and Pod Identity is owned by OpenTofu), so uninstalling Flux would only risk hanging on
finalizers. (As amended in increment 3, #100, below, `stop.sh` first has Flux remove the
platform layers.) The post-destroy orphan check (ADR 0001) still runs.

## Considered Options

- **`flux bootstrap` CLI or the Flux provider's `flux_bootstrap_git`**: both commit to the repo on
  bootstrap and need a write token, so every session would push to a public repo, and the token
  would be within reach of agents.
- **An EKS add-on or managed capability**: AWS offers none for Flux (the EKS capabilities are
  Argo CD, ACK and kro).
- **An OCI artifact as the sync source**: lets the source be signed and verified, but every change
  then needs a registry push. First left to CI supply-chain controls, with GHCR as the registry;
  chosen as amended in increment 3 (#92), see below.
- **Git over HTTPS as the sync source** (the first design): needs no registry push, but
  source-controller cannot read a SHA-256 repository (see below).
- **Hostnames in team `HTTPRoute`s**: would put the test domain in a public repo or need a
  substitution step Argo CD does not have.

As amended in increment 3 (#92), Flux syncs a signed platform artifact, not Git. The first live
run of the increment 3 gate stopped at this bootstrap. The repository uses SHA-256
object IDs, and source-controller (v1.10.2, go-git) parses the remote's ref advertisement as
SHA-1 and fails with `pkt-line 3: no space after hash`. No Flux setting changes that, so as long as
Flux reads Git the platform reaches no cluster. The option "An OCI artifact as the sync source" is
therefore chosen, and the first design's sync (the repo over HTTPS) changed:

- The `FluxInstance` syncs an `OCIRepository` (`spec.sync.kind`) at the tag of the **platform
  artifact** of the session's branch in the public GHCR package, anonymously. The tag is the branch
  name with `/` as `-`. CI publishes and signs the artifact (ADR 0008).
- A `spec.kustomize.patches` entry adds `verify` (cosign keyless, GitHub Actions issuer) to the
  generated `flux-system` `OCIRepository`, with the subject pinned to the publish workflow on
  exactly the synced branch. An artifact built by another branch's run and pushed under this
  branch's tag fails verification.
- `flux-runtime-info` gains `flux_artifact_url`, `flux_sync_tag` and `flux_verify_subject`, in place of
  `flux_repo_url` and `flux_sync_ref`. The module, not the manifest, turns the branch into the tag
  and the subject, so the `FluxInstance` in Git stays free of per-session values. The variable
  `K8SHT_FLUX_REF` still takes a branch name, default `main`; a name whose tag would not be a valid
  OCI tag (`[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}`, OCI distribution spec v1.1.1) fails at plan time.
- The bootstrap's `FluxInstance` and the one in Git carry the same sync block and patch;
  `test/flux-sync.bats` compares them. Every layer's `sourceRef` names the `OCIRepository`.

Still true: no write credential and no registry or Git credential in state, in the cluster or on
the workstation. Changed: the branch must have a published artifact before a session syncs it, and
the artifact's certificate casing of the repository owner is confirmed by the first
`cosign verify` of a published artifact.

As amended in increment 3 (#100), `stop.sh` has Flux remove the platform layers before the nodes
go. The paragraph above held while nothing in the cluster blocked the teardown, but at the
increment's gate Kyverno's PodDisruptionBudget (two replicas, `minAvailable: 1`) blocked the last
node's drain, and `stop.sh` deleted budgets by kind as a stopgap. Every later layer that ships a
budget would hit the same drain. Now:

- **Flux has no root-app cascade like Argo CD's.** Deleting the `FluxInstance` uninstalls Flux and
  orphans everything Flux applied (Flux Operator docs), and `dependsOn` orders applies, not
  deletions. So the cascade is built from per-layer Kustomization deletion.
- **Order from `dependsOn`.** `stop.sh` reads the layer Kustomizations' `dependsOn` from the cluster
  and deletes them in the reverse order (today: tenants, mesh, platform-services, policies, kyverno), so
  a new layer needs no change to `stop.sh`.
- **The root sync is suspended first.** Before any layer is deleted, `stop.sh` sets the
  `fluxcd.controlplane.io/reconcile: disabled` annotation on the `FluxInstance` and
  `spec.suspend: true` on the root `flux-system` Kustomization, so that nothing applies a deleted
  layer again.
- **`deletionPolicy: WaitForTermination` on every pruned layer.** A deletion then returns once what
  the layer applied is gone from etcd, or after the layer's `spec.timeout`, whichever comes first.
  `stop.sh` runs `kubectl delete kustomization <layer> --wait` with a client-side timeout a minute
  above that `timeout`. When a layer does not finish, `stop.sh` warns, naming it, and goes on to the
  destroy: it does not fail, because the cluster is about to be deleted and the orphan check shows
  what was left.
- **`access` and `flux` are not pruned.** `access` is RBAC only (no pods, no budget), people keep
  their rights during teardown, and nothing is deleted after Kyverno's fail-closed webhooks are
  gone. Pruned: tenants, mesh, platform-services, policies, kyverno.
- **The `flux` unit is still dropped from state, not destroyed.** Deleting the `FluxInstance`
  orphans rather than prunes, so a destroy gains nothing and brings back the risk that Flux's
  finalizers hang an uninstall. The reason above stands for the unit; what changed is that the
  layers are gone first, so nothing in the cluster outlives them to block the drain.

As amended in increment 4 (#113), a layer is added between `platform-services` and `tenants`:
`mesh`. The mesh-wide objects (the `PeerAuthentication` and the `GatewayClass`) take their kinds
from CRDs that a `HelmRelease` in `platform-services` installs, and one Kustomization holding both
would fail its dry-run before it applied the chart. The order is now `kyverno`, `policies`,
`platform-services`, `mesh`, `tenants`, and `tenants` depends on `mesh` so that no team pod starts
before the mesh-wide `STRICT` applies. Teardown, read from `dependsOn` as above, is therefore
tenants, mesh, platform-services, policies, kyverno, and `stop.sh` needed no change. `access` and
`flux` are still not pruned.

As amended after the increment 6 closing gate, the suspension covers the kept `flux` layer too,
and happens in this order: the `flux` Kustomization, the `FluxInstance`'s annotation, the root.
Live on 2026-12-22 the `flux` layer (kept, `prune: false`) applied the `FluxInstance` again
mid-teardown; the annotation and the root's `spec.suspend` were null afterwards, the operator
re-applied the root, and the deleted `ingress` layer was created anew (harmless that time, as the
cluster was about to go). Presumably kustomize-controller's apply drops the fields a `kubectl`
manager wrote; that is not confirmed. A suspended `flux` layer applies nothing, and the root, which
alone could undo that suspension, is suspended last. The next stop must show no layer coming back.
`tenant-apps` joined the layers between `tenants` and the teams' workloads, and the order is read
from `dependsOn` as before (ADR 0006).

Production-grade alternative: none needed beyond this; a real cluster would not be torn down at
all, and a layer's removal would be a Git change that Flux prunes.

As amended in increment 6 (#35, decided on #103), Flux's multi-tenancy lockdown is not built. The
Flux Operator and Flux's helm and kustomize controllers stay bound to `cluster-admin`, so
`CIS-EKSAM-1.1.0 4.1.3` and `CIS-EKS-2.1.0 4.1.1` stay partial in the coverage matrix. The
lockdown would make each layer reconcile as its own ServiceAccount, but it would buy little here:

- **The platform layers need near-cluster-wide rights anyway.** `kyverno`, `platform-services`,
  `mesh` and `ingress` install CRDs, webhooks and ClusterRoles, so their scoped ServiceAccounts
  would be close to `cluster-admin`.
- **Team work never flows through Flux.** Teams deploy through Argo CD (ADR 0006), whose rights
  are limited by the AppProject and the capability's RBAC (ADR 0002). The lockdown would not
  harden the tenancy boundary.

Production-grade alternative: the lockdown (`--no-cross-namespace-refs`,
`--default-service-account` on the controllers, a scoped ServiceAccount per layer), together with
an artifact that only a protected branch can sign, which this blueprint already has.

As amended before increment 8 (#193), a layer is added before `kyverno`: `cert-manager-crds`,
cert-manager's CRDs from a vendored file, with the chart's own CRD install off. After a start from
stopped, the background scan of `restrict-ingress-ca-issuer` reported no `Certificate` or
`CertificateRequest`: the CRDs came with `platform-services`, 40 seconds after the policy, and
Kyverno 1.20.0's reports controller resolves a policy's kinds only when the policy itself changes.
So a kind that a background policy matches must be installed before `kyverno`. Of the platform's
policies only this one matched a kind that arrived later: the others match built-in kinds and
EKS's `ApplicationNetworkPolicy`, which the cluster serves before Flux starts. `mise run evidence`
now fails when a policy has no background result although the cluster holds objects it matches.
Upstream fixed the controller on `main` (kyverno/kyverno#19030), in no release as of 2026-12-24.

The price is a window in which the cert-manager kinds exist and no policy judges them: from this
layer until the `policies` layer is Ready. In it, only full administrators can create them: the
provisioner, a platform engineer who impersonates `platform-elevated`, and Flux's controllers,
which apply only the signed platform artifact. The personas' roles read these kinds at most, and
neither the Argo CD capability's access policies nor `k8sht:argocd-deploy` name them (the roles
cert-manager's chart aggregates to `admin` and `edit` arrive later, with the chart, and this repo
binds neither). cert-manager is not running yet either, so nothing is signed in the window, but a
request left there would be signed once it starts: the policy refuses only creates and updates, and
the background scan reports it. The window opens once per session, on a cluster that holds no
workload but Flux.

Considered instead: restarting the reports controller after `platform-services` (a manual or
scripted step on every start), and moving `kyverno` and `policies` behind `platform-services`
(cert-manager would then start before any policy is enforced, which is the wider window).
Production-grade alternative: the same order; drop the layer once a Kyverno release retries kinds
it could not resolve.
