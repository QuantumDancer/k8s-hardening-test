# One namespace per team, isolated by default, opened only by the teams on both ends

Each **product team** (`storefront` and `payments`) gets exactly one namespace, named after the
team, which Flux creates at onboarding together with the team's `ResourceQuota`, `LimitRange`,
default-deny network policy, AppProject and one Argo CD `Application`. Teams cannot create
namespaces; a second one is a platform change to the team's onboarding entry. Both teams share the
`product` NodePool (ADR 0003) and get the same quota: CPU and memory requests, a memory-limit
total, object counts, no persistent volume claims yet, and zero `LoadBalancer` and `NodePort`
Services behind the Kyverno rule that already forbids them.

The `LimitRange` sets only per-container minimums and maximums, never defaults. Defaults would
mutate pods at admission, against ADR 0005's rule that what runs is what Git says. Instead, a
Kyverno policy requires explicit CPU and memory requests and a memory limit. CPU limits are not
required: they throttle without isolating anything the requests and the quota don't already
isolate. Further Kyverno rules on team pods: no toleration of the `platform` taint or scheduling
onto the platform pool, and no service account token unless the team's own `ServiceAccount` opts
in. Team images come only from the team's own GHCR path, by digest, with the attestations
ADR 0012 requires.

Argo CD admits only an allowlist of namespaced kinds (`Deployment`, `StatefulSet`, `Job`,
`CronJob`, `Service`, `ConfigMap`, `ServiceAccount`, `ApplicationNetworkPolicy`, `HTTPRoute`,
`HorizontalPodAutoscaler`, `PodDisruptionBudget`, Istio `AuthorizationPolicy`) and no cluster-scoped kinds. RBAC objects,
`PolicyException`, Argo CD objects and `Secret` are left out: the repo is public, and teams
need no secrets (ADR 0013); if ASCP is ever built, `SecretProviderClass` joins the list. AppProjects cannot
restrict a path inside a repository, so teams never write `Application`s: Flux writes one per team
in the `argocd` namespace, pointing at `teams/<team>/deploy/` (as amended in increment 6 below,
through a signed team artifact of that directory; the team's app code sits beside it
in `teams/<team>/src/`, out of Argo CD's view) with the team's namespace as its only destination. It syncs automatically with `prune` and `selfHeal`. A commit by one team into another
team's directory is a matter for Git review, which a one-person repo cannot simulate; the coverage
matrix records it as an **exception**.

Every team namespace starts isolated: ingress and egress are denied, within the namespace too,
except DNS. Teams then write their own policies, including to other teams' apps and to external
APIs by FQDN. Traffic between two teams needs both to allow it: the caller's egress and the
callee's ingress, each in its own namespace, so `payments` is unreachable unless it says so (OWASP
K07). Teams cannot override the platform's rules: no IMDS, no node or control-plane addresses, no
platform namespaces except DNS and ingress from the Gateway, no AWS service endpoints unless the
platform has given the workload AWS access (below), no catch-all or bare-IP internet egress. FQDN rules name exact hosts or a wildcard prefix
on a registrable domain. ADR 0011 says how these are built.

Publishing and cloud access are opt-in, granted by the platform per team. A team that publishes
gets one hostname, `<team>.<test-domain>`, as its own listener on the shared Gateway, whose
`allowedRoutes` select the team's namespace by `kubernetes.io/metadata.name`, a label the API
server sets and nobody can forge. A route that claims another team's hostname is simply not
accepted, so no admission policy is needed. Apps of one team share the hostname by path. Here
`storefront` publishes and `payments` is reached only from inside the cluster. Team workloads have
no AWS identity. A workload that needs a managed service (a database, say) gets a Pod Identity
association, owned by OpenTofu and scoped to that team, which closes OWASP K08 by default.

## Considered Options

- **Several namespaces per team** (per app or per environment): nothing yet needs them, and the
  onboarding entry can add one later.
- **`LimitRange` defaults**: no manual work for teams, but pods differ from Git.
- **A resource denylist in the AppProject**: every kind added to the cluster later would be open to
  teams until someone remembers to deny it.
- **Two-level hostnames (`<app>.<team>.<test-domain>`)**: Cloudflare's free Universal SSL covers
  only one subdomain level, so this needs Advanced Certificate Manager. **`<team>-<app>` prefixes**
  cannot be a listener wildcard and would need a Kyverno hostname policy instead of the Gateway's
  own binding.
- **Teams writing their own `Application`s** (Applications in any namespace, or app-of-apps):
  AppProjects match repository URLs only, so nothing would keep a team inside its directory.
- **Platform-only network policies**: teams could not reach each other or external APIs without a
  platform change for every connection.

As amended in increment 6 (#35), Argo CD syncs a signed **team artifact** per team, not the Git
repository. The repository uses SHA-256 object IDs, which Argo CD cannot read: it resolves refs
with go-git v5 and models commits as 40-character SHA-1 (argoproj/argo-cd#19462, open). This is
the same failure that moved Flux to the platform artifact (ADR 0007). So:

- **One artifact per team.** `publish.yml` packs `teams/<team>/deploy/` with ORAS as
  `application/vnd.oci.image.layer.v1.tar+gzip`, the layer type Argo CD accepts. The managed
  capability cannot widen that list, and `flux push artifact` writes a Flux-specific type. It
  signs each artifact with cosign keyless and tags it like the platform artifact, by branch and by
  commit, in the same job on every run, without path filtering. `start.sh`'s artifact guard
  checks each team's artifact against `teams/<team>/deploy/`, as it checks the platform's folders.
- **The source boundary is now real.** Each AppProject's `sourceRepos` names only its own team's
  artifact. A commit into another team's directory still reaches that team's artifact, so the
  Git-review **exception** above stands.
- **The Application** points at `oci://<team artifact>` with `path: .` and `targetRevision` set
  to the session's branch tag. It carries Argo CD's resources finalizer, so deleting the
  `tenant-apps` layer at `stop.sh` removes the team's workloads, PodDisruptionBudgets included,
  while the capability still runs (see the amendment on the layer split below).
- **Signatures are checked in evidence only.** Argo CD's source integrity covers GPG-signed Git
  commits and Helm provenance, not cosign. `mise run evidence` runs `cosign verify` on the synced
  digests, and the coverage matrix records `OWASP-K8S-2025 K04` as partial for team sources.
  Production-grade alternative: separate team repositories on SHA-1 Git with GPG-signed commits
  checked by the AppProject's source integrity, or a cosign check gating promotion.

Considered and not taken: publishing a team's artifact only when its folder changed. It needs
branch tags copied onto `main`'s digests, and evidence that accepts two signing identities. It
pays off with per-team repositories and pipelines, not in a one-person monorepo. Moving the
platform artifact to the standard layer type, so that both tools read one format, would change a
working pipeline for no new control. A SHA-1 mirror of the repository would be a second source of
truth.

As amended in increment 6's research (#35), the `LimitRange` holds only `type: Pod` items: min
`cpu: 10m` and `memory: 16Mi`, max `memory: 2Gi`. A `type: Container` item mutates pods after all.
When it sets `max` without a default, Kubernetes copies `max` into the default limit and the
default request (`SetDefaults_LimitRangeItem`), and the LimitRanger admission plugin writes those
into every container that lacks them. Pod items have no defaulting path and only check the pod's
sums. A Pod `max` rejects a pod that sets no limit for that resource, so there is no CPU `max`:
it would make CPU limits mandatory, which this ADR rejects. The namespace's CPU request quota
bounds CPU instead. Per-container bounds in Kyverno were not chosen, because they would duplicate
a native check.

The Kyverno resources rule covers `containers` and `initContainers`, not `ephemeralContainers`.
Kubernetes forbids `resources` on an ephemeral container, so including them would block
`kubectl debug` and the toolbox (ADR 0015). RBAC on `pods/ephemeralcontainers` governs those. The
rule also rejects pod-level `spec.resources`, so resources have one form to check.

As amended in increment 6 (#153), there is no cross-team read in Argo CD. This ADR first expected
every team group to hold the global VIEWER role, because the managed capability admits no user
without a global role, and VIEWER to let each team read the other's Applications. Every group still
holds it, but live on 2026-12-22 it only admitted the user and granted no read of any project's
Applications. Each team saw
only its own project through its project role, and platform engineering saw both through the lead
roles. IT security saw nothing until an `auditor` role (`get` only) was added to both AppProjects,
which it now reads without being able to sync. Kubernetes RBAC still confines each team to its own
namespace, and the evidence shows it.

The capability's controller reads most kinds cluster-wide but no Secrets, so Argo CD's cluster
cache failed on the first forbidden list and nothing synced. `resource.respectRBAC: normal` in a
user-created `argocd-cm` drops a kind the capability may not read instead of failing the cache.
`strict` was not chosen because it still errors for a kind allowed in one namespace and forbidden
in another, and widening the read to `*` would give the capability Secrets everywhere.

As amended after the increment 6 closing gate (#152), the Applications are their own Flux layer,
`tenant-apps`, which depends on `tenants`, and `tenants` keeps the AppProjects, the cluster Secret,
`argocd-cm`, the deploy RoleBindings and the namespaces. The first live stop (2026-12-22) deleted
all of them in one layer: Flux pruned the AppProjects with the Applications, each Application's
finalizer then failed with `app project not found`, and the layer ran into its 5 minute timeout,
so the workloads went with the namespace prune, not through Argo CD. With the split, `stop.sh`
deletes `tenant-apps` first (reverse `dependsOn`, `deletionPolicy: WaitForTermination`, timeout 10
minutes against about 3.5 minutes seen for the cascade), and the finalizers empty the team
namespaces while the AppProject, the cluster registration and the capability's RBAC still exist.
This has not run live yet: the next stop must show the Applications gone before `tenants` starts
deleting, and no `DeletionError`.

As amended in increment 6 (#153), the Pod Identity grant is the `team-access` unit: a map of team to
ServiceAccount to an optional policy, with one IAM role and one association per entry. A role's
trust admits `pods.eks.amazonaws.com` only when the session tags `kubernetes-namespace` and
`kubernetes-service-account` name the entry, so another ServiceAccount or namespace cannot assume
it even if it learns the role's ARN. The unit applies before the `flux` unit, because the Pod
Identity webhook injects credentials only into pods created after their association exists. `payments`
has the opt-in label and its one entry, `payments/payments`, has no permission policy yet. Its
deploy directory holds a smoke Job (a pinned `aws-cli` image running `sts get-caller-identity`) and
the `ApplicationNetworkPolicy` to the regional STS endpoint that only an opted-in namespace may
write. Increment 7 (#36) removes or replaces the Job once team image admission lands.

As built in increment 7 (#170), the Job is replaced by the `payments` Deployment, on the service's
own attested image (ADR 0012). The service logs its caller identity once at startup, `mise run
evidence` reads it from there, and the same egress rule to STS now selects the service's pods. The
manifest sets `AWS_REGION` itself: AWS documents only the two credential variables as injected by
Pod Identity, and the SDK needs a region.
