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
in the `argocd` namespace, pointing at `teams/<team>/deploy/` (the team's app code sits beside it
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
