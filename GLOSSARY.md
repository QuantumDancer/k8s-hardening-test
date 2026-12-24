# k8s-hardening-test

A blueprint for a security-hardened EKS cluster, benchmarked against the OWASP Kubernetes Top 10 and
the CIS Amazon EKS Benchmark, shared by simulated product teams.

## Benchmarking

**Control**:
A single numbered requirement from a benchmark (an OWASP Kubernetes Top 10 item or a CIS EKS
recommendation), cited by its benchmark, edition and ID wherever the blueprint implements it.
_Avoid_: check, rule, requirement

**Target benchmark**:
The CIS benchmark edition the blueprint is measured against: the CIS EKS Auto Mode Benchmark, since
the cluster runs on Auto Mode.
_Avoid_: the CIS benchmark, CIS EKS (unqualified)

**Benchmark delta**:
The controls of the standard CIS EKS Benchmark that differ from, or are missing in, the **target
benchmark**, tracked separately so the standard-EKS view is not lost.
_Avoid_: diff, extra controls

**Coverage matrix**:
The document mapping every control to its status in the blueprint (planned, implemented, partial,
AWS-managed, not applicable, or exception) with a link to where it is implemented.
_Avoid_: compliance report, checklist

**Planned**:
The status of a control whose area has not been built yet; it may only remain until that area's
implementation is finished.
_Avoid_: TODO, open, pending

**Not applicable**:
The status of a control whose subject does not exist in the blueprint (e.g. a registry control
when no such registry is used), always recorded with that reason; distinct from an **exception**,
where the subject exists and is consciously left uncontrolled.
_Avoid_: N/A, skipped, out of scope

**Exception**:
A control the blueprint consciously does not implement, recorded with the reason (e.g. cost of an
ephemeral cluster, requires a multi-account organization).
_Avoid_: waiver, gap, skip

**Policy exemption**:
A named carve-out that excuses one resource from one admission policy, granted to a platform
workload that cannot comply; distinct from an **exception**, which concerns a whole control.
_Avoid_: exception, waiver, allowlist entry

**PSA level allowlist**:
The platform's list of namespaces permitted to enforce a Pod Security Admission level above
`restricted`, each with the highest level it may use; every other namespace is capped at
`restricted`. It widens what a whole namespace may do, whereas a **policy exemption** excuses one
resource from one policy.
_Avoid_: exemption, exception, permitted list

**Evidence**:
Scan or test output that demonstrates a control's status against a running cluster, as opposed to
the claim in the coverage matrix.
_Avoid_: proof, audit

**Attestation**:
A signed statement the pipeline makes about one image (its provenance, SBOM, vulnerability scan or
test result), checked at admission; distinct from **evidence**, which is about a running cluster.
_Avoid_: signature, certificate, scan report

**Toolbox**:
An attested **product team** image holding shell tools, run only by the **platform** to produce
**evidence**: attached to a running workload, or as a short-lived probe pod. Never part of a team's
deploy manifests.
_Avoid_: debug image, attacker pod, sidecar

## Ownership

**Platform**:
Everything the platform owner provides and reconciles: base infrastructure and cluster-wide
services, delivered through OpenTofu and Flux.
_Avoid_: infra, base layer

**Layer**:
One of the **platform**'s ordered Flux units (`access`, `cert-manager-crds`, `kyverno`,
`policies`, `platform-services`, `mesh`, `ingress`, `tenants`, `tenant-apps`), each reconciled only
after those it depends on are ready.
_Avoid_: stage, phase, tier

**Platform artifact**:
The signed snapshot of the **platform**'s manifests, published from one branch at one commit,
that a cluster's Flux syncs in place of the repository itself. Published from `main` on every
change, and from a work branch only when a **session** needs it.
_Avoid_: bundle, image, release

**Team artifact**:
The signed snapshot of one **product team**'s deploy manifests, published from one branch at one
commit beside the **platform artifact**, that Argo CD syncs for that team in place of the
repository. Each team's Argo CD project admits only its own team artifact.
_Avoid_: team bundle, team image, app package

**Product team**:
A simulated tenant that deploys its own applications to the cluster through Argo CD, within the
boundaries the platform enforces.
_Avoid_: tenant team, app team, customer

**Platform engineering team**:
The central team that owns and administers the platform, cluster-wide.
_Avoid_: ops, admins, SRE

**IT security team**:
The central team with cluster-wide read-only access for audit and review.
_Avoid_: auditors, SecOps

**Team lead** / **Developer**:
The two roles within each product team; the team lead holds more authority over the team's own
namespaces and Argo CD project than a developer.
_Avoid_: owner, maintainer, engineer

**Tenancy contract**:
What a product team is given (namespaces, Argo CD project, access) and what the platform enforces
on it.
_Avoid_: tenant model, onboarding

**Team namespace**:
A namespace the **platform** creates for one **product team**, which owns what runs in it. It
starts isolated and opens only what the team allows within the **tenancy contract**.
_Avoid_: product namespace, tenant namespace, app namespace

**Platform namespace**:
Every namespace that is not a **team namespace**, owned by the **platform engineering team**. Team
namespaces cannot reach one unless a platform rule allows it.
_Avoid_: system namespace, infra namespace

## Access

**Provisioner**:
The dedicated, non-human identity that provisions the **platform**'s base infrastructure and creates
the cluster; never used for everyday work. The only identity whose cluster rights bypass in-cluster
RBAC.
_Avoid_: operator, admin, cluster creator, deployer, pipeline role

**Account bootstrap**:
The standing part of the **platform** that outlives every session: the Identity Center groups,
users and permission sets, the **provisioner**, and the alert topics. Created once and torn down
only when the experiment ends; distinct from the Flux bootstrap, which is per session.
_Avoid_: bootstrap (unqualified), `_global`, base infra

**Workstation**:
The single machine outside AWS from which the blueprint is provisioned and administered; its egress
IPv4 address is the only source allowed to reach the cluster's public API endpoint, and that address
or its IPv6 /64 the only sources Access admits to the published applications.
_Avoid_: laptop, client, bastion

**Publishing**:
Making an application reachable from the internet under its own hostname on the shared Gateway,
only through the Cloudflare tunnel and behind Access. A **product team** is granted it at
onboarding; the **platform** uses it for its own read-only tools.
_Avoid_: exposing, ingress (for the grant itself), going public

**Ingress CA**:
The per-**session** certificate authority, created inside the cluster, that signs the shared
Gateway's certificates; only `cloudflared` trusts it, so the hop from the tunnel to the Gateway is
encrypted although the Gateway is outside the mesh.
_Avoid_: cluster CA (the Kubernetes API server's own), root CA, platform CA

**Kubernetes operator**:
A controller that reconciles custom resources inside the cluster; always written in full, never as
bare "operator".
_Avoid_: operator

**Elevation**:
A **platform engineering team** member temporarily acting with full cluster rights on top of their
least-privilege everyday rights, recorded in the audit log under their own name.
_Avoid_: sudo, escalation, admin mode

**Break-glass access**:
Cluster access through the **provisioner** when every normal path (including **elevation**) is
broken, used only in emergencies and following a written runbook.
_Avoid_: emergency account, root access

## Sessions

**Session**:
One working period with a running cluster: everything per-session is built at its start and torn
down at its end, so nothing but the **account bootstrap** exists on AWS between sessions.
_Avoid_: run, environment, sandbox (which is the account)

**Orphan check**:
The search after teardown for anything the project created that a **session** left behind; a
leftover fails the teardown, except the few kinds of leftover that are expected and named.
_Avoid_: cleanup check, leak check, drift check

**Watchdog**:
The process `start.sh` and `stop.sh` run beside Terragrunt (`scripts/session-watch.sh`): it reads
the cluster every 30 seconds, reports a failure when it first appears, and interrupts the run when
a known failure has lasted past its grace window, so a hang ends in minutes with a diagnosis.
_Avoid_: monitor, supervisor, health check

## Confidentiality

**Confidential value**:
An account-specific value (account ID, test domain, workstation IP and IPv6 prefix, SSO names) that is not a
credential but must not appear in the public repo or its issues; replaced by a named placeholder
such as `<sandbox-account-id>`. Distinct from a secret, which grants access.
_Avoid_: secret, sensitive data, PII
