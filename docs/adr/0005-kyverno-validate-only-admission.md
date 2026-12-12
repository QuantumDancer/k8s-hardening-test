# Kyverno as the only policy engine, validate-only and fail-closed

Pod Security Admission enforces the pod-level rules: `restricted` on every product-team
namespace, and the lowest level each platform namespace needs. Everything it cannot express is
enforced by Kyverno 1.20, the only policy engine, through its CEL policy types (`ValidatingPolicy`,
`ImageValidatingPolicy`). Kyverno was chosen because it is the one engine that verifies image
signatures and attestations at admission without an extra component, which OWASP K04 (2025)
needs, and the CEL types carry over to native ValidatingAdmissionPolicy. Kyverno 1.20 supports
Kubernetes 1.34 to 1.37, which limits the version the cluster can be pinned to.

The engine only accepts or rejects resources; it never mutates or generates them. Per-namespace
defaults (default-deny `NetworkPolicy`, `ResourceQuota`, `LimitRange`) are written by Flux when a
team is onboarded. A team's manifests in Git are exactly what runs, so Argo CD shows no drift from
mutations. This matters because the managed Argo CD capability may not let us set the compare
options that mutation needs.

Policies apply to every namespace except `kube-system`, `flux-system` and Kyverno's own. A platform
workload that cannot comply gets a **policy exemption**: a `PolicyException` that names the
resource, kept in a platform-owned namespace that teams cannot write to. Every policy is enforced
from the first session, and every rejection message names the control and the fix.

As amended in increment 3 (#90), one more namespace is excluded, from one policy only:
`flux-operator-bootstrap` is excluded by name from `require-no-privilege-escalation`
(`CIS-EKSAM-1.1.0 4.2.5`), where the first design had a `PolicyException` (spec #82, stories 30
and 38). The upstream bootstrap module's Job pod has no securityContext input and leaves
`allowPrivilegeEscalation` unset, and its pod name is generated, so an exception cannot name it
(and a wildcard would widen to every pod in the namespace anyway). The namespace is owned by the
`flux` unit, enforces PSA `baseline` and is on the PSA level allowlist
(`require-namespace-psa-level.yaml`); the other 4.2.x policies judge it, because the Job uses
nothing they forbid. The production alternative is a bootstrap Job whose pod sets the field, which
makes the exclusion unnecessary.

Kyverno's default resource filters also keep `kube-public` and `kube-node-lease` out of admission,
so no policy judges what is created in them. Their PSA labels, set by Flux
(`platform/policies/namespaces/namespace-labels.yaml`), are the control there.

Every policy is enforced by Kyverno's webhook, and the webhook fails closed. If Kyverno is down,
the requests it covers are rejected. Flux orders the bootstrap as Kyverno, then the policies, then
the team namespaces and AppProjects, so no team workload starts unchecked. Two admission replicas
run across both AZs on the On-Demand `platform` pool. The background and cleanup controllers are
off because nothing uses them.

## Considered Options

- **OPA Gatekeeper**: policies in Rego, it can verify images only through Ratify (whose v2 is still
  in beta), its mutation cannot create resources, and its webhooks don't block requests by default
  when they fail.
- **ValidatingAdmissionPolicy alone**: needs no webhook, but cannot verify image signatures.
- **ValidatingAdmissionPolicy plus a separate image verifier** (e.g. Sigstore policy-controller):
  two engines, with two different kinds of exemption.
- **Generating Kyverno policies as native VAPs**: the API server keeps enforcing the rejection
  rules while Kyverno is down. This is the production option. It was rejected here because image
  verification still needs the webhook, giving two ways to enforce, and because it is unverified
  how a `PolicyException` carries over into a generated VAP. Each policy can be switched to this
  later without being rewritten.
- **Mutating and generating policies** (defaults injected, `NetworkPolicy` per namespace): no
  manual work for teams, but what runs differs from Git, and Argo CD shows drift.
- **Upstream policy chart**: brings in policies that cite no control and need exemptions just to
  stay quiet. Policies are written in this repo instead, with a comment naming any upstream policy
  they borrow from.
