# Humans authorize through RBAC; only the provisioner and Argo CD hold EKS access policies

Every human signs in through IAM Identity Center: one group and one permission set per persona
and product team, with 1-hour sessions and MFA at every sign-in. A permission set per persona
alone would give both teams' leads one IAM role, and so one access entry whose groups RBAC could
not tell apart. Each group's `AWSReservedSSO_*` role gets an EKS
access entry (`authenticationMode=API`) that carries **only Kubernetes group names**, bound by
Flux-managed RBAC. The platform engineering team is included. Apart from the Argo CD capability
(below), the only principal with an EKS access policy (`AmazonEKSClusterAdminPolicy`, cluster
scope) is the **provisioner**. The
provisioner is a project-scoped IAM role that Terragrunt assumes to create the cluster and
bootstrap Flux. The cluster is created with `bootstrapClusterCreatorAdminPermissions=false`, and
the provisioner's access entry is declared explicitly. Assuming the provisioner is also the
**break-glass** path. The per-session units, kubectl and `start.sh`/`stop.sh` all reach it through
one local AWS profile whose `credential_process` assumes the role and caches the credentials in
`$XDG_RUNTIME_DIR`, assuming again only when they expire. Applies during a session then cost one
assumption per hour of work, not one per unit or command. `start.sh` and `stop.sh` clear the
cache first, so each makes its own assumption with the session name `start` or `stop`, and
`stop.sh` clears it again at the end. Other callers use `apply`, and the break-glass runbook uses
`break-glass`. Every assumption raises an alert (ADR 0014).

OWASP K02 (2025) asks for rights "through a single authorization method". EKS access policies are a
webhook authorizer that `kubectl auth can-i` and RBAC scanners cannot see. Giving one to the
platform admin, as the research suggested, would have put the most powerful human outside the
scans. Some access policy is unavoidable, though: access-entry groups cannot start with `system:`,
and RBAC exists only after Flux reconciles. So the policy goes to the one non-human role that
bootstraps Flux. That satisfies `CIS-EKSAM-1.1.0 4.1.1` (cluster admin policy only on a
documented administrator), and the matrix marks K02 as partial with `list-associated-access-policies`
evidence. AWS recommends access policies "for most" principals. Every persona here needs a rule set
no managed policy offers (reads without Secrets, scoped impersonation), which is the case
`CIS-EKSAM-1.1.0` 4.1.1 and 5.5.1 reserve RBAC for.

The platform engineering team holds least-privilege everyday rights and **elevates** by
impersonating one `platform-elevated` user/group bound to `cluster-admin`. Its `impersonate` grant
is limited to those resource names (K02's pattern, `CIS-EKSAM-1.1.0 4.1.8`). Just-in-time access with approval is
an **exception**: a one-person experiment has no one to approve. The everyday rights are read-only:
a rollout restart needs `patch` on the workload, which RBAC cannot narrow to the restart
annotation, so it goes through elevation, audited under the person's own name. A Kyverno rule
that allowed only restart patches was rejected: it would put authorization into the admission
engine, a second authorization method.

Identity Center lives in the management account. Its administration is delegated to the
shared-services account, as in AWS's Security Reference Architecture. That way the experiment
sandbox, where agents run, cannot grant itself access to other accounts. This project's bootstrap
owns its prefixed groups, test users, permission sets and assignments, and applies them with the
shared-services profile, never from `start.sh`/`stop.sh`. The delegation itself is an organization
change, recorded in the AWS organization's own repo, per its ADR on organization changes.

Argo CD is the managed EKS capability, with native Identity Center sign-in. No identity holds a
standing Argo CD ADMIN: AppProjects and Applications change only through Git.

The capability is the second holder of EKS access policies. EKS creates its access entry itself,
with `AmazonEKSArgoCDClusterPolicy` and `AmazonEKSArgoCDPolicy`, which cover Argo CD's own objects
and can create namespaces and CRDs. Those policies stay if AWS needs them; implementation checks
whether they can be removed. Anything they don't cover, which is all deploying, goes through
Kubernetes groups on the same entry, bound by Flux-managed RBAC: read across the cluster, write
only the tenancy contract's allowed kinds in team namespaces (ADR 0006). The AppProject is the
first limit and RBAC the second, so a wrong AppProject cannot write outside team namespaces. The
matrix marks K02 as partial for this too.

## Considered Options

- **Access policy for the platform admin, RBAC for the rest** (the research's suggestion): rejected
  because it mixes authorizers for the most powerful human, against K02.
- **Access policies only**: no managed policy expresses the personas' custom rules.
- **Standing `cluster-admin` for platform engineering**: simpler, but it is the standing privilege
  K02 warns about.
- **Reusing the sandbox's existing `tf-admin` role as the provisioner**: it lacks EKS and IAM
  permissions, and its trust allows any principal in the account.
- **A least-privilege provisioner policy**: deferred. The provisioner holds `AdministratorAccess`,
  recorded as an exception, because a hand-written policy covering EKS, IAM, KMS, VPC and GuardDuty
  is a project of its own.
- **A separate dormant break-glass role**: adds an identity without adding a capability, because
  the provisioner already reaches the cluster when RBAC is broken.
- **Delegating Identity Center to the sandbox, or applying from the management account**: the
  first opens a path from the sandbox to every account, the second puts organization-wide
  credentials in this repo.
- **Self-hosted Argo CD via Dex** (SAML connector unmaintained, or GitHub as a second identity
  store): rejected in favour of the managed capability. Installed by Flux, it would be authorized
  by RBAC alone and make K02 fully implemented. That is not worth a weaker sign-in path and an
  Argo CD to run and harden.
- **Namespace-scoped `AmazonEKSEditPolicy` for the Argo CD capability**: a further access policy
  that scans cannot see, and it includes Secrets.

As amended in increment 6's research (#35), the capability's AWS policies grant more than its own
objects. `AmazonEKSArgoCDClusterPolicy` creates, updates and deletes any namespace and creates
CRDs, cluster-wide. `AmazonEKSArgoCDPolicy` holds full rights on Secrets in the `argocd`
namespace. AWS maintains both and applies changes to them on existing capabilities, so removing
them is probably unsupported. The AppProject still keeps Argo CD from syncing a Namespace or CRD
(no cluster-scoped kinds, no `CreateNamespace`), so the exposure is the capability's own identity,
which AWS runs. A Kyverno rule denying it was not chosen, for the same reason as the restart rule
above: it would be a second authorization method. The coverage matrix records the namespace and
CRD rights as an **exception**, with `list-associated-access-policies` as evidence. If a live
check shows the policies can be disassociated without breaking the capability, they are removed.

The deploy RBAC binds the `k8sht:argocd` group. The access entry EKS creates accepts
`kubernetesGroups` (live check, #151), but creates the entry with none, so the `argocd` unit sets the
group on it after the capability exists (an AWS CLI call from a `terraform_data`, not an
`aws_eks_access_entry`, which cannot adopt an entry that appears during apply).

The six Identity Center group IDs that the Argo CD role mappings and the AppProjects use are
**confidential values**: they are listed in `confidential-values.example`, and evidence shows them
as placeholders.
