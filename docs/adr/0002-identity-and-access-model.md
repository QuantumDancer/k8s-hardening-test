# Humans authorize through RBAC; only the provisioner holds an EKS access policy

Every human signs in through IAM Identity Center: one group and one permission set per persona,
with 1-hour sessions and MFA at every sign-in. Each persona's `AWSReservedSSO_*` role gets an EKS
access entry (`authenticationMode=API`) that carries **only Kubernetes group names**, bound by
Flux-managed RBAC. The platform engineering team is included. The only principal with an EKS
access policy (`AmazonEKSClusterAdminPolicy`, cluster scope) is the **provisioner**. The
provisioner is a project-scoped IAM role that Terragrunt assumes to create the cluster and
bootstrap Flux. The cluster is created with `bootstrapClusterCreatorAdminPermissions=false`, and
the provisioner's access entry is declared explicitly. Assuming the provisioner is also the
**break-glass** path.

OWASP K02 (2025) asks for rights "through a single authorization method". EKS access policies are a
webhook authorizer that `kubectl auth can-i` and RBAC scanners cannot see. Giving one to the
platform admin, as the research suggested, would have put the most powerful human outside the
scans. Some access policy is unavoidable, though: access-entry groups cannot start with `system:`,
and RBAC exists only after Flux reconciles. So the policy goes to the one non-human role that
bootstraps Flux. That satisfies CIS EKS Auto Mode v1.1.0 4.1.1 (cluster admin policy only on a
documented administrator), and the matrix marks K02 as partial with `list-associated-access-policies`
evidence. AWS recommends access policies "for most" principals. Every persona here needs a rule set
no managed policy offers (reads without Secrets, rollout restart without exec, scoped
impersonation), which is the case CIS 4.1.1/5.5.1 reserve RBAC for.

The platform engineering team holds least-privilege everyday rights and **elevates** by
impersonating one `platform-elevated` user/group bound to `cluster-admin`. Its `impersonate` grant
is limited to those resource names (K02's pattern, CIS 4.1.8). Just-in-time access with approval is
an **exception**: a one-person experiment has no one to approve.

Identity Center lives in the management account. Its administration is delegated to the
shared-services account, as in AWS's Security Reference Architecture. That way the experiment
sandbox, where agents run, cannot grant itself access to other accounts. This project's bootstrap
owns its prefixed groups, test users, permission sets and assignments, and applies them with the
shared-services profile, never from `start.sh`/`stop.sh`. The delegation itself is an organization
change, recorded in the AWS organization's own repo, per its ADR on organization changes.

Argo CD is the managed EKS capability, with native Identity Center sign-in. No identity holds a
standing Argo CD ADMIN: AppProjects and Applications change only through Git.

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
  store): rejected in favour of the managed capability.
