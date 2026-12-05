# Research: human sign-in to EKS and Argo CD

Ticket: [#6 EKS developer sign-in options](https://github.com/QuantumDancer/k8s-hardening-test/issues/6)
(map: #1). Researched 2026-12-05 against AWS, Argo CD, Dex, kube-bench and OWASP primary sources.

## Question

How do the six personas (platform engineering team: admin; IT security team: read-only; a team
lead and a developer in each of two product teams) sign in to the EKS cluster and to Argo CD, in a
single sandbox AWS account with nothing running between sessions? Compare IAM Identity Center →
IAM roles → EKS access entries with an EKS OIDC identity provider backed by an external IdP, and
combinations. Cover Argo CD SSO, CIS EKS / OWASP controls, cost, and the problem of an IdP hosted
in the cluster it protects.

## Short answer

- **EKS:** use IAM Identity Center permission sets → `AWSReservedSSO_*` roles → **access entries**
  in `API` authentication mode. It costs nothing, is already how the owner signs in, survives an
  ephemeral cluster (access entries are EKS API objects created by OpenTofu with the cluster), and
  has no chicken-and-egg problem. IAM authentication can't be switched off on EKS anyway, so any
  OIDC design still has to secure the IAM path too.
- **EKS OIDC identity provider** is a real option only with an IdP whose issuer URL is publicly
  reachable with a publicly trusted certificate. If that IdP runs in the cluster, the cluster's
  sign-in depends on itself. If it runs outside (Cognito, a SaaS IdP), it adds a second identity
  store but no control that the IAM path doesn't already cover. GitHub on its own is not an OIDC
  provider for users (it is an OAuth2 source behind Dex).
- **Argo CD:** the Identity Center choice works with all three Argo CD options. They differ in how
  well they fit the standing preferences:
  1. **EKS Capability for Argo CD** (managed): native Identity Center SSO, no local users, about
     $0.03/h + $0.0015 per Application-hour (us-east-1). But AWS installs Argo CD, not Flux, which
     conflicts with the map's "Argo CD installed and configured by Flux".
  2. **Self-hosted Argo CD + Dex SAML connector → Identity Center SAML app**: the Argo CD-documented
     path, but Dex marks its SAML connector as *unmaintained and likely vulnerable to authentication
     bypass*, and Argo CD's own page calls the group mapping a workaround.
  3. **Self-hosted Argo CD + Dex GitHub connector** (or another OIDC IdP): well supported, but
     Argo CD then uses a different identity source from the cluster.
- **Testing the personas:** Argo CD authorizes the *user and its groups*, not the AWS role. One
  human holding six permission sets is fine for `kubectl` (one AWS profile per role), but testing
  Argo CD RBAC needs **separate Identity Center users per persona** (or per-persona GitHub
  accounts/teams under option 3).

## 1. IAM Identity Center → IAM roles → EKS access entries

### How it works

- An access entry ties **one** IAM principal to Kubernetes permissions. The permissions come from
  AWS-managed **access policies** (namespace or cluster scope), from **Kubernetes group names**
  bound by your own RBAC, or from both
  ([access entries](https://docs.aws.amazon.com/eks/latest/userguide/access-entries.html),
  [create access entries](https://docs.aws.amazon.com/eks/latest/userguide/creating-access-entries.html)).
- Role ARNs in access entries *may include a path*. ARNs in `aws-auth` can't. That matters because
  Identity Center roles live under `/aws-reserved/sso.amazonaws.com/[region/]`
  ([creating access entries](https://docs.aws.amazon.com/eks/latest/userguide/creating-access-entries.html)).
- The username EKS generates for a role is
  `arn:aws:sts::<acct>:assumed-role/<role>/{{SessionName}}` (path stripped). For Identity Center
  sessions the session name is the user, so audit logs show the person, not only the role
  ([same page](https://docs.aws.amazon.com/eks/latest/userguide/creating-access-entries.html)).
- Authentication modes are `CONFIG_MAP`, `API_AND_CONFIG_MAP` and `API`. The API default is
  `CONFIG_MAP`, so set `API` explicitly. Switching to a mode with the EKS API can't be undone.
  `bootstrapClusterCreatorAdminPermissions` defaults to `true`
  ([CreateAccessConfigRequest](https://docs.aws.amazon.com/eks/latest/APIReference/API_CreateAccessConfigRequest.html),
  [change authentication mode](https://docs.aws.amazon.com/eks/latest/userguide/setting-up-access-entries.html)).
- AWS documents that `AmazonEKSLoadBalancingClusterPolicy` on a non-service-linked role in
  `API_AND_CONFIG_MAP` mode can overwrite `aws-auth` and become cluster admin, and that `API`-only
  mode is not affected
  ([access policy permissions](https://docs.aws.amazon.com/eks/latest/userguide/access-policy-permissions.html)).
  This is another reason to choose `API`.

### Permission-set role ARNs change

When a permission set has no assignments left in an account, Identity Center deletes the role. A
later assignment creates `AWSReservedSSO_<name>_<new-suffix>`, which breaks anything pinned to the
old ARN. Identity Center explicitly recommends access entries over `aws-auth` for this reason
([referencing permission sets](https://docs.aws.amazon.com/singlesignon/latest/userguide/referencingpermissionsets.html)).
For this repo that means:

- Don't commit or hard-code the ARN. Look it up at apply time (e.g. an `aws_iam_roles` data source
  filtered by path prefix and name regex), which also keeps the public repo free of account details.
- Access entries also bind the role's *unique ID*. A recreated role with the same ARN doesn't match
  an old entry
  ([creating access entries](https://docs.aws.amazon.com/eks/latest/userguide/creating-access-entries.html)).
  Because the cluster and its entries are rebuilt every session, this only matters if permission
  sets are reassigned while a cluster is up.

### Identity Center instance and cost

- Identity Center is "offered at no extra charge"
  ([FAQ](https://aws.amazon.com/iam/identity-center/faqs/)). Access entries and access policies have
  no line item on the [EKS pricing page](https://aws.amazon.com/eks/pricing/).
- *Account* instances "do not support permission sets and therefore do not support access to AWS
  accounts"
  ([account instances](https://docs.aws.amazon.com/singlesignon/latest/userguide/account-instances-identity-center.html)).
  The owner already signs in through SSO profiles, so the existing instance must be an
  **organization instance**. *Inference, not verified against the account.*
- Users, groups, permission sets and assignments have no runtime cost. Keeping them between
  sessions doesn't break "nothing *runs* between sessions". Creating them per session works too,
  but then every permission-set role gets a new suffix each session (see above).

### Mapping personas (sketch for the grilling session, not a decision)

| Persona | Identity Center | EKS permissions (options) |
| --- | --- | --- |
| Platform engineering team | group → `PlatformAdmin` permission set | `AmazonEKSClusterAdminPolicy`, cluster scope |
| IT security team | group → `SecurityAudit` permission set | `AmazonEKSViewPolicy` (excludes Secrets) or a Kubernetes group bound to a read-only ClusterRole that also covers RBAC/CRDs. **Not** `AmazonEKSAdminViewPolicy`, which includes Secrets |
| Team lead (team A/B) | per-team group → per-team permission set | `AmazonEKSAdminPolicy` scoped to `team-a-*`, or a Kubernetes group + RoleBindings |
| Developer (team A/B) | per-team group → per-team permission set | `AmazonEKSViewPolicy` scoped to `team-a-*` (changes go through Git/Argo CD) |

An access entry belongs to one role, so per-team distinctions need per-team permission sets: six
permission sets for six personas. Access-policy namespace scopes accept wildcards such as `dev-*`
([associate access policies](https://docs.aws.amazon.com/eks/latest/userguide/access-policies.html)).
Policy contents are in
[access policy permissions](https://docs.aws.amazon.com/eks/latest/userguide/access-policy-permissions.html).
Note that `AmazonEKSAdminPolicy` and `AmazonEKSEditPolicy` include `secrets` and `pods/exec`, and
that `AmazonEKSEditPolicy` includes `serviceaccounts` `impersonate`.

### Access policies vs Kubernetes groups: a trade-off that affects evidence

From [associate access policies](https://docs.aws.amazon.com/eks/latest/userguide/access-policies.html):

- `kubectl auth can-i --list` **doesn't show** permissions granted by access policies.
- RBAC privilege-escalation checks ignore access-policy permissions. A principal whose rights come
  only from an access policy can't create Roles or Bindings that grant those rights (unless it has
  `escalate`/`bind`, which `AmazonEKSClusterAdminPolicy` has).
- Impersonating (`--as`) drops access-policy permissions.

OWASP K02 (2025) advises auditing permissions "across every configured authorizer", because
`kubectl auth can-i --list` ignores non-RBAC rights
([K02](https://kubernetes-top10.owasp.org/2025/en/src/K02-Overly-Permissive-Authorization-Configurations.html)).
RBAC scanners therefore can't see access policies, so evidence for 4.1.x would have to include
`aws eks list-associated-access-policies` output alongside in-cluster scans. A reasonable split:
access policy only for the platform admin (recoverable through the EKS API even if in-cluster RBAC
is broken), Kubernetes groups + Flux-managed RBAC for everyone else (scannable, reviewable in Git).

## 2. EKS OIDC identity provider with an external IdP

### Constraints

From [external OIDC provider](https://docs.aws.amazon.com/eks/latest/userguide/authenticate-oidc-identity-provider.html):

- The issuer URL "must be publicly accessible" over `https://`. Self-signed certificates aren't
  supported. The control plane fetches signing keys from it.
- "You can't disable IAM authentication to your cluster", so the IAM path stays and must be secured
  anyway.
- OIDC users get **only Kubernetes RBAC**. Access entries and access policies don't apply.
  Prefixes can't be `system:`.
- Up to 10 providers on Kubernetes ≥ 1.32 (1 before). Associating one is a cluster update (state
  `UPDATING`, "several minutes"), so on an ephemeral cluster that wait comes back every session.
- OIDC users can't use the EKS console's Kubernetes views, which need IAM.
- `kubectl` needs a client-side OIDC credential plugin (the AWS page links to the Kubernetes
  docs). EKS ships nothing for this.

### IdP candidates

- **GitHub:** not usable directly. GitHub user sign-in is OAuth2, which is why Dex has a dedicated
  GitHub connector that maps orgs/teams to groups
  ([Dex GitHub connector](https://dexidp.io/docs/connectors/github/)) and Argo CD lists GitHub under
  Dex, not `oidc.config`
  ([Argo CD user management](https://argo-cd.readthedocs.io/en/stable/operator-manual/user-management/)).
  GitHub therefore always needs a broker (Dex/Keycloak) acting as the OIDC issuer.
- **Dex or Keycloak in the cluster:** see the chicken-and-egg section below.
- **Amazon Cognito user pool:** the issuer is an AWS-hosted public URL, and no infrastructure runs
  between sessions. The Lite/Essentials free tier is 10,000 MAU and "does not automatically expire"
  ([Cognito pricing](https://aws.amazon.com/cognito/pricing/)). Downside: it is a second user store
  next to Identity Center for the same six personas.
- **Identity Center as the OIDC issuer:** not possible directly. The FAQ says customer-managed
  applications are SAML 2.0 only
  ([FAQ](https://aws.amazon.com/iam/identity-center/faqs/)). *Uncertain:* the account-instance page
  mentions "OIDC-based customer managed applications", which appears to mean OAuth apps using
  trusted token issuers for AWS services, not a generic OIDC issuer for `kube-apiserver`. Not
  verified further. Bridging Identity Center to EKS OIDC would need Dex/Keycloak with a SAML
  connector.

### Chicken-and-egg: IdP hosted in the cluster it protects

With Dex or Keycloak in the cluster as the EKS issuer:

1. The issuer must be internet-reachable with a publicly trusted certificate. That means a public
   load balancer + DNS + certificate in front of the IdP, all created each session. This adds
   attack surface and conflicts with keeping the endpoint and nodes private (CIS 5.4.1–5.4.3).
2. The IdP exists only after the cluster, nodes and Flux are up. Then the OIDC association adds
   minutes of `UPDATING`. Until then (and whenever the IdP pod or its ingress is broken) nobody can
   sign in via OIDC, so an **IAM break-glass path is mandatory**, which is option 1 again.
3. Whoever can administer the IdP's namespace can issue themselves any group claim. IdP
   administration becomes equivalent to cluster-admin.

**Argo CD SSO doesn't have this problem.** Argo CD's OIDC/SAML flows are browser redirects plus
Argo CD → Dex calls inside the cluster. No AWS control plane has to reach the IdP, so an in-cluster
Dex for *Argo CD only* needs no public endpoint (the redirect URL can be the port-forwarded or
internal Argo CD URL). This last point is my reading of the flows. Confirm it in the Argo CD
grilling session.

## 3. Argo CD SSO

### Managed: EKS Capability for Argo CD

- "Argo CD requires AWS Identity Center for authentication. Local users are not supported."
  ([create via CLI](https://docs.aws.amazon.com/eks/latest/userguide/argocd-create-cli.html)).
  Users reach the UI through the EKS console. Global roles `ADMIN`/`EDITOR`/`VIEWER` map to
  Identity Center users/groups via `rbacRoleMappings` (≤ 1,000 identities). Per-team access uses
  AppProject `roles` with Identity Center **group IDs**, and `spec.sourceNamespaces` is required
  ([permissions](https://docs.aws.amazon.com/eks/latest/userguide/argocd-permissions.html),
  [considerations](https://docs.aws.amazon.com/eks/latest/userguide/argocd-considerations.html)).
- AWS's own "Pattern 2/3" matches our personas exactly: platform → `ADMIN`, team leads → `EDITOR`
  (can edit project roles of their projects), developers → `VIEWER` + project roles.
- The capability authenticates to the cluster through an access entry for its own capability role.
  AWS's quick start uses `AmazonEKSClusterAdminPolicy` and itself recommends narrower policies for
  production
  ([considerations](https://docs.aws.amazon.com/eks/latest/userguide/argocd-considerations.html)).
- The UI/API endpoint is public by default. A VPC endpoint (`eks-capabilities`) can make it private,
  but interface endpoints cost money while they exist.
- Price (us-east-1): **$0.03 per capability-hour + $0.0015 per Application-hour**
  ([EKS pricing](https://aws.amazon.com/eks/pricing/), Example 6). Other regions weren't shown.
- **Conflict:** the map says Flux installs and configures Argo CD. With the capability, OpenTofu (EKS
  API) installs it, and Flux could still own AppProjects/Applications. This is a map-level decision,
  not a sign-in one.

### Self-hosted Argo CD (installed by Flux)

- Options are bundled Dex (`dex.config`; connectors include GitHub, SAML, LDAP, OIDC) or a direct
  `oidc.config` provider. The CLI supports `argocd login --sso`. Docs recommend disabling `admin` once
  other users exist (`admin.enabled: "false"`)
  ([user management](https://argo-cd.readthedocs.io/en/stable/operator-manual/user-management/)).
- **Identity Center:** documented through an Identity Center SAML app + Dex SAML connector. The
  page says group attribute mapping "is not officially supported in the AWS docs, however the
  workaround is currently working"
  ([Argo CD Identity Center](https://argo-cd.readthedocs.io/en/stable/operator-manual/user-management/identity-center/)).
  Dex says its SAML connector "is unmaintained", "likely vulnerable to authentication bypass
  vulnerabilities", under consideration for deprecation, and has no refresh tokens
  ([Dex SAML](https://dexidp.io/docs/connectors/saml/)). That makes it a poor fit for a hardening
  blueprint, or at least a documented **exception** with a reason.
- **GitHub via Dex:** maintained, maps org/team → groups, supports refresh
  ([Dex GitHub](https://dexidp.io/docs/connectors/github/)). Cost: a second identity source (GitHub
  accounts/teams) that has to line up with the Identity Center personas.
- **Cognito via `oidc.config`:** maintained OIDC, no Dex. Same second-store downside, but it can be
  shared with an EKS OIDC provider (option 2).

## Comparison

| | A: Identity Center → access entries | B1: EKS OIDC, in-cluster Dex/Keycloak | B2: EKS OIDC, Cognito (or SaaS) | C: A for platform/security + B for product teams |
| --- | --- | --- | --- | --- |
| Identity stores | 1 (Identity Center) | IdP + IAM (break-glass) | Cognito + Identity Center | 2 |
| Runs between sessions | nothing | nothing | nothing (pool persists, free) | nothing |
| Extra cost | $0 | LB + compute per session | $0 within free tier | as B |
| Public endpoint needed | no | **yes**: issuer ingress + trusted cert | no (AWS-hosted issuer) | as B |
| Chicken-and-egg | none | yes, plus IdP admin ≈ cluster admin | none | as B |
| Per-session delay | access entries: seconds | OIDC association: minutes + IdP up | OIDC association: minutes | minutes |
| Authorization | access policies and/or RBAC groups | RBAC only | RBAC only | mixed |
| Argo CD SSO fit | managed capability (native) / Dex SAML (unmaintained) / Dex GitHub (second store) | same Dex can serve Argo CD | same pool via `oidc.config` | mixed |
| MFA | Identity Center MFA | IdP-dependent | Cognito MFA | mixed |

## Controls touched

CIS EKS Benchmark IDs from kube-bench's `eks-1.8.0` config
([policies](https://github.com/aquasecurity/kube-bench/blob/main/cfg/eks-1.8.0/policies.yaml),
[managed services](https://github.com/aquasecurity/kube-bench/blob/main/cfg/eks-1.8.0/managedservices.yaml)).
The CIS PDF itself is login-gated and wasn't read. OWASP IDs are from the
[2025 list](https://kubernetes-top10.owasp.org/).

| Control | A | B (OIDC) | Notes |
| --- | --- | --- | --- |
| CIS 4.1.7 Cluster Access Manager API instead of `aws-auth` | **satisfied** (`API` mode) | not addressed (IAM path still exists, so A is still needed) | kube-bench's remediation text says the mode "can't be changed afterward". AWS docs say a one-way change *to* the API modes is allowed. Set it at creation anyway. |
| CIS 5.5.1 Manage RBAC users with AWS IAM Authenticator / IAM | **satisfied** | partial (humans bypass IAM) | |
| CIS 4.1.1 cluster-admin only where required | yes, if `bootstrapClusterCreatorAdminPermissions=false` and only the platform role gets `AmazonEKSClusterAdminPolicy` | yes via RBAC | default `true` gives the creator a hidden admin entry |
| CIS 4.1.2 Minimize access to secrets | `AmazonEKSViewPolicy` for security/devs (no secrets). Avoid `AdminView`/`Edit`/`Admin` where not needed | RBAC | |
| CIS 4.1.3 / 4.1.8 wildcards, bind/impersonate/escalate | `ClusterAdmin` is `*`. `Edit`/`Admin` include `impersonate` on serviceaccounts | RBAC | |
| CIS 5.4.1–5.4.3 private endpoint / nodes | unaffected | B1 needs a public IdP endpoint | |
| OWASP K09 (2025) Broken Authentication | **satisfied**: external IdP, short-lived STS creds, MFA in Identity Center, no certs/static tokens | satisfied if IdP enforces MFA | K09 recommends "secure, externally managed identity providers" with short-lived credentials and MFA ([K09](https://kubernetes-top10.owasp.org/2025/en/src/K09-Broken-Authentication-Mechanisms.html)) |
| OWASP K02 (2025) Overly Permissive Authorization | least privilege per persona. Access policies need separate evidence | RBAC only, so scanners see everything | see the trade-off above |
| Argo CD local `admin` | managed: no local users at all | self-hosted: disable `admin` after SSO | |

## Open points / uncertainty

- Whether the existing Identity Center is an organization instance is inferred from the owner's
  SSO-profile usage, not checked.
- The EKS Argo CD capability price was only shown for us-east-1. The region choice may change it.
- Identity Center's "OIDC-based customer managed applications" wording (account-instance page) vs
  the FAQ's "SAML 2.0 only": not reconciled. Neither appears to give a public OIDC issuer usable by
  EKS.
- The kube-bench text for CIS 4.1.7 vs AWS docs on changing the authentication mode: the AWS docs are
  newer and authoritative for EKS behavior.
- The claim that Argo CD SSO via in-cluster Dex needs no public endpoint is reasoned from the
  protocol, not tested.
- Whether Identity Center users, groups and permission sets are persistent account baseline or
  created per session is a decision for the grilling session.
