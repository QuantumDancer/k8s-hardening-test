# Workload secrets on EKS Auto Mode

Research for issue #24. Question: how can workloads on **EKS Auto Mode** get secrets from AWS in an
ephemeral, Flux-managed cluster, and what does each option cost the security posture? Covered:
delivery mechanism (External Secrets Operator, Secrets Store CSI driver + ASCP, Flux SOPS, Secrets
written by OpenTofu), identity (EKS Pod Identity, per-team scoping), backend (Secrets Manager vs
Parameter Store, deletion, KMS, cost), the bootstrap case (the `cloudflared` tunnel token), tenancy
fit (AppProject allowlist, ADR 0006), and the controls the choice touches.

Researched 2026-12-05 against External Secrets Operator (ESO) **v2.15.0** / chart `2.15.0` [S1],
Secrets Store CSI driver **v1.6.2** [S8], the AWS provider (ASCP) **3.2.0** / chart `3.2.0` [S9],
Flux **v2.10.1** and SOPS **v3.13.3** [S17], OpenTofu **v1.13.11** [S32], Cloudflare provider
**v5.30.0** [S28] and `cloudflared` **2026.12.0** [S29]. The ESO and ASCP charts were rendered
locally with `helm template` (no cluster involved) [S4][S10]. Sources are the projects' own
repositories, releases and docs, the EKS, IAM, KMS, Secrets Manager and Systems Manager guides and
pricing pages, and the OWASP Kubernetes Top 10 repository. Every claim carries a source tag `[S#]`
that resolves in [Sources](#sources). Statements marked **(inference)** are my reasoning from the
sources. Statements marked **(unverified)** need a live-cluster check. CIS controls are cited by ID
and title only.

## TL;DR

| Question | Answer |
|---|---|
| Delivery for team workloads | **ASCP (Secrets Store CSI driver + AWS provider) as the EKS add-on**, mounting secrets as files, with no Kubernetes `Secret` created. It is the one mechanism where the **pod's own Pod Identity** fetches the secret [S9], so per-team isolation is enforced by IAM on tags EKS sets, not by objects teams write. AWS lists the add-on as compatible with Auto Mode [S11]. |
| Host access | ASCP needs it: the driver DaemonSet is **`privileged: true`** with hostPath `/var/lib/kubelet/pods` (`Bidirectional` propagation) and three more host directories; the provider DaemonSet is unprivileged but mounts hostPath too [S10]. As an **EKS add-on** both land in `kube-system` [S12], which ADR 0005 already leaves out of Kyverno, so **no new policy exemption**. Team pods only use a `csi` volume, which PSA `restricted` allows [S35]. ESO needs no host access: all three Deployments render `runAsNonRoot`, `readOnlyRootFilesystem`, drop `ALL` [S4]. |
| ESO health | **Recovered.** On 2025-08-13 the project paused releases [S2] (v0.19.2 the same day). Releases resumed with v0.20.0 on 2025-09-22, v1.0.0 on 2025-11-07, v2.0.0 on 2026-02-06, and roughly every 2–3 weeks since, to v2.15.0 on 2026-11-10 [S1]. Five listed maintainers from four affiliations [S3]; a promotion of a sixth is open [S3]. Images and chart are cosign keyless-signed, chart on `oci://ghcr.io/external-secrets/charts` [S4][S36]. |
| ESO and Pod Identity | **Controller identity only.** "`serviceAccountRef` _cannot_ be used together with EKS Pod Identity", because ESO "can not impersonate service accounts which have iam roles bound using pod identity" [S5]. Per-team scoping then means the ESO controller role **assumes a per-team role** named in a platform-owned `SecretStore` [S5]: a confused deputy that any `SecretStore` author could aim at any team's role. Same limit for Flux object-level identity [S16]. |
| Flux SOPS | **Ruled out for teams, poor fit for the platform.** Argo CD (the managed capability) does not support Config Management Plugins [S18], so team manifests cannot be SOPS-decrypted. For Flux, a KMS key that outlives sessions (~$1/month [S24]) or an age key the bootstrap must deliver anyway; ciphertext sits in a public repo forever; and the tunnel token changes every session, which would need a commit per session (ADR 0007 forbids bootstrap commits). |
| Secrets written by OpenTofu | Simple and free, but every value lives in tofu state **and** etcd, teams' values would be in the platform's state, and it does not meet the "external secret storage" recommendation (CIS 4.4.2). Right for the **bootstrap** case only. |
| Backend | **Secrets Manager**, per-session, `recovery_window_in_days = 0`. $0.40/secret/month prorated hourly [S19] ≈ **$0.002 per secret per 4-hour session** (inference); $0.05 per 10,000 API calls [S19]; force delete is asynchronous, so a same-name re-create needs retry [S20]. A 7–30-day recovery window would reserve the name across sessions [S20] (no charge while pending [S21]). Parameter Store standard `SecureString` is free and has no recovery window, only a 30-second wait before re-creating a name [S22][S23][S37], and ASCP and ESO read both [S9][S5]; but CIS 4.4.2 (EKS-AM) notes AWS recommends Secrets Manager for credentials. |
| KMS key | **AWS managed `aws/secretsmanager`**: no monthly fee [S24], usable only via Secrets Manager (`kms:ViaService`) [S26], so readers need no KMS grant. A tofu-owned CMK costs $1/month prorated hourly [S24], has a 7–30-day deletion window [S25] (free while pending [S24]) and would leave a pending-deletion key after every session for the orphan check to tolerate. A CMK buys key-policy control the single-account setup does not use. |
| Bootstrap (`cloudflared`) | The tunnel token is **unavoidably in encrypted tofu state**: Cloudflare provider v5 exposes it only as a non-ephemeral data source attribute, and `tunnel_secret` is a normal sensitive attribute [S28]. Simplest hand-off: the `flux` unit writes a `Secret` in `cloudflared`'s namespace with the **write-only** `data_wo` [S30] (OpenTofu ≥ 1.11 [S32]), and `cloudflared` reads it with `--token-file` [S29] from a volume mount (CIS 4.4.1). Never Git, never a second copy in state. |
| Tenancy fit | With ASCP, teams add one kind: **`SecretProviderClass`** (`secrets-store.csi.x-k8s.io`). What a team can reach is bounded by its Pod Identity role; a team without one gets nothing. With ESO, teams add **`ExternalSecret`** only; `SecretStore`, `ClusterSecretStore`, `PushSecret` and all generator kinds must stay platform-only (§5). |
| Controls | `CIS-EKSAM-1.1.0` / `CIS-EKS-2.1.0` **4.1.2** (minimize Secret access), **4.4.1** (secrets as files), **4.4.2** (external secret storage), **5.3.1** (CMK envelope encryption; separate decision). OWASP 2025 **K03** (Secrets Management Failures) primarily, plus **K08** and **K02** (§6). |

**Bottom line (inference):** for product teams, ASCP via the EKS add-on with Secrets Manager
(AWS managed key) and a tofu-owned Pod Identity association per team that opts in. The team
writes only a `SecretProviderClass`, and an IAM policy keyed on the EKS-set
`kubernetes-namespace` session tag keeps each team to its own secret prefix. ESO is healthy again
and avoids the privileged DaemonSet. On Pod Identity, though, it centralizes every team's AWS
access in one controller that also holds cluster-wide `Secret` write, and its isolation depends on
in-cluster objects rather than IAM. For the bootstrap token, tofu writes a Kubernetes `Secret` with
`data_wo`, and `cloudflared` mounts it with `--token-file`.

---

## 1. Delivery mechanisms

### External Secrets Operator (ESO)

- **Version and chart:** v2.15.0 (2026-11-10), chart `2.15.0` [S1], also published as an OCI chart
  at `oci://ghcr.io/external-secrets/charts/external-secrets` (pulled locally, digest
  `sha256:8396…68cb`) [S4]. The Helm chart workflow installs cosign and signs. The security guide
  says the images are cosign keyless-signed [S36]. The chart signature was not verified locally
  (no `cosign` on the workstation) **(unverified)**.
- **2025 maintainer situation:** PR #5137 ("chore: update readme", merged 2025-08-13) records
  "today's community meeting decision", ending "Sorry, ESO userbase" [S2]. The last release before
  the pause was v0.19.2 on 2025-08-13. Releases restarted with v0.20.0 on 2025-09-22, v1.0.0 on
  2025-11-07, v2.0.0 on 2026-02-06 (its only breaking change: two unmaintained providers removed)
  and then roughly every two to three weeks [S1]. `MAINTAINERS.md` lists five maintainers
  (one unaffiliated, External Secrets Inc, Form3, IBM, Kubermatic) [S3]. Issue #7399 (2026-12-03)
  proposes a sixth [S3]. The repo had commits on 2026-12-04 [S1]. **(inference)** The bus-factor
  risk that caused the pause has eased, but the project is volunteer- and vendor-staffed. Pin the
  chart and watch the release cadence.
- **Flux install:** stock chart, no overrides needed to run. The defaults are permissive, though
  [S4]. They aggregate every ESO kind, including `SecretStore`, `ClusterSecretStore`, `PushSecret`
  and all generators, into the built-in `edit` and `admin` ClusterRoles
  (`rbac.aggregateToEdit/Admin: true`). They grant the controller `serviceaccounts/token create` on
  any ServiceAccount (`rbac.serviceAccountTokenCreate: true`). They also enable every reconciler
  (`processClusterStore`, `processClusterExternalSecret`, `processPushSecret`,
  `processClusterPushSecret`, `processClusterGenerator`, all `true`) [S4]. ESO's own security guide
  recommends turning off what is not used and restricting providers by policy [S6].
- **Host access:** none. `external-secrets`, `-webhook` and `-cert-controller` render
  `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `readOnlyRootFilesystem: true`,
  `runAsNonRoot: true`, `seccompProfile: RuntimeDefault`, and no hostPath volumes [S4]. They fit
  PSA `restricted` with no Kyverno exemption **(inference)**.
- **RBAC weight:** the controller ClusterRole has `get/list/watch/create/update/delete/patch` on
  `secrets` cluster-wide [S4]. ESO's guide states this outright: ESO "operates with elevated
  privileges", with read and write on Secrets in all namespaces [S6].

### Secrets Store CSI driver + AWS provider (ASCP)

- **Versions:** driver v1.6.2 (2026-11-05, kubernetes-sigs) [S8]. ASCP 3.2.0 (2026-11-18) [S9].
  The ASCP chart `3.2.0` installs the driver as a dependency
  (`secrets-store-csi-driver.install: true`) [S10].
- **EKS add-on:** `aws-secrets-store-csi-driver-provider` (GA 2025-11). AWS lists its compatible
  compute types as "EC2, EKS Auto Mode, EKS Hybrid Nodes" [S11]. The add-on validates only the
  provider's configuration and passes the driver options through [S12]. It installs into
  `kube-system` [S12]. Fargate is not supported, because DaemonSets do not run there [S9]. On Auto
  Mode the Pod Identity agent is built in and "You do not need to install this add-on" [S11].
- **Host access** (chart `3.2.0` defaults [S10]):

  | DaemonSet | securityContext | hostPath volumes |
  |---|---|---|
  | `secrets-store-csi-driver` (container `secrets-store`) | **`privileged: true`** | `/var/lib/kubelet/pods` (**`mountPropagation: Bidirectional`**), `/var/lib/kubelet/plugins/csi-secrets-store/`, `/var/lib/kubelet/plugins_registry/`, `/var/run/secrets-store-csi-providers`, `/etc/kubernetes/secrets-store-csi-providers` |
  | `…-provider-aws` | `privileged: false`, `allowPrivilegeEscalation: false` | `/var/run/secrets-store-csi-providers`, `/var/lib/kubelet/pods` (`HostToContainer`) |

  No `hostNetwork` on either [S10]. The driver tolerates every taint (`operator: Exists`), but
  the provider DaemonSet has **no tolerations** [S10]. On the tainted `platform` pool (ADR 0003),
  pods would get no mounts unless tolerations are added **(inference)**.
- **PSA / Kyverno:** both DaemonSets need Baseline-forbidden hostPath, and the driver needs
  `privileged` [S35]. Installed as the EKS add-on, they run in `kube-system`, which ADR 0005
  excludes from policies. So **no new `PolicyException`** is needed, and the add-on is
  AWS-managed rather than Flux-reconciled. Installed by Flux, they would need a `privileged`
  namespace plus exemptions, the Falco/`istio-system` posture **(inference)**.
- **No Kubernetes `Secret` by default:** the chart grants the driver no RBAC on `secrets`. Only
  `secretproviderclasses`, `secretproviderclasspodstatuses`, `pods` and `events` [S10]. Mirroring to
  a `Secret` (`syncSecret`) is opt-in at install. Rotation is an alpha driver feature, off by
  default, and every poll is a billed API call; AWS suggests a 1-hour interval [S9].
- **Identity:** the CSIDriver object requests service-account tokens for audiences
  `sts.amazonaws.com` and `pods.eks.amazonaws.com` [S10]. ASCP then uses the **mounting pod's**
  Pod Identity when the `SecretProviderClass` sets `usePodIdentity: "true"` [S9]. **(inference)**
  The token comes through kubelet's CSI `tokenRequests`, not the pod's own projected volume, so it
  should work with `automountServiceAccountToken: false` (ADR 0006) **(unverified)**.
- **AWS's own caveat:** "Security conscious applications should use the native AWS APIs to fetch
  secrets and optionally cache them in memory rather than storing them in the file system" [S9].
  A pod with a Pod Identity association can do that anyway: it receives credentials in-container.

### Flux SOPS (KMS or age)

- Flux decrypts SOPS in `Kustomization.spec.decryption` (`provider: sops`, the only one) with
  age keys from a `secretRef` or cloud KMS [S15].
- **Pod Identity works only at controller level.** For object-level identity Flux says "It's not
  possible to support it with object identity", "a limitation of EKS Pod Identity itself, not
  Flux". The controller pod also needs a restart after the association is created [S16]. Every
  Kustomization would share the one decryption identity.
- **Teams:** the managed Argo CD capability does not support Config Management Plugins [S18], so
  SOPS-encrypted team manifests cannot be decrypted on the Argo CD path at all.
- **Ephemeral fit (inference):** a KMS key must outlive sessions so committed ciphertext stays
  decryptable. That is the standing $1/month resource ADR 0001 rejected for state [S24]. An age key
  has to be delivered into the cluster by the bootstrap, which is the problem SOPS was meant to
  solve. Per-session values such as the tunnel token would need a commit per session, which
  ADR 0007 rules out.

### Kubernetes `Secret`s written by OpenTofu

- `kubernetes_secret_v1` supports **write-only** `data_wo` / `binary_data_wo` with a
  `*_wo_revision` counter, so the value never enters state from that resource [S30]. OpenTofu
  supports write-only attributes and ephemeral resources since **1.11.0** (2025-12-09) [S32].
- **(inference)** No new component and no host access. But the value still lives in etcd
  (envelope-encrypted by default [S27]) and must exist somewhere tofu can read. For team
  secrets, the platform's tofu would hold the teams' values, and this does not meet
  CIS 4.4.2. Right for **platform bootstrap values only**.

## 2. Identity: Pod Identity and per-team scoping

### What Pod Identity gives

- EKS attaches session tags `eks-cluster-arn`, `eks-cluster-name`, `kubernetes-namespace`,
  `kubernetes-service-account`, `kubernetes-pod-name`, `kubernetes-pod-uid`, on by default and
  referenced as `${aws:PrincipalTag/kubernetes-namespace}` [S13]. They are **transitive**: "passed
  to any `AssumeRole`" later in a chain [S13]. EKS sets them, so a team cannot forge its namespace
  tag **(inference)**.
- ASCP's README shows trust-policy conditions on exactly these tags, and notes that a chained role
  needs `sts:TagSession` in both trust and identity policy while session tags are on [S9].

### ASCP: scoping by IAM (recommended)

Each opted-in team gets a tofu-owned Pod Identity association for its `ServiceAccount` (ADR 0006).
They can share one role whose policy allows `secretsmanager:GetSecretValue` and `DescribeSecret`
only on `arn:aws:secretsmanager:<region>:<sandbox-account-id>:secret:teams/${aws:PrincipalTag/kubernetes-namespace}/*`.
Alternatively, each team gets its own role scoped to its prefix **(inference, from [S9][S13])**.
A team's `SecretProviderClass` can name any ARN, but IAM denies anything outside its prefix.
`assumeRoleArn` in the class [S9] only helps if the base role may assume the target, which the
platform controls.

### ESO: scoping by in-cluster objects

- **Controller pod identity** is "zero-configuration", and that identity "is used to make all API
  calls" for stores that set no other auth [S5]. A namespaced `SecretStore` (or an
  `ECRAuthorizationToken` generator [S7]) **without `auth`** falls back to the controller's own
  credentials. So the controller role should hold nothing but `sts:AssumeRole`/`sts:TagSession` on
  the team roles **(inference)**.
- **Per store:** `role` is "the recommended way to scope access per store", plus optional
  `sessionTags` / `transitiveTagKeys` for ABAC [S5]. But these values come from whoever writes the
  `SecretStore`, so they are only trustworthy if **only the platform** writes stores
  **(inference)**. Through the chain, Pod Identity's transitive `kubernetes-namespace` tag says
  `external-secrets` (ESO's namespace), not the team's [S13][S14]. EKS-attested ABAC by team
  namespace is therefore impossible with ESO on Pod Identity **(inference)**.
- **IRSA (`auth.jwt.serviceAccountRef`)** would let ESO use the team's own ServiceAccount, and "ESO
  runs without any credentials" [S5]. But it needs an IAM OIDC provider and a second workload
  identity mechanism beside Pod Identity (ADR 0002 / 0006 chose Pod Identity). It also needs the
  controller's `serviceaccounts/token create`, which the chart grants for **any** ServiceAccount by
  default [S4][S6].
- **`SecretStore` vs `ClusterSecretStore`:** a platform-written `SecretStore` in each team namespace
  (Flux, at onboarding) is the natural unit. A `ClusterSecretStore` needs `conditions`
  (`namespaceSelector` / `namespaces`) to restrict who may reference it [S6]. Any platform
  `ClusterSecretStore` without them is readable from every team namespace **(inference)**.

## 3. Backend: Secrets Manager vs Parameter Store

| | Secrets Manager | Parameter Store standard `SecureString` |
|---|---|---|
| Storage cost | $0.40/secret/month, prorated hourly [S19]. ≈ $0.0022 per secret for a 4-hour session **(inference)** | No additional charge [S22][S23] |
| API cost | $0.05 per 10,000 calls [S19] | No additional charge at standard throughput [S22] |
| Size / count | (not checked) | 4 KB value, 10,000 parameters per account and Region [S23] |
| Deletion | Recovery window 7–30 days, **default 30**. `ForceDeleteWithoutRecovery` skips it but runs asynchronously, so a same-name re-create needs "back off and retry logic" [S20]. Not billed while pending [S21]. A pending secret cannot be read [S20]. Tofu: `recovery_window_in_days = 0` [S31] | No recovery window. "wait for at least 30 seconds to create a parameter with the same name" [S37] |
| Rotation | Native (Lambda) | None. CIS 4.4.2 (EKS-AM) notes Parameter Store has no native credential rotation and that AWS recommends Secrets Manager for credentials |
| Tofu write-only | `secret_string_wo` + `secret_string_wo_version` [S31] | `value_wo` + `value_wo_version` [S31] |
| Consumers | ASCP [S9], ESO [S5] | ASCP (incl. role chaining for standard tier) [S9], ESO [S5] |

**Session lifecycle (inference):** nothing may outlive a session (ADR 0001), so secrets are
created by tofu at `start.sh` and destroyed at `stop.sh`. A recovery window would keep each name
reserved for at least 7 days and break the next session's create. So: force delete, and tolerate
the async delay with a short retry or a per-session name suffix. Values come from the
workstation (owner's password manager / keyring, as for the state passphrase) or are generated
per session with an ephemeral `random_password` [S32]. Synthetic team secrets need nothing
persistent. API cost is negligible: ASCP fetches once per mount without rotation [S9], and ESO's
`refreshInterval` is configurable [S5].

**KMS key:**

- **AWS managed `aws/secretsmanager`:** no charge for creation or storage of AWS managed keys
  [S24]. Its key policy allows use "only when the request comes from Secrets Manager" on the
  caller's behalf (`kms:ViaService`) [S26]. Readers need only Secrets Manager permissions
  **(inference)**. It cannot be used cross-account [S26], which does not matter in one sandbox
  account.
- **Tofu-owned CMK:** $1/month prorated hourly [S24]. Deletion waiting period 7–30 days, default 30
  [S25], free while pending [S24]. Unusable while pending [S25]. **(inference)** A per-session CMK
  costs fractions of a cent but leaves a pending-deletion key per session, which the post-destroy
  orphan check (ADR 0001) must treat as expected, and it adds `kms:Decrypt` to every reader's
  policy. Its value is a key policy separating teams or accounts, which this setup does not need.
- **Envelope encryption of etcd (CIS 5.3.1)** is a separate decision. EKS ≥ 1.28 encrypts all API
  data with an AWS owned key by default. A CMK is optional, costs normal KMS pricing, and deleting it
  makes the cluster unrecoverable [S27]. With a per-session cluster that last point is harmless if
  the key is scheduled for deletion only after the cluster is gone **(inference)**. It matters
  only for Secrets that exist in etcd, which the ASCP path avoids for team secrets.

## 4. The bootstrap case: the `cloudflared` tunnel token

- **What tofu can produce:** `cloudflare_zero_trust_tunnel_cloudflared` takes an optional
  `tunnel_secret` ("String, Sensitive"). The token comes from the
  `cloudflare_zero_trust_tunnel_cloudflared_token` **data source** (`token`, "String, Sensitive")
  [S28]. Provider v5.30.0 has no ephemeral resource for it (no ephemeral-resources docs in the
  repo) [S28]. **(inference)** Data-source results and sensitive attributes are persisted in state,
  so one copy of the token (or the tunnel secret it derives from) in **encrypted state is
  unavoidable** (ADR 0001 covers it).
- **What `cloudflared` accepts:** `--token` / `TUNNEL_TOKEN`, and since 2025-04 `--token-file` for
  `tunnel run` [S29]. Cloudflare moved its own service installers to `--token-file` in 2026-07 as
  vulnerability fixes (VULN-118896, VULN-143514) [S29]. That is a direct precedent for files over
  argv and env.
- **Options (inference):**

  | Path | Copies of the token | Moving parts | Notes |
  |---|---|---|---|
  | **A. Tofu writes a `Secret` with `data_wo`; `cloudflared` mounts it and runs `--token-file`** | state (data source) + etcd | none new: the `flux` unit already writes `cluster-vars` (ADR 0007) | Meets CIS 4.4.1 for the platform. The Secret is in a platform namespace no persona reads (ADR 0002). Simplest. |
  | B. Tofu writes Secrets Manager (`secret_string_wo`), `cloudflared` mounts it via ASCP with its own Pod Identity | state + Secrets Manager | a Pod Identity association, `SecretProviderClass`, ASCP on the `platform` pool (needs tolerations, §1) | Exercises CIS 4.4.2 for a platform workload and keeps the token out of etcd. Costs ≈ $0.002/session [S19]. Pod start depends on STS and Secrets Manager reachability. |
  | C. Flux `postBuild.substituteFrom` a Secret | state + etcd (twice) | none | Puts the token into a rendered manifest, so strictly worse than A. |
  | D. SOPS in Git | — | — | Ruled out: the token changes per session (§1). |

  The scoped Cloudflare **API** token (ADR 0004) is a different credential and stays out of the
  cluster in every path. Only the tunnel-run token enters it.

## 5. Tenancy fit (ADR 0006 allowlist)

### ASCP

- **Kind to allow:** `SecretProviderClass` (`secrets-store.csi.x-k8s.io/v1`). The pod spec uses a
  `csi` volume with `driver: secrets-store.csi.k8s.io`, allowed by PSA `restricted` [S35]. The class
  must be in the pod's namespace [S12].
- **What a team can still do (inference):** read any secret its Pod Identity role allows, and
  nothing else. A team without an association gets a failed mount. `region`/`failoverRegion` only
  change where the call goes [S9]. `assumeRoleArn` needs the platform to have granted
  `sts:AssumeRole` [S9]. `syncSecret` does nothing unless the platform enabled it at install [S10].
  The remaining exfiltration path is the app itself: a pod with Pod Identity has credentials
  in-container and could ship secrets out over its allowed egress. ADR 0006/0011 bound that egress
  (AWS endpoints only when AWS access is granted).
- **Policy:** optionally a Kyverno rule that team pods use inline `csi` volumes only with
  `secrets-store.csi.k8s.io` **(inference)**.

### ESO

- **Kind to allow:** `ExternalSecret` only. `SecretStore`, `ClusterSecretStore`, `PushSecret`,
  `ClusterExternalSecret`, `ClusterPushSecret` and the 19 kinds in `generators.external-secrets.io` stay out [S4]. The
  generators include `ECRAuthorizationToken`, `STSSessionToken`, `Password`, `Webhook`, `Github…`,
  `VaultDynamicSecret`, plus `ClusterGenerator`. Set `rbac.aggregateToEdit/Admin: false` so Argo CD's
  or a persona's `edit`-based binding does not pick them up [S4].
- **What a team can still do with `ExternalSecret` (inference, from [S5][S6][S7]):**
  - read **everything the store's role can read**, including via `dataFrom.find` by name regex or
    tags, so each team's role must be prefix-scoped;
  - reference **any `ClusterSecretStore`** whose `conditions` admit its namespace (ESO's guide:
    "Restrict ClusterSecretStore References" [S6]) and any `ClusterGenerator` the platform defines
    [S7];
  - write the result into **any `Secret` name in its namespace**, including `creationPolicy: Merge`
    into Secrets it did not create;
  - route data out through a `target.template` only into its own namespace's Secret, not
    cross-namespace.
- ESO's guide adds Kyverno rules for a required key prefix on `.spec.data[].remoteRef.key` and a
  provider allowlist [S6]. With ADR 0005 that means more policies to write and keep in step with the
  IAM prefixes.

## 6. Controls touched

| Control | How the choice touches it |
|---|---|
| `CIS-EKSAM-1.1.0 4.1.2` / `CIS-EKS-2.1.0 4.1.2` Ensure access to Secrets is minimized | ASCP: team secrets never become `Secret` objects, and the driver has no `secrets` RBAC [S10]. ESO: adds a controller with cluster-wide `Secret` write [S4]. Tofu-written Secret (bootstrap) in a platform namespace. |
| `CIS-EKSAM-1.1.0 4.4.1` Mount secrets as files instead of environment variables / `CIS-EKS-2.1.0 4.4.1` Prefer exposing secrets as mounted files | ASCP mounts files by design. ESO's `Secret` can be env or file, so a Kyverno rule would forbid `secretKeyRef` env. `cloudflared --token-file` [S29]. |
| `CIS-EKSAM-1.1.0 4.4.2` Use external secret storage / `CIS-EKS-2.1.0 4.4.2` Consider external secret storage | Met by ASCP or ESO with Secrets Manager (the EKS-AM text names ASCP and Pod Identity as the AWS integration). Not met by tofu-written or SOPS Secrets. |
| `CIS-EKSAM-1.1.0 5.3.1` Encrypt EKS API data with customer managed KMS keys / `CIS-EKS-2.1.0 5.3.1` | Separate decision (§3). Default AWS owned key = not met [S27]. Lower stakes when team secrets bypass etcd. |
| OWASP K03 (2025) Secrets Management Failures | Primary. It names secrets in env vars, in repositories, LIST/WATCH on Secrets, and recommends workload identity federation and external stores [S33]. |
| OWASP K08 (2025) Cluster To Cloud Lateral Movement | Each team Pod Identity association opens AWS access (ADR 0006). Scope it to `secretsmanager:GetSecretValue`/`DescribeSecret` on the team prefix. ESO's controller role is a single cluster-to-cloud pivot across all teams. |
| OWASP K02 (2025) Overly Permissive Authorization | ESO's default aggregation of its kinds into `edit`/`admin` and its `serviceaccounts/token create` on any SA [S4]. |

No `CIS-EKSAM-1.1.0` recommendation addresses the CSI driver DaemonSet itself. Its privilege falls
under the 4.2.x pod-security controls, satisfied here by the `kube-system` placement of an AWS
add-on rather than by an exemption **(inference)**.

## Open points

1. **ASCP or ESO for teams?** ASCP (IAM-enforced isolation, no `Secret` objects, a privileged
   AWS add-on DaemonSet in `kube-system`) vs ESO (no host access, controller-centred identity,
   isolation by platform-owned `SecretStore`s plus Kyverno).
2. **ASCP as EKS add-on (tofu) or Flux HelmRelease?** The add-on avoids exemptions but sits
   outside Flux and ADR 0012's chart-signature verification. Flux would need a privileged namespace
   and exemptions.
3. **Backend and naming:** Secrets Manager with force delete and per-session create (cost ≈
   $0.002/secret/session), or free Parameter Store standard `SecureString`. Where do non-synthetic
   values live between sessions (password manager / keyring)?
4. **KMS:** `aws/secretsmanager` (recommended) vs a tofu CMK. Separately: take CIS 5.3.1 with a
   per-session CMK for EKS envelope encryption, or record an exception?
5. **Bootstrap token:** path A (tofu `data_wo` Secret + `--token-file`) or path B (Secrets Manager
   + ASCP for `cloudflared` too, one pattern for everything).
6. **One shared ABAC role on `kubernetes-namespace`, or one role per team?**
7. **First-cluster-session checks (unverified today):**
   - the ASCP add-on mounts on Auto Mode nodes with Pod Identity (a re:Post thread reports a
     mount failure on Auto Mode with add-on v3.0.0 while the Pod Identity agent was not yet ready;
     the page could not be fetched, 403);
   - mounts work with `automountServiceAccountToken: false`;
   - provider DaemonSet tolerations for the `platform` pool if `cloudflared` uses ASCP;
   - same-name re-create after `ForceDeleteWithoutRecovery` across `stop.sh`/`start.sh`.

## Sources

- **[S1]** ESO releases, v0.19.2 … v2.15.0, dates via `gh release list`; v2.0.0 release notes:
  <https://github.com/external-secrets/external-secrets/releases>
- **[S2]** ESO PR #5137 "chore: update readme", merged 2025-08-13:
  <https://github.com/external-secrets/external-secrets/pull/5137>
- **[S3]** ESO `MAINTAINERS.md` and issue #7399:
  <https://github.com/external-secrets/external-secrets/blob/main/MAINTAINERS.md>,
  <https://github.com/external-secrets/external-secrets/issues/7399>
- **[S4]** ESO chart `2.15.0`, `helm show values` and `helm template` rendered locally; OCI chart
  `ghcr.io/external-secrets/charts/external-secrets:2.15.0`:
  <https://github.com/external-secrets/external-secrets/tree/main/deploy/charts/external-secrets>
- **[S5]** ESO docs, AWS access / authentication:
  <https://external-secrets.io/latest/provider/aws-access/>; AWS Secrets Manager provider:
  <https://external-secrets.io/latest/provider/aws-secrets-manager/>
- **[S6]** ESO docs, security best practices:
  <https://external-secrets.io/latest/guides/security-best-practices/>
- **[S7]** ESO docs, generators (ECR, STS session token, ClusterGenerator), source in
  `docs/api/generator/{ecr,sts,cluster}.md`:
  <https://github.com/external-secrets/external-secrets/tree/main/docs/api/generator>
- **[S8]** Secrets Store CSI driver releases (v1.6.2, 2026-11-05):
  <https://github.com/kubernetes-sigs/secrets-store-csi-driver/releases>
- **[S9]** ASCP README (3.2.0): Pod Identity, `usePodIdentity`, `assumeRoleArn`, rotation, Security
  Considerations: <https://github.com/aws/secrets-store-csi-driver-provider-aws>
- **[S10]** ASCP chart `secrets-store-csi-driver-provider-aws` `3.2.0`, `helm show values` and
  `helm template` rendered locally (includes driver chart 1.6.2):
  <https://aws.github.io/secrets-store-csi-driver-provider-aws>
- **[S11]** EKS User Guide, AWS add-ons (compatible compute types; Pod Identity agent note):
  <https://docs.aws.amazon.com/eks/latest/userguide/workloads-add-ons-available-eks.html>
- **[S12]** Secrets Manager User Guide, Install ASCP for Amazon EKS:
  <https://docs.aws.amazon.com/secretsmanager/latest/userguide/ascp-eks-installation.html>; IRSA
  page (SecretProviderClass namespace):
  <https://docs.aws.amazon.com/secretsmanager/latest/userguide/integrating_ascp_irsa.html>
- **[S13]** EKS User Guide, Grant Pods access to AWS resources based on tags:
  <https://docs.aws.amazon.com/eks/latest/userguide/pod-id-abac.html>
- **[S14]** IAM User Guide, Pass session tags in AWS STS (role chaining, `sts:TagSession`):
  <https://docs.aws.amazon.com/IAM/latest/UserGuide/id_session-tags.html>
- **[S15]** Flux docs, Kustomization decryption:
  <https://fluxcd.io/flux/components/kustomize/kustomizations/#decryption>
- **[S16]** Flux docs, AWS integration (Pod Identity vs object identity):
  <https://fluxcd.io/flux/integrations/aws/>
- **[S17]** Flux and SOPS releases: <https://github.com/fluxcd/flux2/releases>,
  <https://github.com/getsops/sops/releases>
- **[S18]** EKS User Guide, Comparing EKS Capability for Argo CD to self-managed Argo CD:
  <https://docs.aws.amazon.com/eks/latest/userguide/argocd-comparison.html>
- **[S19]** AWS Secrets Manager pricing: <https://aws.amazon.com/secrets-manager/pricing/>
- **[S20]** Secrets Manager API Reference, DeleteSecret:
  <https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_DeleteSecret.html>
- **[S21]** Secrets Manager User Guide, Delete a secret:
  <https://docs.aws.amazon.com/secretsmanager/latest/userguide/manage_delete-secret.html>
- **[S22]** AWS Systems Manager pricing (Parameter Store):
  <https://aws.amazon.com/systems-manager/pricing/>
- **[S23]** Systems Manager User Guide, parameter tiers:
  <https://docs.aws.amazon.com/systems-manager/latest/userguide/parameter-store-advanced-parameters.html>
- **[S24]** AWS KMS pricing: <https://aws.amazon.com/kms/pricing/>
- **[S25]** KMS Developer Guide, Delete an AWS KMS key:
  <https://docs.aws.amazon.com/kms/latest/developerguide/deleting-keys.html>
- **[S26]** Secrets Manager User Guide, Secret encryption and decryption:
  <https://docs.aws.amazon.com/secretsmanager/latest/userguide/security-encryption.html>
- **[S27]** EKS User Guide, Default envelope encryption for all Kubernetes API data:
  <https://docs.aws.amazon.com/eks/latest/userguide/envelope-encryption.html>
- **[S28]** Cloudflare Terraform provider v5.30.0 docs, `zero_trust_tunnel_cloudflared` resource
  and `zero_trust_tunnel_cloudflared_token` data source:
  <https://github.com/cloudflare/terraform-provider-cloudflare/tree/main/docs>
- **[S29]** `cloudflared` RELEASE_NOTES (2025-04-01 token file; 2026-07 VULN fixes) and
  `cmd/cloudflared/tunnel/subcommands.go` (`token-file` flag):
  <https://github.com/cloudflare/cloudflared/blob/master/RELEASE_NOTES>
- **[S30]** Kubernetes provider, `kubernetes_secret_v1` (`data_wo`):
  <https://github.com/hashicorp/terraform-provider-kubernetes/blob/main/docs/resources/secret_v1.md>
- **[S31]** AWS provider v6.75.0 docs, `aws_secretsmanager_secret_version` (`secret_string_wo`),
  `aws_secretsmanager_secret` (`recovery_window_in_days`), `aws_ssm_parameter` (`value_wo`):
  <https://github.com/hashicorp/terraform-provider-aws/tree/main/website/docs/r>
- **[S32]** OpenTofu v1.11.0 release notes (ephemeral values and write-only attributes), releases
  up to v1.13.11: <https://github.com/opentofu/opentofu/releases/tag/v1.11.0>
- **[S33]** OWASP Kubernetes Top 10 (2025), K03 Secrets Management Failures:
  <https://github.com/OWASP/www-project-kubernetes-top-ten/blob/main/2025/en/src/K03-Secrets-Management-Failures.md>
- **[S34]** CIS Amazon EKS Auto Mode Benchmark v1.1.0 and CIS Amazon EKS Benchmark v2.1.0
  (licensed; cited by ID and title only).
- **[S35]** Kubernetes, Pod Security Standards (Baseline: hostPath, privileged; Restricted:
  allowed volume types include `csi`):
  <https://kubernetes.io/docs/concepts/security/pod-security-standards/>
- **[S36]** ESO security best practices, image signature verification with cosign; chart
  workflow `helm.yml` installs cosign:
  <https://github.com/external-secrets/external-secrets/blob/main/docs/guides/security-best-practices.md>
- **[S37]** Systems Manager API Reference, DeleteParameter:
  <https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_DeleteParameter.html>
