# Workload secrets are designed away; ASCP is the contract, built only on demand

Product teams get no secrets mechanism, because their workloads need no secrets. Service-to-service
trust comes from the mesh: each pod has an Istio workload identity over strict mTLS, and `payments`
admits `storefront` by principal in an `AuthorizationPolicy` (ADR 0011). AWS resources, databases
included, are reached through the opt-in per-team Pod Identity role (ADR 0006): DynamoDB with IAM
directly, RDS with IAM authentication tokens minted from that role. The rule is that whatever the
mesh or Pod Identity can solve does not become a secret.

## The contract, if a team ever needs a secret

Only a credential that neither the mesh nor Pod Identity can replace, such as an API key for an
outside service, triggers building the mechanism. It is then:

- **ASCP**, the Secrets Store CSI driver with the AWS provider, as an **EKS add-on** installed by
  OpenTofu in the cluster unit. It runs in `kube-system`, which ADR 0005 already keeps out of
  Kyverno, so it needs no policy exemption and no Flux layer. Pods mount secrets as files through
  a `csi` volume, which PSA `restricted` allows, and no Kubernetes `Secret` is created.
- **Secrets Manager** under `teams/<team>/*`, encrypted with the AWS-managed `aws/secretsmanager`
  key and created per session with `recovery_window_in_days = 0`. Force delete is asynchronous, so
  a same-name re-create may need a retry.
- **Access** is opt-in, as one `secretsmanager:GetSecretValue` statement on the team's existing
  Pod Identity role, scoped to its own prefix. The provider fetches with the mounting pod's
  identity, so isolation between teams is enforced by IAM.
- **`SecretProviderClass`** joins the team AppProject allowlist (ADR 0006), and nothing else.

## The `cloudflared` tunnel token

The platform's only workload secret is the Cloudflare tunnel token. The `flux` unit writes it as a
`Secret` with the write-only `kubernetes_secret_v1.data_wo`, and `cloudflared` reads it with
`--token-file`. It is recreated each session and deleted with the cluster. The Cloudflare provider
exposes the token only through a non-ephemeral data source, so one copy in the encrypted state
(ADR 0001) cannot be avoided. The Cloudflare API token never enters the cluster (ADR 0004).

## Envelope encryption

OpenTofu creates a customer-managed KMS key per session for EKS envelope encryption
(`CIS-EKSAM-1.1.0 5.3.1`) and schedules its deletion at teardown, with the minimum 7-day window. A
pending key costs nothing, but the post-destroy orphan check (ADR 0001) must accept project-tagged
keys in `PendingDeletion`. If it cannot, the cluster keeps EKS's default AWS-owned key and 5.3.1
becomes an exception. `mise run evidence` records the cluster's `encryptionConfig`.

## Controls

- `CIS-EKSAM-1.1.0 4.4.1` (secrets as files): implemented. `cloudflared` reads a file, and teams
  cannot create `Secret`s.
- `CIS-EKSAM-1.1.0 4.4.2` (external secret storage) and `OWASP-K8S-2025 K03`: partial. Team secret
  needs are designed away with ASCP as the contract. The tofu-written `cloudflared` bootstrap
  `Secret` is the scoped exception.
- `CIS-EKSAM-1.1.0 5.3.1`: implemented with the per-session key, or an exception on the fallback.
- No new AWS identity is created, so `OWASP-K8S-2025 K08` exposure does not grow.

## Considered Options

- **External Secrets Operator** (the lean during charting): needs no host access, but on Pod
  Identity only its controller has an identity. Team isolation would rest on platform
  `SecretStore`s and Kyverno, the controller role could pivot across all teams, and it writes
  `Secret` objects.
- **ASCP as a Flux HelmRelease**: keeps it inside Flux, but needs a privileged namespace and policy
  exemptions for the driver and provider DaemonSets.
- **Building ASCP now with a demo secret**: would give runtime evidence for 4.4.2, but the secret
  would serve no purpose in the apps, and a privileged DaemonSet would run with nothing to mount.
- **Flux SOPS**: the managed Argo CD capability supports no Config Management Plugins, so teams
  could not use it.
- **Parameter Store `SecureString`**: free, but no rotation, and CIS 4.4.2 names Secrets Manager
  as AWS's preferred store for credentials.
- **A shared ABAC role keyed on the `kubernetes-namespace` session tag**: one policy for all teams,
  but a second identity model beside the per-team role that teams need anyway for databases.
- **`cloudflared` through Secrets Manager and ASCP**: one pattern everywhere, but it would give the
  internet-facing `cloudflared` an AWS identity it otherwise does not need, and the provider does
  not tolerate the `platform` pool.
